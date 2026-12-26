/**
 *
 *	@Project: @cldmv/digby-ext-wire
 *	@Filename: tests/wire/utf8-bom.test.vitest.mjs
 *	@Date: 2026-12-23T20:55:38-08:00 (1798088138)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-12-23T20:55:38-08:00 (1798088138)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

/**
 * @fileoverview A leading byte order mark (EF BB BF) in a UTF-8 field is part of the field (CLDMV/digby#100): the
 * SvcParam dohpath and the text of an extended-error option go there and back, on the wire and in text.
 */

import { describe, expect, it } from "vitest";
import { decodeMessage, encodeMessage } from "../../src/lib/message.mjs";
import { decodeRdataBytes, encodeRdataBytes, formatRdata, parseRdata } from "../../src/lib/rdata/index.mjs";

const SVCB = 64;
const HTTPS = 65;
const OPT = 41;
const BOM = "\ufeff";

const hex = (bytes) => Buffer.from(bytes).toString("hex");
const raw = (text) => Uint8Array.from(Buffer.from(text, "hex"));
const code = (fn) => {
	try {
		fn();
	} catch (err) {
		if (err?.name !== "WireError") throw err;
		return err.code;
	}
	return "no error";
};

/** SVCB rdata: priority 1, the root as target, one dohpath of these octets. */
const svcb = (value) => raw(`000100` + `0007` + (value.length / 2).toString(16).padStart(4, "0") + value);
const PATH = "/q{?dns}";
const WIRE = svcb(`efbbbf${hex(Buffer.from(PATH))}`);
const dohpath = (data) => data.params[0].value;
/** An OPT rdata with one extended-error option (code 15, info code 18) of these text octets. */
const ede = (text) => raw(`000f` + (2 + text.length / 2).toString(16).padStart(4, "0") + "0012" + text);
const EDE = ede("efbbbf6f6f7073");

describe("dohpath (RFC 9461)", () => {
	for (const [name, type] of [
		["SVCB", SVCB],
		["HTTPS", HTTPS]
	]) {
		it(`${name}: wire there and back`, () => {
			const data = decodeRdataBytes(type, WIRE);
			expect(dohpath(data)).toBe(BOM + PATH);
			expect(hex(encodeRdataBytes(type, data))).toBe(hex(WIRE));
		});
	}

	it("text there and back: the mark is written as escapes and read again", () => {
		const text = formatRdata(SVCB, decodeRdataBytes(SVCB, WIRE));
		expect(text).toBe(`1 . dohpath="\\239\\187\\191${PATH}"`);
		expect(hex(encodeRdataBytes(SVCB, parseRdata(SVCB, text)))).toBe(hex(WIRE));
	});

	it("text typed with the character itself reads as the same octets", () => {
		for (const text of [`1 . dohpath="${BOM}${PATH}"`, `1 . dohpath=${BOM}${PATH}`, `1 . key7="${BOM}${PATH}"`]) expect(hex(encodeRdataBytes(SVCB, parseRdata(SVCB, text))), text).toBe(hex(WIRE));
	});

	it("a mark alone, and two of them, are kept", () => {
		for (const value of ["efbbbf", "efbbbfefbbbf"]) expect(hex(encodeRdataBytes(SVCB, decodeRdataBytes(SVCB, svcb(value))))).toBe(hex(svcb(value)));
	});
});

describe("extended-error text (RFC 8914)", () => {
	it("goes there and back in a whole message", () => {
		const wire = encodeMessage({ id: 1, edns: { udpSize: 1232, options: [{ code: 15, infoCode: 18, extraText: `${BOM}oops` }] } });
		const message = decodeMessage(wire);
		expect(message.edns.options[0].extraText).toBe(`${BOM}oops`);
		expect(hex(encodeMessage(message))).toBe(hex(wire));
	});

	it("goes there and back as OPT rdata, on the wire and in the generic text", () => {
		const data = decodeRdataBytes(OPT, EDE);
		expect(data.options[0].extraText).toBe(`${BOM}oops`);
		expect(hex(encodeRdataBytes(OPT, data))).toBe(hex(EDE));
		expect(hex(encodeRdataBytes(OPT, parseRdata(OPT, formatRdata(OPT, data))))).toBe(hex(EDE));
	});
});

describe("what does not change", () => {
	it("a mark inside the field is kept, a bad dohpath is refused, bad error text is replaced", () => {
		const inside = svcb(`2fefbbbf71`);
		expect(dohpath(decodeRdataBytes(SVCB, inside))).toBe(`/${BOM}q`);
		expect(code(() => decodeRdataBytes(SVCB, svcb("2fff")))).toBe("BAD_SVCPARAM");
		expect(code(() => parseRdata(SVCB, `1 . dohpath="/\\255"`))).toBe("BAD_SVCPARAM");
		expect(decodeRdataBytes(OPT, ede("ff")).options[0].extraText).toBe("\ufffd");
	});
});
