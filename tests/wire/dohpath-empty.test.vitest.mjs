/**
 *
 *	@Project: @cldmv/digby-ext-wire
 *	@Filename: tests/wire/dohpath-empty.test.vitest.mjs
 *	@Date: 2026-12-23T21:48:42-08:00 (1798091322)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-12-23T21:48:42-08:00 (1798091322)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

/**
 * @fileoverview The SvcParam dohpath is a URI template (RFC 9461 5), so an empty one is refused on the wire as it is in
 * text (CLDMV/digby#106).
 */

import { describe, expect, it } from "vitest";
import { decodeMessage } from "../../src/lib/message.mjs";
import { formatRecord } from "../../src/lib/presentation.mjs";
import { decodeRdataBytes, encodeRdataBytes, formatRdata, parseRdata } from "../../src/lib/rdata/index.mjs";

const SVCB = 64;
const HTTPS = 65;

const hex = (bytes) => Buffer.from(bytes).toString("hex");
const raw = (text) => Uint8Array.from(Buffer.from(text, "hex"));
const code = (fn) => {
	try {
		fn();
	} catch (err) {
		if (err?.name !== "WireError") throw err;
		return err.code;
	}
	return "accepted";
};

/** Priority 1, the root as target, a dohpath of no octets. */
const EMPTY = "0001" + "00" + "0007" + "0000";
const data = () => ({ priority: 1, target: ".", params: [{ key: 7, value: "" }] });

describe("an empty dohpath", () => {
	for (const [name, type] of [
		["SVCB", SVCB],
		["HTTPS", HTTPS]
	]) {
		it(`${name}: is refused from the wire`, () => {
			expect(code(() => decodeRdataBytes(type, raw(EMPTY)))).toBe("BAD_SVCPARAM");
		});

		it(`${name}: is not written to the wire`, () => {
			expect(code(() => encodeRdataBytes(type, data()))).toBe("BAD_SVCPARAM");
		});

		it(`${name}: is not written as text`, () => {
			expect(code(() => formatRdata(type, data()))).toBe("BAD_SVCPARAM");
		});
	}

	it("is refused in a whole message", () => {
		// a response with one SVCB answer at the root, class IN, TTL 60, rdlength 7
		const message = raw("0001" + "8000" + "0000" + "0001" + "0000" + "0000" + "00" + "0040" + "0001" + "0000003c" + "0007" + EMPTY);
		expect(code(() => decodeMessage(message))).toBe("BAD_SVCPARAM");
	});

	it("is not written as a record line", () => {
		expect(code(() => formatRecord({ name: "dns.example.com.", ttl: 60, type: SVCB, data: data() }))).toBe("BAD_SVCPARAM");
	});

	it("is still refused in text", () => {
		for (const text of ['1 . dohpath=""', '1 . key7=""', "1 . dohpath"]) expect(code(() => parseRdata(SVCB, text)), text).toBe("BAD_SVCPARAM");
	});

	it("a dohpath of one character, or with no dns variable, is still taken", () => {
		for (const value of ["2f", "2f646e732d7175657279"]) {
			const wire = "0001" + "00" + "0007" + (value.length / 2).toString(16).padStart(4, "0") + value;
			expect(hex(encodeRdataBytes(SVCB, decodeRdataBytes(SVCB, raw(wire))))).toBe(wire);
		}
	});
});
