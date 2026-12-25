/**
 *
 *	@Project: @cldmv/digby-ext-wire
 *	@Filename: tests/wire/dname.test.vitest.mjs
 *	@Date: 2026-12-23T21:40:03-08:00 (1798090803)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-12-23T21:40:03-08:00 (1798090803)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

/**
 * @fileoverview DNAME (type 39) as `{ target }` on the wire and in the RFC 3597 generic form in text (CLDMV/digby#16).
 * RFC 6672 2.5: the target "MUST NOT be sent out in compressed form". A compressed one is still read, as this codec
 * reads every name.
 */

import { describe, expect, it } from "vitest";
import { canonicalRdata } from "../../src/lib/canonical.mjs";
import { TYPE } from "../../src/lib/constants.mjs";
import { WireError } from "../../src/lib/errors.mjs";
import { decodeMessage, encodeMessage } from "../../src/lib/message.mjs";
import { formatRecord, parseRecord } from "../../src/lib/presentation.mjs";
import { decodeRdataBytes, encodeRdataBytes, formatRdata, isTyped, parseRdata } from "../../src/lib/rdata/index.mjs";
import { hex } from "../helpers/wire-gen.mjs";

const code = (fn) => {
	try {
		fn();
	} catch (err) {
		if (!(err instanceof WireError)) throw err;
		return err.code;
	}
	return "no error";
};

const EXAMPLE = "07 6578616d706c65 00"; // example.
const NEW = `03 6e6577 ${EXAMPLE}`; // new.example.
const GENERIC = "\\# 13 036E6577076578616D706C6500"; // new.example. as text

// id 7, one question `old.example. DNAME IN` (its name at offset 12, `example.` at offset 16), one answer owned by a
// pointer to the question's name, TTL 60
const HEAD = `0007 0000 0001 0001 0000 0000  03 6f6c64 ${EXAMPLE} 0027 0001  c00c 0027 0001 0000003c`;
const message = (target) => ({
	id: 7,
	questions: [{ name: "old.example.", type: TYPE.DNAME }],
	answers: [{ name: "old.example.", type: TYPE.DNAME, class: 1, ttl: 60, data: { target } }]
});
const plain = (bytes) => hex.to(bytes);
const octets = (text) => hex.from(text);

describe("DNAME on the wire (RFC 6672)", () => {
	it("has a typed codec that reads the target", () => {
		expect(isTyped(TYPE.DNAME)).toBe(true);
		expect(decodeRdataBytes(TYPE.DNAME, octets(NEW))).toEqual({ target: "new.example." });
	});

	it("writes the target as its name, keeping the case", () => {
		expect(plain(encodeRdataBytes(TYPE.DNAME, { target: "New.example." }))).toBe(plain(octets(`03 4e6577 ${EXAMPLE}`)));
	});

	it("never compresses the target in a message", () => {
		expect(plain(encodeMessage(message("new.example.")))).toBe(plain(octets(`${HEAD} 000d ${NEW}`)));
	});

	it("reads a compressed target", () => {
		const behindLabel = decodeMessage(octets(`${HEAD} 0006 03 6e6577 c010`));
		expect(behindLabel.answers[0].data).toEqual({ target: "new.example." });
		const pointerOnly = decodeMessage(octets(`${HEAD} 0002 c010`));
		expect(pointerOnly.answers[0].data).toEqual({ target: "example." });
	});

	it("refuses a pointer in standalone rdata", () => {
		expect(code(() => decodeRdataBytes(TYPE.DNAME, octets("c000")))).toBe("BAD_RDATA");
		expect(code(() => parseRdata(TYPE.DNAME, "\\# 2 c000"))).toBe("BAD_RDATA");
	});

	it("refuses octets that are not exactly one name", () => {
		for (const [what, rdata, expected] of [
			["nothing", "", "TRUNCATED"],
			["no root label", "0161", "TRUNCATED"],
			["a label past the end", "0561", "TRUNCATED"],
			["an extended label type", "4100", "BAD_LABEL_TYPE"],
			["octets after the name", "016100ff", "RDLENGTH_MISMATCH"],
			["a name of 257 octets", `${`3f ${"61".repeat(63)} `.repeat(4)}00`, "NAME_TOO_LONG"]
		])
			expect(code(() => decodeRdataBytes(TYPE.DNAME, octets(rdata))), what).toBe(expected);
	});

	it("refuses a name written as text", () => {
		expect(code(() => parseRdata(TYPE.DNAME, "new.example."))).toBe("BAD_RDATA");
		expect(code(() => parseRdata(TYPE.DNAME, "new", "example."))).toBe("BAD_RDATA");
	});

	it("is written and read as text in the generic form", () => {
		expect(parseRdata(TYPE.DNAME, GENERIC)).toEqual({ target: "new.example." });
		expect(formatRdata(TYPE.DNAME, { target: "new.example." })).toBe(GENERIC);
	});

	it("goes through a whole record line", () => {
		const line = `old.example. 60 IN DNAME ${GENERIC}`;
		const record = parseRecord(line);
		expect(record).toEqual({ name: "old.example.", ttl: 60, class: 1, type: TYPE.DNAME, data: { target: "new.example." } });
		expect(formatRecord(record)).toBe(line);
	});

	it("takes a target and nothing else", () => {
		expect(code(() => encodeRdataBytes(TYPE.DNAME, { data: octets(NEW) }))).toBe("VALUE_OUT_OF_RANGE");
		expect(code(() => encodeRdataBytes(TYPE.DNAME, { target: "new" }))).toBe("RELATIVE_NAME");
	});

	it("has the lowered name as its canonical rdata", () => {
		expect(plain(canonicalRdata(TYPE.DNAME, { target: "NEW.Example." }))).toBe(plain(octets(NEW)));
	});

	// what a zone that stored a DNAME in the generic form relies on
	it("gives back the same octets for every label octet and the longest name", () => {
		const names = Array.from({ length: 256 }, (_, octet) => Uint8Array.of(1, octet, 0));
		const label = (length) => [length, ...new Array(length).fill(0x2e)];
		names.push(Uint8Array.from([...label(63), ...label(63), ...label(63), ...label(61), 0]), Uint8Array.of(0));
		expect(new Set(names.map(plain)).size).toBe(258);
		for (const name of names) {
			const data = decodeRdataBytes(TYPE.DNAME, name);
			expect(Object.keys(data)).toEqual(["target"]);
			const text = formatRdata(TYPE.DNAME, data);
			expect(plain(encodeRdataBytes(TYPE.DNAME, parseRdata(TYPE.DNAME, text)))).toBe(plain(name));
		}
	});
});
