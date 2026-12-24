/**
 *
 *	@Project: @cldmv/digby-ext-wire
 *	@Filename: tests/wire/base32hex-strict.test.vitest.mjs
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
 * @fileoverview NSEC3 text takes base32hex characters only (CLDMV/digby#99): a character that upper-cases into the
 * alphabet is refused, not read as another hash.
 */

import { describe, expect, it } from "vitest";
import { parseRecord } from "../../src/lib/presentation.mjs";
import { parseRdata } from "../../src/lib/rdata/index.mjs";
import { fromBase32Hex } from "../../src/lib/text.mjs";

const NSEC3 = 50;
// RFC 5155 appendix A: the next hashed owner of the apex record, and its octets
const HASH = "2t7b4g4vsa5smi47k61mv5bv1a22bojr";
const OCTETS = "174eb2409fe28bcb4887a1836f957f0a8425e27b";

const code = (fn) => {
	try {
		fn();
	} catch (err) {
		if (err?.name !== "WireError") throw err;
		return err.code;
	}
	return "no error";
};
const next = (hash) => Buffer.from(parseRdata(NSEC3, `1 1 12 aabbccdd ${hash} NS`).nextHashed).toString("hex");

describe("NSEC3 next hashed owner (CLDMV/digby#99)", () => {
	for (const [what, hash] of [
		["U+0131, dotless i", HASH.replace("i", "\u0131")],
		["U+017F, long s", HASH.replace("s", "\u017f")],
		["U+00DF, sharp s", "\u00df".repeat(4)],
		["U+FB01, the fi ligature", "\ufb01".repeat(4)]
	]) {
		it(`refuses ${what}`, () => {
			expect(code(() => next(hash))).toBe("BAD_PRESENTATION");
		});
	}

	it("refuses it in a whole record line", () => {
		const line = (hash) => `a.example. 3600 IN NSEC3 1 1 12 aabbccdd ${hash} NS`;
		expect(code(() => parseRecord(line(HASH)))).toBe("no error");
		expect(code(() => parseRecord(line(HASH.replace("i", "\u0131"))))).toBe("BAD_PRESENTATION");
	});

	it("takes no character of the basic plane outside the 32, in either case", () => {
		const taken = [];
		let tried = 0;
		for (let cp = 0; cp <= 0xffff; cp++) {
			const c = String.fromCharCode(cp);
			if (/[0-9A-Va-v]/.test(c)) continue;
			tried++;
			// eight of it: a length that whole octets give, however many letters each one upper-cases to
			if (code(() => fromBase32Hex(c.repeat(8), "x")) !== "BAD_PRESENTATION") taken.push(cp.toString(16));
		}
		expect(tried).toBe(65536 - 54);
		expect(taken).toEqual([]);
	});

	it("still reads the hash in either case and mixed", () => {
		for (const hash of [HASH, HASH.toUpperCase(), `${HASH.slice(0, 16).toUpperCase()}${HASH.slice(16)}`]) expect(next(hash)).toBe(OCTETS);
	});

	it("still refuses padding, a length no octets give and stray bits", () => {
		for (const bad of ["CO======", "0", "000", "000000", "CP", "WW"]) expect(code(() => fromBase32Hex(bad, "x")), bad).toBe("BAD_PRESENTATION");
	});
});
