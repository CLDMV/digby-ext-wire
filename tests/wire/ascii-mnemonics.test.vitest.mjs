/**
 *
 *	@Project: @cldmv/digby-ext-wire
 *	@Filename: tests/wire/ascii-mnemonics.test.vitest.mjs
 *	@Date: 2026-12-23T21:48:41-08:00 (1798091321)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-12-23T21:48:41-08:00 (1798091321)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

/**
 * @fileoverview A record type or class mnemonic is ASCII (CLDMV/digby#105): text that only upper-cases into one, such
 * as `ın` (dotless i) or `ſoa` (long s), is an unknown name.
 */

import { describe, expect, it } from "vitest";
import { classFromString, isClassToken, typeFromString } from "../../src/lib/constants.mjs";
import { parseRecord } from "../../src/lib/presentation.mjs";

/** The refusal's code, or "accepted". */
const code = (fn) => {
	try {
		fn();
	} catch (err) {
		if (err?.name !== "WireError") throw err;
		return err.code;
	}
	return "accepted";
};

// U+017F upper-cases to S, U+0131 to I, U+00DF to SS.
const TYPES = ["\u017foa", "\u017frv", "ur\u0131", "n\u017f", "t\u017f\u0131g", "\u00dfhfp"];
const CLASSES = ["\u0131n", "h\u017f", "cla\u00df3", "cla\u017f\u017f3"];

describe("look-alike letters in mnemonics", () => {
	it.each(TYPES)("the type %s is unknown", (text) => {
		expect(code(() => typeFromString(text))).toBe("UNKNOWN_MNEMONIC");
	});

	it.each(CLASSES)("the class %s is unknown", (text) => {
		expect(code(() => classFromString(text))).toBe("UNKNOWN_MNEMONIC");
	});

	it.each(CLASSES)("%s is not a class token", (text) => {
		expect(isClassToken(text)).toBe(false);
	});

	it("ASCII mnemonics are read in either case", () => {
		expect([typeFromString("soa"), typeFromString("Srv"), typeFromString("type12")]).toEqual([6, 33, 12]);
		expect([classFromString("in"), classFromString("Hs"), classFromString("class3")]).toEqual([1, 4, 3]);
		expect([isClassToken("iN"), isClassToken("Class3"), isClassToken("IM")]).toEqual([true, true, false]);
	});

	it.each([
		["the class of a record line", "www.example.com. 60 \u0131n A 10.0.10.1"],
		["the type of a record line", "example.com. 60 IN \u017foa ns.example.com. admin.example.com. 1 2 3 4 5"],
		["a type in an NSEC list", "a.example.com. 60 IN NSEC b.example.com. A \u017foa"]
	])("%s is refused", (_name, line) => {
		expect(code(() => parseRecord(line))).toBe("UNKNOWN_MNEMONIC");
	});
});
