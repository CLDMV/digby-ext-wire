/**
 *
 *	@Project: @cldmv/digby-ext-wire
 *	@Filename: tests/wire/serial.test.vitest.mjs
 *	@Date: 2026-12-24T01:18:38-08:00 (1798103918)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-12-24T01:18:38-08:00 (1798103918)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

/**
 * @fileoverview serial.compare (RFC 1982 3.2, 32 bits; CLDMV/digby#27), through the composed api.
 */

import { Buffer } from "node:buffer";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { prng, seedFromEnv } from "../helpers/wire-gen.mjs";

const req = createRequire(import.meta.url);
const slothlet = (await import(createRequire(req.resolve("@cldmv/rummage/package.json")).resolve("@cldmv/slothlet"))).default;
const { wire } = await slothlet({ base: fileURLToPath(new URL("../../src/api/", import.meta.url)), mode: "eager" });

/** The codec's code for a refusal; anything that is not the codec's own error is thrown on. */
const code = (fn) => {
	try {
		fn();
	} catch (err) {
		if (!wire.errors.is(err)) throw err;
		return err.code;
	}
	return "no error";
};

const hex = (bytes) => Buffer.from(bytes).toString("hex");

const SEED = seedFromEnv("DIGBY_FUZZ_SEED");
const HALF = 2 ** 31;
const MIRROR = { newer: "older", older: "newer", same: "same", none: "none" };

describe("serial.compare (RFC 1982)", () => {
	it("the same, one apart, over the wrap and around half the range", () => {
		for (const [a, b, expected] of [
			[0, 0, "same"],
			[4294967295, 4294967295, "same"],
			[1, 0, "newer"],
			[0, 1, "older"],
			[0, 4294967295, "newer"],
			[4294967295, 0, "older"],
			[HALF - 1, 0, "newer"],
			[0, HALF - 1, "older"],
			[HALF, 0, "none"],
			[0, HALF, "none"],
			[HALF + 1, 0, "older"],
			[0, HALF + 1, "newer"]
		])
			expect(wire.serial.compare(a, b), `${a} seen from ${b}`).toBe(expected);
	});

	it("both ways round are opposites, and exactly half apart is none", () => {
		const g = prng(SEED);
		const seen = new Set();
		const wrong = [];
		for (let i = 0; i < 100000; i++) {
			const a = g.int(0, 4294967295);
			const b = i % 10 === 0 ? (a + HALF) % 2 ** 32 : g.int(0, 4294967295);
			seen.add(`${a} ${b}`);
			const there = wire.serial.compare(a, b);
			const back = wire.serial.compare(b, a);
			if (back !== MIRROR[there] || (there === "none") !== (Math.abs(a - b) === HALF) || (there === "same") !== (a === b)) wrong.push(`${a} ${b}: ${there} ${back}`);
		}
		console.log(`random run: seed ${SEED}, ${seen.size} different pairs`);
		expect(seen.size).toBeGreaterThan(99000);
		expect(wrong.slice(0, 5)).toEqual([]);
	});

	it("refuses what is no serial", () => {
		for (const bad of [-1, 4294967296, 1.5, NaN, "1", undefined, null, 1n]) {
			expect(code(() => wire.serial.compare(bad, 1))).toBe("VALUE_OUT_OF_RANGE");
			expect(code(() => wire.serial.compare(1, bad))).toBe("VALUE_OUT_OF_RANGE");
		}
	});
});
