/**
 *
 *	@Project: @cldmv/digby-ext-wire
 *	@Filename: tests/wire/domain-within.test.vitest.mjs
 *	@Date: 2026-12-23T23:19:51-08:00 (1798096791)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-12-23T23:19:51-08:00 (1798096791)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

/**
 * @fileoverview domain.within, domain.last and domain.rebase (CLDMV/digby#16, CLDMV/digby#122), through the composed api.
 */

import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { composeTestHost } from "@cldmv/rummage/testing";
import { self } from "@cldmv/rummage/runtime";
import manifest from "../../rummage.manifest.mjs";
import { prng } from "../helpers/wire-gen.mjs";

const req = createRequire(import.meta.url);
const slothlet = (await import(createRequire(req.resolve("@cldmv/rummage/package.json")).resolve("@cldmv/slothlet"))).default;
const { wire } = await slothlet({ base: fileURLToPath(new URL("../../src/api/", import.meta.url)), mode: "eager" });

/** What the call answers, or the code of the codec's refusal; anything else thrown goes on. */
const outcome = (fn) => {
	try {
		return fn();
	} catch (err) {
		if (err?.name !== "WireError") throw err;
		return err.code;
	}
};

const NEW = ["domain.within", "domain.last", "domain.rebase"];

describe("domain.within", () => {
	it.each([
		["www.example.com.", "example.com.", true],
		["example.com.", "example.com.", true],
		["a.b.example.com.", "example.com.", true],
		["WWW.Example.COM.", "example.com.", true],
		["example.com.", "www.example.com.", false],
		["badexample.org.", "example.org.", false],
		["a\\.b.example.", "b.example.", false],
		["a\\.b.example.", "a\\.b.example.", true],
		["example.org.", ".", true],
		[".", ".", true],
		[".", "example.", false],
		["\\065.example.", "a.example.", true],
		["www.example.org.", "example.com.", false]
	])("%s within %s is %s", (name, zone, expected) => {
		expect(outcome(() => wire.domain.within(name, zone))).toBe(expected);
	});

	it("refuses a name as domain.equal does", () => {
		for (const [name, zone, code] of [
			["www", "example.", "RELATIVE_NAME"],
			["a.", "b", "RELATIVE_NAME"],
			["", "a.", "BAD_PRESENTATION"],
			["a..b.", ".", "BAD_PRESENTATION"]
		]) {
			expect(outcome(() => wire.domain.within(name, zone))).toBe(code);
			expect(outcome(() => wire.domain.equal(name, zone))).toBe(code);
		}
	});

	// digby-ext-zones 1ea295b, tests/zones/compiler.test.vitest.mjs 668-680 and 859-860: `below` is strictly below
	it("answers as the rows of zones' below do, when strictly below is within and not equal", () => {
		for (const [name, zone, below] of [
			["x.b.example.", "b.example.", true],
			["b.example.", "b.example.", false],
			["x.a.example.", "b.example.", false],
			["a\\.b.example.", "b.example.", false],
			["y.a\\.b.example.", "b.example.", false],
			["a\\.b.example.", "a\\.b.example.", false],
			["y.a\\.b.example.", "a\\.b.example.", true],
			["z.y.a\\.b.example.", "a\\.b.example.", true],
			["a.", ".", true],
			[".", ".", false]
		]) {
			expect(wire.domain.within(name, zone) && !wire.domain.equal(name, zone), `${name} below ${zone}`).toBe(below);
		}
	});

	it("agrees with a comparison of the labels over 2000 random pairs", () => {
		const g = prng(0x161220);
		// the generator does not come back to its start within the draws used here
		const probe = prng(0x161220);
		const first = [probe.next(), probe.next()];
		let previous = probe.next();
		let repeats = 0;
		for (let i = 0; i < 200_000; i++) {
			const now = probe.next();
			if (previous === first[0] && now === first[1]) repeats++;
			previous = now;
		}
		expect(repeats).toBe(0);

		const octet = () => (g.chance(0.4) ? g.pick([0x61, 0x41, 0x62, 0x2e, 0x5c]) : g.int(0, 255));
		const label = () => Array.from({ length: g.int(1, 6) }, octet);
		const labels = (min, max) => Array.from({ length: g.int(min, max) }, label);
		const write = (list) => list.map((l) => l.map((c) => (c === 0x2e || c === 0x5c ? `\\${String.fromCharCode(c)}` : /[A-Za-z0-9-]/.test(String.fromCharCode(c)) && g.chance(0.8) ? String.fromCharCode(c) : `\\${String(c).padStart(3, "0")}`)).join("") + ".").join("") || ".";
		const flip = (c) => ((c | 0x20) >= 0x61 && (c | 0x20) <= 0x7a && g.chance(0.5) ? c ^ 0x20 : c);
		const fold = (c) => (c >= 0x41 && c <= 0x5a ? c + 0x20 : c);
		const same = (a, b) => a.length === b.length && a.every((c, i) => fold(c) === fold(b[i]));
		const expected = (name, zone) => name.length >= zone.length && zone.every((l, i) => same(name[name.length - zone.length + i], l));

		const seen = new Set();
		let inside = 0;
		let textFault = 0;
		let caseFault = 0;
		const wrong = [];
		for (let i = 0; i < 2000; i++) {
			const zone = labels(0, 3);
			let name = labels(0, 4);
			const shape = g.int(0, 3);
			if (shape === 0) name = name.concat(zone.map((l) => l.map(flip)));
			// the last label of the front joined to the zone's first by a dot inside the label
			if (shape === 1 && zone.length && name.length) name = [...name.slice(0, -1), [...name.at(-1), 0x2e, ...zone[0]], ...zone.slice(1)];
			if (shape === 2 && zone.length) name = name.concat(zone.map((l, j) => (j === 0 ? l.map((c, k) => (k === 0 ? (c + 1) & 0xff : c)) : l)));
			const a = write(name);
			const b = write(zone);
			const want = expected(name, zone);
			seen.add(`${a} ${b}`);
			if (want) inside++;
			if (wire.domain.within(a, b) !== want) wrong.push([a, b, want]);
			if (wire.domain.canonical(a).toLowerCase().endsWith(wire.domain.canonical(b).toLowerCase()) !== want) textFault++;
			if ((name.length >= zone.length && zone.every((l, j) => String(name[name.length - zone.length + j]) === String(l))) !== want) caseFault++;
		}
		console.log(`names random run: ${seen.size} different pairs, ${inside} inside; a text end differs on ${textFault}, a case fault on ${caseFault}`);
		expect(wrong.slice(0, 5)).toEqual([]);
		expect(seen.size).toBeGreaterThan(1500);
		expect(inside).toBeGreaterThan(300);
		expect(2000 - inside).toBeGreaterThan(300);
		expect(textFault).toBeGreaterThan(0);
		expect(caseFault).toBeGreaterThan(0);
	});
});

describe("domain.last", () => {
	it.each([
		["www.Example.COM.", 2, "Example.COM."],
		["www.example.com.", 0, "."],
		["www.example.com.", 3, "www.example.com."],
		["a.b\\.c.", 1, "b\\.c."],
		[".", 0, "."],
		["A\\066.example.", 2, "AB.example."]
	])("the last labels of %s, %s of them, are %s", (name, count, expected) => {
		expect(outcome(() => wire.domain.last(name, count))).toBe(expected);
	});

	it("refuses a count the name does not have", () => {
		for (const count of [4, -1, 1.5, Number.NaN, "1", undefined]) expect(outcome(() => wire.domain.last("www.example.com.", count)), String(count)).toBe("VALUE_OUT_OF_RANGE");
	});
});

describe("domain.rebase", () => {
	const OUT = "VALUE_OUT_OF_RANGE";
	// RFC 6672 2.2, the table: where it says "no match" the name is not strictly below the owner
	it.each([
		["com.", "example.com.", "example.net.", OUT],
		["example.com.", "example.com.", "example.net.", OUT],
		["a.example.com.", "example.com.", "example.net.", "a.example.net."],
		["a.b.example.com.", "example.com.", "example.net.", "a.b.example.net."],
		["ab.example.com.", "b.example.com.", "example.net.", OUT],
		["foo.example.com.", "example.com.", "example.net.", "foo.example.net."],
		["a.x.example.com.", "x.example.com.", "example.net.", "a.example.net."],
		["a.example.com.", "example.com.", "y.example.net.", "a.y.example.net."],
		["cyc.example.com.", "example.com.", "example.com.", "cyc.example.com."],
		["cyc.example.com.", "example.com.", "c.example.com.", "cyc.c.example.com."],
		["shortloop.x.x.", "x.", ".", "shortloop.x."],
		["shortloop.x.", "x.", ".", "shortloop."]
	])("%s under %s moved to %s", (name, owner, target, expected) => {
		expect(outcome(() => wire.domain.rebase(name, owner, target))).toBe(expected);
	});

	it("keeps the letters of the name and of the target", () => {
		expect(outcome(() => wire.domain.rebase("WWW.Example.com.", "example.COM.", "Example.NET."))).toBe("WWW.Example.NET.");
	});

	const long = (last) => `${"a".repeat(63)}.${"b".repeat(63)}.${"c".repeat(63)}.${"d".repeat(last)}.`;

	it("gives a name of exactly 255 octets", () => {
		expect(outcome(() => wire.domain.rebase("a.x.", "x.", long(59)))).toBe(`a.${long(59)}`);
	});

	it("gives null for a name of 256 octets", () => {
		expect(outcome(() => wire.domain.rebase("a.x.", "x.", long(60)))).toBeNull();
	});
});

describe("the name leaves are published to peers", () => {
	let host;
	beforeAll(async () => {
		host = await composeTestHost({ ext: new URL("../..", import.meta.url), store: null, app: "digby" });
	}, 300_000);
	afterAll(() => host?.close());

	it("the manifest lists them", () => {
		expect(NEW.filter((p) => !manifest.public.includes(p))).toEqual([]);
	});

	it("a peer calls each one through the real host", async () => {
		const mount = ["wire", "ext.digby.wire", "ext.wire"].find((p) => {
			try {
				return host.leaf(`${p}.decode`) !== undefined;
			} catch {
				return false;
			}
		});
		const node = () => mount.split(".").reduce((v, s) => v[s], self);
		const got = await host.run(() => [node().domain.within("a.example.", "example."), node().domain.last("a.example.", 1), node().domain.rebase("a.example.", "example.", "example.net.")]);
		expect(got).toEqual([true, "example.", "a.example.net."]);
	});
});
