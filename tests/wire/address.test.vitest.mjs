/**
 *
 *	@Project: @cldmv/digby-ext-wire
 *	@Filename: tests/wire/address.test.vitest.mjs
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
 * @fileoverview The address leaves (CLDMV/digby#16, CLDMV/digby#122): octets, inner, range, holds, standard and private,
 * through the composed api.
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

const hex = (bytes) => (bytes === null ? null : Buffer.from(bytes).toString("hex"));
const of = (text) => wire.address.octets(text);
/** A range as "octets/length", with "cleared" when bits were set after the prefix. */
const shown = (range) => (range === null ? null : `${hex(range.octets)}/${range.length}${range.exact ? "" : " cleared"}`);
const MAPPED = "00000000000000000000ffff";
const DB8 = "20010db8";
const zero = (octets) => "00".repeat(octets);

const NEW = ["address.octets", "address.inner", "address.range", "address.holds", "address.standard", "address.private"];

describe("address.octets", () => {
	it.each([
		["198.51.100.7", "c6336407"],
		["2001:db8::1", `${DB8}${zero(11)}01`],
		["::ffff:198.51.100.7", `${MAPPED}c6336407`],
		["fe80::1%eth0", null],
		["198.51.100.7:53", null],
		["[2001:db8::1]", null],
		[" 198.51.100.7", null],
		["198.51.100.7 ", null],
		["198.51.100.07", null],
		["198.51.100.256", null],
		["198.51.100", null],
		["", null],
		["example.com", null]
	])("reads '%s' as %s", (text, expected) => {
		expect(hex(of(text))).toBe(expected);
	});

	it("answers null for anything but a string", () => {
		for (const value of [undefined, null, 7, {}, ["198.51.100.7"], Object("198.51.100.7")]) expect(outcome(() => of(value))).toBeNull();
	});
});

describe("address.inner", () => {
	it.each([
		["::ffff:198.51.100.7", "mapped c6336407"],
		["64:ff9b::203.0.113.9", "translated cb007109"],
		["2002:cb00:7109::1", "tunnelled cb007109"],
		["::198.51.100.7", null],
		["::1", null],
		["2001:db8::1", null],
		["198.51.100.7", null],
		["64:ff9b:1::203.0.113.9", null],
		["64:ff9b:0:0:0:1:cb00:7109", null]
	])("finds in %s: %s", (text, expected) => {
		const found = wire.address.inner(of(text));
		expect(found === null ? null : `${found.form} ${hex(found.octets)}`).toBe(expected);
	});
});

describe("address.range", () => {
	it.each([
		["10.0.0.0/8", "0a000000/8"],
		["10.0.0.1/8", "0a000000/8 cleared"],
		["10.0.10.255/25", "0a000a80/25 cleared"],
		["10.0.10.7", "0a000a07/32"],
		["0.0.0.0/0", "00000000/0"],
		["10.0.10.7/0", "00000000/0 cleared"],
		["2001:db8::/32", `${DB8}${zero(12)}/32`],
		["2001:db8::1/127", `${DB8}${zero(12)}/127 cleared`],
		["2001:db8::1", `${DB8}${zero(11)}01/128`],
		["::ffff:198.51.100.0/120", "c6336400/24"],
		["::ffff:198.51.100.7/96", "00000000/0 cleared"],
		["::ffff:198.51.100.7", "c6336407/32"],
		["::ffff:198.51.100.0/95", `${zero(10)}fffe00000000/95 cleared`],
		["64:ff9b::198.51.100.0/120", `0064ff9b${zero(8)}c6336400/120`],
		["10.0.0.0/33", null],
		["2001:db8::/129", null],
		["10.0.0.0/08", null],
		["10.0.0.0/", null],
		["10.0.0.0/8/8", null],
		["10.0.0.0/-1", null],
		["10.0.0.0/ 8", null],
		["10.0.0.0/1e1", null],
		["10.0.0.256/8", null],
		["fe80::1%eth0/64", null]
	])("reads '%s' as %s", (text, expected) => {
		expect(shown(wire.address.range(text))).toBe(expected);
	});

	it("answers null for anything but a string", () => {
		for (const value of [undefined, null, 7, {}, ["10.0.0.0/8"]]) expect(outcome(() => wire.address.range(value))).toBeNull();
	});
});

describe("address.holds", () => {
	it.each([
		["10.0.0.0/8", "10.255.255.255", true],
		["10.0.0.0/8", "11.0.0.0", false],
		["10.0.10.128/25", "10.0.10.128", true],
		["10.0.10.128/25", "10.0.10.127", false],
		["10.0.10.7", "10.0.10.7", true],
		["10.0.10.7", "10.0.10.6", false],
		["0.0.0.0/0", "203.0.113.9", true],
		["0.0.0.0/0", "2001:db8::1", false],
		["::/0", "198.51.100.7", false],
		["2001:db8::/32", "2001:db8:ffff::1", true],
		["2001:db8::/32", "2001:db9::", false]
	])("%s holds %s: %s", (range, address, expected) => {
		expect(wire.address.holds(wire.address.range(range), of(address))).toBe(expected);
	});

	it("reads only the prefix of a range's own address", () => {
		expect(wire.address.holds({ octets: of("10.0.10.200"), length: 24 }, of("10.0.10.1"))).toBe(true);
	});

	it("refuses a range that is none", () => {
		const address = of("10.0.10.1");
		for (const range of [null, "10.0.0.0/8", { octets: address, length: 33 }, { octets: address, length: -1 }, { octets: address, length: 1.5 }, { octets: [10, 0, 0, 0], length: 8 }])
			expect(outcome(() => wire.address.holds(range, address))).toBe("VALUE_OUT_OF_RANGE");
	});
});

describe("what is no address", () => {
	/** A Uint8Array of `size` octets that says it has `length`. */
	const sized = (size, length) => Object.defineProperty(new Uint8Array(size), "length", { value: length });
	const NONE = () => [new Uint8Array(0), new Uint8Array(3), new Uint8Array(5), new Uint8Array(17), [10, 0, 0, 1], "10.0.0.1", null, new DataView(new ArrayBuffer(4)), new Uint16Array(4), sized(5, 4)];

	it.each([
		["holds", (value) => wire.address.holds({ octets: of("10.0.0.0"), length: 8 }, value)],
		["inner", (value) => wire.address.inner(value)],
		["standard", (value) => wire.address.standard(value)],
		["private", (value) => wire.address.private(value)]
	])("%s refuses it", (_leaf, call) => {
		expect(NONE().map((value) => outcome(() => call(value)))).toEqual(NONE().map(() => "VALUE_OUT_OF_RANGE"));
	});

	it("an own length, fixed or changing, changes no answer", () => {
		const range = wire.address.range("10.0.0.0/8");
		for (const right of [0, 1]) {
			/** The octets of `text` with a `length` that is right the first `right` times it is read, and `then` afterwards. */
			const lying = (text, then) => {
				const octets = of(text);
				const { length } = octets;
				let reads = 0;
				return Object.defineProperty(octets, "length", { get: () => (reads++ < right ? length : then) });
			};
			expect(outcome(() => wire.address.private(lying("10.0.10.5", 16)))).toBe(true);
			expect(outcome(() => wire.address.standard(lying("10.0.10.5", 16)))).toBe(true);
			expect(outcome(() => wire.address.holds(range, lying("10.0.10.5", 16)))).toBe(true);
			// the first four octets of a00:a05:: are 10.0.10.5
			expect(outcome(() => wire.address.holds(range, lying("a00:a05::", 4)))).toBe(false);
		}
	});

	it("a range is read once, and one that throws is refused", () => {
		let reads = 0;
		const widening = {
			octets: of("10.0.10.0"),
			get length() {
				return reads++ === 0 ? 24 : 0;
			}
		};
		expect(outcome(() => wire.address.holds(widening, of("203.0.113.9")))).toBe(false);
		const throwing = {
			get octets() {
				throw new Error("not a range");
			},
			length: 8
		};
		expect(outcome(() => wire.address.holds(throwing, of("10.0.10.5")))).toBe("VALUE_OUT_OF_RANGE");
	});

	it("the leaves leave the octets as they were", () => {
		for (const text of ["10.0.10.5", "::ffff:10.0.10.5", "2002:a00:a05::1"]) {
			const octets = of(text);
			const before = hex(octets);
			const range = wire.address.range(text);
			wire.address.inner(octets);
			wire.address.holds(range, octets);
			wire.address.standard(octets);
			wire.address.private(octets);
			expect(hex(octets)).toBe(before);
		}
	});
});

describe("address.standard", () => {
	const ONES = "ffff:ffff:ffff:ffff:ffff:ffff:ffff";
	it.each([
		["10.0.0.0/8", "9.255.255.255", "10.0.0.0", "10.255.255.255", "11.0.0.0"],
		["172.16.0.0/12", "172.15.255.255", "172.16.0.0", "172.31.255.255", "172.32.0.0"],
		["192.168.0.0/16", "192.167.255.255", "192.168.0.0", "192.168.255.255", "192.169.0.0"],
		["127.0.0.0/8", "126.255.255.255", "127.0.0.0", "127.255.255.255", "128.0.0.0"],
		["169.254.0.0/16", "169.253.255.255", "169.254.0.0", "169.254.255.255", "169.255.0.0"],
		["100.64.0.0/10", "100.63.255.255", "100.64.0.0", "100.127.255.255", "100.128.0.0"],
		["::1/128", "::", "::1", "::1", "::2"],
		["fe80::/10", `fe7f:${ONES}`, "fe80::", `febf:${ONES}`, "fec0::"],
		["fc00::/7", `fbff:${ONES}`, "fc00::", `fdff:${ONES}`, "fe00::"]
	])("holds exactly %s", (_range, before, first, last, after) => {
		const answers = [before, first, last, after];
		expect(answers.map((text) => wire.address.standard(of(text)))).toEqual([false, true, true, false]);
		expect(answers.map((text) => wire.address.private(of(text)))).toEqual([false, true, true, false]);
	});

	it("does not look inside another form", () => {
		for (const text of ["::ffff:10.0.10.5", "64:ff9b::10.0.10.5", "2002:a00:a05::"]) expect(wire.address.standard(of(text)), text).toBe(false);
	});
});

describe("address.private", () => {
	it.each([
		["::ffff:10.0.10.5", true],
		["::ffff:203.0.113.9", false],
		["64:ff9b::10.0.10.5", true],
		["64:ff9b::203.0.113.9", false],
		["2002:a00:a05::", true],
		["2002:cb00:7109::", false],
		["64:ff9b:1::1", true],
		["64:ff9b:1:ffff:ffff:ffff:ffff:ffff", true],
		["64:ff9b:2::1", false],
		["::10.0.10.5", false],
		["10.0.10.5", true],
		["203.0.113.9", false],
		["2001:db8::1", false]
	])("%s is private: %s", (text, expected) => {
		expect(wire.address.private(of(text))).toBe(expected);
	});
});

// The inputs of rows that answer these questions today; their 192.0.2.0/24 is written here as 198.51.100.0/24.
describe("against those who answer today", () => {
	// digby-ext-zones 1ea295b, tests/zones/private.test.vitest.mjs 105-116 (isPrivate over two ranges)
	it("answers as the rows of zones' isPrivate do", () => {
		const table = ["198.51.100.0/24", "2001:db8:1::/48"].map((text) => wire.address.range(text));
		const inTable = (text) => table.some((range) => wire.address.holds(range, of(text)));
		for (const [text, expected] of [
			["198.51.100.0", true],
			["198.51.100.255", true],
			["198.51.101.1", false],
			["203.0.113.1", false],
			["2001:db8:1::5", true],
			["2001:db8:2::5", false]
		])
			expect(inTable(text), text).toBe(expected);
	});

	// digby-ext-views e164d70, tests/views/cidr.test.vitest.mjs 324-336 (contains); its inner CIDRs of one address
	it("answers as the rows of views' contains do for one address", () => {
		const range = wire.address.range("198.51.100.0/24");
		expect(wire.address.holds(range, of("198.51.100.53"))).toBe(true);
		expect(wire.address.holds(range, of("203.0.113.0"))).toBe(false);
		expect(wire.address.holds(range, of("2001:db8::"))).toBe(false);
	});
});

describe("address.holds over random ranges", () => {
	it("agrees with BigInt arithmetic over 2000 random pairs", () => {
		const g = prng(0x122122);
		const probe = prng(0x122122);
		const first = [probe.next(), probe.next()];
		let previous = probe.next();
		let repeats = 0;
		for (let i = 0; i < 200_000; i++) {
			const now = probe.next();
			if (previous === first[0] && now === first[1]) repeats++;
			previous = now;
		}
		expect(repeats).toBe(0);

		const value = (octets) => BigInt(`0x${hex(octets)}`);
		const seen = new Set();
		let inside = 0;
		let wholeFault = 0;
		const wrong = [];
		for (let i = 0; i < 2000; i++) {
			const size = g.pick([4, 16]);
			const range = { octets: g.bytes(size, size), length: g.int(0, size * 8) };
			let octets = Uint8Array.from(range.octets);
			// one bit turned, on either side of the prefix
			const bit = g.int(0, size * 8 - 1);
			octets[bit >> 3] ^= 0x80 >> (bit & 7);
			if (g.chance(0.2)) octets = g.bytes(size, size);
			const want = (value(range.octets) ^ value(octets)) >> BigInt(size * 8 - range.length) === 0n;
			seen.add(`${hex(range.octets)}/${range.length} ${hex(octets)}`);
			if (want) inside++;
			if (wire.address.holds(range, octets) !== want) wrong.push([hex(range.octets), range.length, hex(octets), want]);
			const whole = range.length >> 3;
			if ((hex(range.octets.subarray(0, whole)) === hex(octets.subarray(0, whole))) !== want) wholeFault++;
		}
		console.log(`address random run: ${seen.size} different pairs, ${inside} inside; a whole-octet fault differs on ${wholeFault}`);
		expect(wrong.slice(0, 5)).toEqual([]);
		expect(seen.size).toBeGreaterThan(1900);
		expect(inside).toBeGreaterThan(300);
		expect(2000 - inside).toBeGreaterThan(300);
		expect(wholeFault).toBeGreaterThan(0);
	});
});

describe("the address leaves are published to peers", () => {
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
		const got = await host.run(() => {
			const address = node().address;
			const octets = address.octets("::ffff:10.0.10.5");
			return [
				octets.length,
				address.inner(octets).form,
				address.range("10.0.0.1/8").exact,
				address.holds(address.range("10.0.0.0/8"), address.octets("10.0.10.5")),
				address.standard(octets),
				address.private(octets)
			];
		});
		expect(got).toEqual([16, "mapped", false, true, false, true]);
	});
});
