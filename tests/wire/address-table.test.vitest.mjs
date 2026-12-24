/**
 *
 *	@Project: @cldmv/digby-ext-wire
 *	@Filename: tests/wire/address-table.test.vitest.mjs
 *	@Date: 2026-12-23T23:51:25-08:00 (1798098685)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-12-23T23:51:25-08:00 (1798098685)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

/**
 * @fileoverview Writing an address, and the most specific of several ranges (CLDMV/digby#122): address.text and
 * address.table, through the composed api.
 */

import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { composeTestHost } from "@cldmv/rummage/testing";
import { self } from "@cldmv/rummage/runtime";
import { prng } from "../helpers/wire-gen.mjs";

const req = createRequire(import.meta.url);
const slothlet = (await import(createRequire(req.resolve("@cldmv/rummage/package.json")).resolve("@cldmv/slothlet"))).default;
const { wire } = await slothlet({ base: fileURLToPath(new URL("../../src/api/", import.meta.url)), mode: "eager" });

const of = (text) => wire.address.octets(text);
const hex = (bytes) => Buffer.from(bytes).toString("hex");
/** A table entry over the range written as `text`. */
const entry = (text) => ({ range: wire.address.range(text), text });
/** The text of the entry each address finds, or null. */
const found = (table, addresses) => addresses.map((text) => table.find(of(text))?.text ?? null);
const ONES = "ffff:ffff:ffff:ffff";

describe("address.table", () => {
	it("row 1: the longest IPv4 range holding the address wins, whatever the order of the list", () => {
		const list = ["10.0.0.0/16", "10.0.10.0/24", "10.0.10.128/25"].map(entry);
		for (const entries of [list, [...list].reverse()]) {
			const table = wire.address.table(entries);
			expect(found(table, ["10.0.10.200", "10.0.10.5", "10.0.99.1", "10.1.0.1"])).toEqual(["10.0.10.128/25", "10.0.10.0/24", "10.0.0.0/16", null]);
		}
	});

	it("row 2: the longest IPv6 range holding the address wins, whatever the order of the list", () => {
		const list = ["2001:db8::/32", "2001:db8:1::/48", "2001:db8:1:2::/64", "2001:db8:1:2::5/128"].map(entry);
		for (const entries of [list, [...list].reverse()]) {
			const table = wire.address.table(entries);
			expect(found(table, ["2001:db8:1:2::5", "2001:db8:1:2::6", "2001:db8:1:3::1", "2001:db8:2::1", "2001:db9::1"])).toEqual([
				"2001:db8:1:2::5/128",
				"2001:db8:1:2::/64",
				"2001:db8:1::/48",
				"2001:db8::/32",
				null
			]);
		}
	});

	it("row 3: the first and last address of a range are in it and the ones beside them are not", () => {
		const edges = [
			["0.0.0.0/0", null, "0.0.0.0", "255.255.255.255", null],
			["128.0.0.0/1", "127.255.255.255", "128.0.0.0", "255.255.255.255", null],
			["10.0.0.0/8", "9.255.255.255", "10.0.0.0", "10.255.255.255", "11.0.0.0"],
			["10.0.10.128/25", "10.0.10.127", "10.0.10.128", "10.0.10.255", "10.0.11.0"],
			["10.0.10.6/31", "10.0.10.5", "10.0.10.6", "10.0.10.7", "10.0.10.8"],
			["10.0.10.7/32", "10.0.10.6", "10.0.10.7", "10.0.10.7", "10.0.10.8"],
			["::/0", null, "::", `${ONES}:${ONES}`, null],
			["2001:db8:0:2::/63", `2001:db8:0:1:${ONES}`, "2001:db8:0:2::", `2001:db8:0:3:${ONES}`, "2001:db8:0:4::"],
			["2001:db8:0:1::/64", `2001:db8::${ONES}`, "2001:db8:0:1::", `2001:db8:0:1:${ONES}`, "2001:db8:0:2::"],
			["2001:db8:0:1:8000::/65", "2001:db8:0:1:7fff:ffff:ffff:ffff", "2001:db8:0:1:8000::", `2001:db8:0:1:${ONES}`, "2001:db8:0:2::"],
			["2001:db8::5/128", "2001:db8::4", "2001:db8::5", "2001:db8::5", "2001:db8::6"]
		];
		for (const [range, ...addresses] of edges) {
			const table = wire.address.table([entry(range)]);
			const answers = addresses.map((text) => (text === null ? null : table.find(of(text)) !== null));
			const want = addresses.map((text, i) => (text === null ? null : i === 1 || i === 2));
			expect(answers, range).toEqual(want);
		}
	});

	it("row 4: of two entries with one range the first is found, as the same object", () => {
		for (const [one, two, address] of [
			["10.0.10.0/24", "10.0.10.9/24", "10.0.10.5"],
			["2001:db8::/32", "2001:db8::1/32", "2001:db8::5"]
		]) {
			const first = entry(one);
			const second = entry(two);
			expect(wire.address.table([first, second]).find(of(address))).toBe(first);
			expect(wire.address.table([second, first]).find(of(address))).toBe(second);
		}
	});

	it("row 5: over random tables, find is the longest range holding the address by BigInt arithmetic, and holds agrees", () => {
		const probe = prng(0x122129);
		const first = [probe.next(), probe.next()];
		let previous = probe.next();
		let repeats = 0;
		for (let i = 0; i < 300_000; i++) {
			const now = probe.next();
			if (previous === first[0] && now === first[1]) repeats++;
			previous = now;
		}
		expect(repeats).toBe(0);

		const g = prng(0x122129);
		const big = (octets) => BigInt(`0x${hex(octets)}`);
		const octetsOf = (value, size) => Uint8Array.from(Buffer.from(value.toString(16).padStart(size * 2, "0"), "hex"));
		/** Whether the first `length` bits of both are the same. */
		const same = (range, address, length) => (range.value ^ address.value) >> BigInt(range.size * 8 - length) === 0n;
		const holds = (range, address) => range.size === address.size && same(range, address, range.length);
		/** The entry a plain walk of the list finds: the longest holding range, the earlier one of two alike. */
		const longest = (ranges, address, { inside = holds, wins = (a, b) => a > b } = {}) => {
			let best = null;
			for (const range of ranges) if (inside(range, address) && (best === null || wins(range.length, best.length))) best = range;
			return best === null ? null : best.entry;
		};
		const flipped = (octets, bits) => {
			const out = Uint8Array.from(octets);
			for (let n = 0; n < bits; n++) {
				const bit = g.int(0, out.length * 8 - 1);
				out[bit >> 3] ^= 0x80 >> (bit & 7);
			}
			return out;
		};

		const tables = new Set();
		const addresses = new Set();
		const wrong = [];
		let hits = 0;
		let misses = 0;
		let edges = 0;
		let tieFault = 0;
		let maskFault = 0;
		for (let t = 0; t < 500; t++) {
			const roots = [g.bytes(4, 4), g.bytes(4, 4), g.bytes(16, 16), g.bytes(16, 16)];
			const ranges = [];
			for (let n = g.int(1, 30); n > 0; n--) {
				let octets;
				let length;
				if (ranges.length > 0 && g.chance(0.1)) {
					const again = g.pick(ranges);
					octets = Uint8Array.from(again.octets);
					length = again.length;
				} else {
					octets = flipped(g.pick(roots), g.int(0, 2));
					length = g.int(0, octets.length * 8);
				}
				ranges.push({ octets, length, size: octets.length, value: big(octets), entry: { range: { octets, length } } });
			}
			tables.add(ranges.map((r) => `${hex(r.octets)}/${r.length}`).join(" "));
			const table = wire.address.table(ranges.map((r) => r.entry));
			for (let a = 0; a < 40; a++) {
				const range = g.pick(ranges);
				const shift = BigInt(range.size * 8 - range.length);
				const low = (range.value >> shift) << shift;
				let octets;
				if (a % 4 === 0) {
					octets = octetsOf(g.chance(0.5) ? low : low | ((1n << shift) - 1n), range.size);
					edges++;
				} else if (a % 4 === 1) {
					octets = octetsOf(low | (big(g.bytes(range.size, range.size)) & ((1n << shift) - 1n)), range.size);
				} else if (a % 4 === 2) {
					octets = flipped(range.octets, 1);
				} else {
					const size = g.pick([4, 16]);
					octets = g.bytes(size, size);
				}
				const address = { size: octets.length, value: big(octets) };
				addresses.add(hex(octets));
				for (const r of ranges) {
					if (wire.address.holds(r.entry.range, octets) !== holds(r, address)) wrong.push(["holds", hex(r.octets), r.length, hex(octets)]);
				}
				const want = longest(ranges, address);
				const got = table.find(octets);
				if (got === null) misses++;
				else hits++;
				if (got !== want) wrong.push(["find", t, hex(octets), want?.range.length ?? null, got?.range.length ?? null]);
				if (got !== longest(ranges, address, { wins: (x, y) => x >= y })) tieFault++;
				const short = (r, x) => r.size === x.size && same(r, x, Math.max(0, r.length - 1));
				if (got !== longest(ranges, address, { inside: short })) maskFault++;
			}
		}
		console.log(
			`table random run: ${tables.size} different tables, ${addresses.size} different addresses, ${edges} on an edge, ${hits} found, ${misses} not; a wrong tie differs on ${tieFault}, a mask one bit short on ${maskFault}`
		);
		expect(wrong.slice(0, 5)).toEqual([]);
		expect(tables.size).toBeGreaterThan(490);
		expect(addresses.size).toBeGreaterThan(12_000);
		expect(edges).toBe(5000);
		expect(hits).toBeGreaterThan(2000);
		expect(misses).toBeGreaterThan(500);
		expect(tieFault).toBeGreaterThan(0);
		expect(maskFault).toBeGreaterThan(0);
	}, 300_000);

	it("row 6: an IPv4 address is in no IPv6 range and the other way round, a mapped one included", () => {
		expect(wire.address.table([entry("::/0")]).find(of("10.0.10.5"))).toBeNull();
		expect(wire.address.table([entry("0.0.0.0/0")]).find(of("2001:db8::1"))).toBeNull();
		expect(wire.address.table([entry("10.0.10.0/24")]).find(of("::ffff:10.0.10.5"))).toBeNull();
	});

	it("row 7: changing the list or a range after the table is made changes nothing", () => {
		const one = entry("10.0.10.0/24");
		const two = entry("2001:db8::/32");
		const list = [one, two];
		const table = wire.address.table(list);
		const ask = () => ["10.0.10.200", "10.0.20.1", "2001:db8::1"].map((text) => table.find(of(text)));
		const before = ask();
		expect(before).toEqual([one, null, two]);
		one.range.octets[2] = 20;
		two.range = wire.address.range("10.0.0.0/8");
		list.length = 0;
		list.push(entry("10.0.20.0/25"));
		ask().forEach((answer, i) => expect(answer, `answer ${i}`).toBe(before[i]));
	});

	it("row 8: a bad list, entry or address is refused VALUE_OUT_OF_RANGE, an entry by its position", () => {
		// the leaves are there and accept what is good
		expect(wire.address.table([]).find(of("10.0.10.5"))).toBeNull();
		expect(wire.address.text(of("10.0.10.5"))).toBe("10.0.10.5");

		/** "accepted", or what was thrown: the codec's code, and "at 1" when the text names entry 1. */
		const refusal = (fn) => {
			try {
				fn();
				return "accepted";
			} catch (err) {
				if (err?.name !== "WireError") return `other: ${err?.name}`;
				return err.message.includes("entry 1 ") ? `${err.code} at 1` : err.code;
			}
		};
		const revoked = () => {
			const { proxy, revoke } = Proxy.revocable({}, {});
			revoke();
			return proxy;
		};
		const thrower = () => {
			throw new Error("not to be read");
		};
		const octets = of("10.0.10.0");
		const good = () => entry("10.0.10.0/24");
		const bad = [
			["nothing", undefined],
			["null", null],
			["a number", 7],
			["an empty object", {}],
			["a null range", { range: null }],
			["a range in text", { range: "10.0.0.0/8" }],
			["an empty range", { range: {} }],
			["no length", { range: { octets } }],
			["a list of numbers", { range: { octets: [10, 0, 0, 0], length: 8 } }],
			["three octets", { range: { octets: new Uint8Array(3), length: 8 } }],
			["shared memory", { range: { octets: new Uint8Array(new SharedArrayBuffer(4)), length: 8 } }],
			["a length too long", { range: { octets, length: 33 } }],
			["a negative length", { range: { octets, length: -1 } }],
			["a fraction", { range: { octets, length: 1.5 } }],
			["a length in text", { range: { octets, length: "8" } }],
			["a revoked proxy", revoked()],
			["a revoked range", { range: revoked() }],
			["a proxy that throws", new Proxy({}, { get: thrower })],
			["a range that throws", Object.defineProperty({}, "range", { get: thrower })],
			["octets that throw", { range: Object.defineProperty({ length: 8 }, "octets", { get: thrower }) }],
			["a length that throws", { range: Object.defineProperty({ octets }, "length", { get: thrower }) }]
		];
		expect(bad.map(([what, value]) => [what, refusal(() => wire.address.table([good(), value]))])).toEqual(bad.map(([what]) => [what, "VALUE_OUT_OF_RANGE at 1"]));
		// eslint-disable-next-line no-sparse-arrays
		expect(refusal(() => wire.address.table([good(), , good()]))).toBe("VALUE_OUT_OF_RANGE at 1");

		const lists = [
			["nothing", undefined],
			["null", null],
			["an object", {}],
			["a length alone", { length: 0 }],
			["a number", 7],
			["a text", "10.0.0.0/8"],
			["a set", new Set()],
			["a revoked proxy", revoked()],
			["a proxy that throws", new Proxy([], { get: thrower })]
		];
		expect(lists.map(([what, value]) => [what, refusal(() => wire.address.table(value))])).toEqual(lists.map(([what]) => [what, "VALUE_OUT_OF_RANGE"]));

		const table = wire.address.table([good()]);
		const addresses = [
			["nothing", undefined],
			["null", null],
			["a text", "10.0.10.5"],
			["a list of numbers", [10, 0, 10, 5]],
			["no octets", new Uint8Array(0)],
			["three octets", new Uint8Array(3)],
			["five octets", new Uint8Array(5)],
			["seventeen octets", new Uint8Array(17)],
			["wider numbers", new Uint16Array(4)],
			["a data view", new DataView(new ArrayBuffer(4))],
			["an object", {}],
			["a revoked proxy", revoked()]
		];
		const want = addresses.map(([what]) => [what, "VALUE_OUT_OF_RANGE"]);
		expect(addresses.map(([what, value]) => [what, refusal(() => table.find(value))])).toEqual(want);
		expect(addresses.map(([what, value]) => [what, refusal(() => wire.address.text(value))])).toEqual(want);

		// shared memory keeps the codec's own code for it, as in address.holds
		const shared = new Uint8Array(new SharedArrayBuffer(4));
		expect(refusal(() => table.find(shared))).toBe("NOT_CLONEABLE");
		expect(refusal(() => wire.address.text(shared))).toBe("NOT_CLONEABLE");
	});
});

describe("address.text", () => {
	it("row 9: writes the codec's form, which reads back as the same octets", () => {
		const table = [
			["10.0.10.5", "10.0.10.5"],
			["0.0.0.0", "0.0.0.0"],
			["255.255.255.255", "255.255.255.255"],
			["2001:0DB8:0000:0000:0000:0000:0000:0005", "2001:db8::5"],
			["2001:db8:0:1:1:1:1:1", "2001:db8:0:1:1:1:1:1"],
			["2001:db8:0:0:1:0:0:1", "2001:db8::1:0:0:1"],
			["2001:0:0:1:0:0:0:1", "2001:0:0:1::1"],
			["::", "::"],
			["::1", "::1"],
			["fe80:0:0:0:0:0:0:0", "fe80::"],
			// 16 octets stay IPv6, written as the codec writes any
			["::ffff:10.0.10.5", "::ffff:a00:a05"]
		];
		expect(table.map(([text]) => wire.address.text(of(text)))).toEqual(table.map(([, written]) => written));

		const g = prng(0x1221290);
		const seen = new Set();
		const wrong = [];
		for (let i = 0; i < 2000; i++) {
			const octets = g.bytes(i % 2 === 0 ? 4 : 16, i % 2 === 0 ? 4 : 16);
			// many zero groups, so that runs of every length turn up
			if (octets.length === 16) for (let at = 0; at < 16; at += 2) if (g.chance(0.5)) octets.fill(0, at, at + 2);
			seen.add(hex(octets));
			const back = of(wire.address.text(octets));
			if (back === null || hex(back) !== hex(octets)) wrong.push(hex(octets));
		}
		console.log(`text random run: ${seen.size} different addresses`);
		expect(wrong.slice(0, 5)).toEqual([]);
		expect(seen.size).toBeGreaterThan(1900);
	});
});

describe("the table and the text leaf for a peer", () => {
	let host;
	beforeAll(async () => {
		host = await composeTestHost({ ext: new URL("../..", import.meta.url), store: null, app: "digby" });
	}, 300_000);
	afterAll(() => host?.close());

	/** Run `fn` on its own, from a timer, outside any call. */
	const later = (fn) => new Promise((resolve, reject) => setTimeout(() => {
		try {
			resolve(fn());
		} catch (err) {
			reject(err);
		}
	}, 0));

	it("row 10: find works on the returned table, again and outside any call, and gives the caller's own object", async () => {
		const own = entry("10.0.10.0/24");
		const table = wire.address.table([own]);
		const octets = of("10.0.10.5");
		expect(table.find(octets)).toBe(own);
		expect(table.find(octets)).toBe(own);
		expect(await later(() => table.find(octets))).toBe(own);

		const mount = ["wire", "ext.digby.wire", "ext.wire"].find((p) => {
			try {
				return host.leaf(`${p}.decode`) !== undefined;
			} catch {
				return false;
			}
		});
		const node = () => mount.split(".").reduce((v, s) => v[s], self);
		const peer = await host.run(() => {
			const address = node().address;
			const entry = { range: address.range("10.0.10.0/24") };
			return { entry, table: address.table([entry]), octets: address.octets("10.0.10.5"), text: address.text(address.octets("2001:db8::5")) };
		});
		expect(peer.text).toBe("2001:db8::5");
		expect(peer.table.find(peer.octets)).toBe(peer.entry);
		expect(peer.table.find(peer.octets)).toBe(peer.entry);
		expect(await later(() => peer.table.find(peer.octets))).toBe(peer.entry);
	});
});
