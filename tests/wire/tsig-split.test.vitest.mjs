/**
 *
 *	@Project: @cldmv/digby-ext-wire
 *	@Filename: tests/wire/tsig-split.test.vitest.mjs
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
 * @fileoverview tsig.split and tsig.variables (CLDMV/digby#27), through the composed api.
 *
 * The messages in ../fixtures/tsig.min.json were signed by BIND and by Knot DNS and captured between each and its own
 * client. Their MACs are computed here with node:crypto over what the two leaves give, and compared with what the other
 * program sent: nothing of this codec had a part in signing them.
 */

import { Buffer } from "node:buffer";
import { createHmac } from "node:crypto";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";
import { inflateSync } from "node:zlib";
import { describe, expect, it } from "vitest";
import manifest from "../../rummage.manifest.mjs";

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

// Each message of the fixture names its own form: `hex` holds its octets as hex digits (the messages up to 4096 octets),
// `deflate` holds them zlib-deflated and then in base64 (the longer ones, the transfers', which would not fit as hex).
const octets = (message) => {
	if ((message.hex === undefined) === (message.deflate === undefined)) throw new Error("a fixture message holds either hex or deflate");
	return Uint8Array.from(message.hex === undefined ? inflateSync(Buffer.from(message.deflate, "base64")) : Buffer.from(message.hex, "hex"));
};
const ENTRIES = JSON.parse(readFileSync(new URL("../fixtures/tsig.min.json", import.meta.url), "utf8")).map((entry) => ({
	...entry,
	name: `${entry.program} ${entry.kind} ${entry.algorithm}`,
	messages: entry.messages.map((m) => ({ from: m.from, data: octets(m) }))
}));
const SIGNED_ERRORS = { "wrong-secret": 16, "unknown-key": 17 };

const digest = (entry, parts) => {
	const hmac = createHmac(entry.algorithm.replace("hmac-", ""), Buffer.from(entry.secret, "base64"));
	for (const part of parts) hmac.update(part);
	return hmac.digest("hex");
};
/** A MAC as it goes into the digest of the message after it: its length, then its octets (RFC 8945 4.3.1). */
const prior = (mac) => Uint8Array.from([mac.length >> 8, mac.length & 0xff, ...mac]);

/**
 * The question of an entry and the first reply to it: what our digest gives against what arrived.
 * @param {object} entry
 * @param {(data: Uint8Array) => Uint8Array} [change] - applied to each message before it is split
 */
const firstTwo = (entry, change = (data) => data) => {
	const [question, reply] = entry.messages;
	const asked = wire.tsig.split(change(question.data));
	const answered = wire.tsig.split(change(reply.data));
	const out = [{ what: `${entry.name}: question`, got: digest(entry, [asked.unsigned, wire.tsig.variables(asked.record)]), sent: hex(asked.record.data.mac), found: asked }];
	// an error about the key or the MAC is not signed (RFC 8945 5.3.2)
	if (!(entry.kind in SIGNED_ERRORS))
		out.push({
			what: `${entry.name}: reply`,
			got: digest(entry, [prior(asked.record.data.mac), answered.unsigned, wire.tsig.variables(answered.record)]),
			sent: hex(answered.record.data.mac),
			found: answered
		});
	return out;
};

const TYPE_TSIG = 250;
const record = (over = {}, data = {}) => ({
	name: "key.example.com.",
	type: TYPE_TSIG,
	class: 255,
	ttl: 0,
	data: { algorithm: "hmac-sha256.", timeSigned: 0x010203040506, fudge: 300, mac: new Uint8Array(32), originalId: 0x1234, error: 0, otherData: new Uint8Array(0), ...data },
	...over
});
const message = (over = {}) => ({ id: 0x1234, flags: { rd: true }, rcode: 0, questions: [{ name: "example.com.", type: 6, class: 1 }], answers: [], authorities: [], additionals: [], ...over });
const address = { name: "ns.example.com.", type: 1, class: 1, ttl: 60, data: { address: "10.0.10.1" } };

/** A signed message of our own: `signed`, the octets before its TSIG and the TSIG's octets, its name uncompressed. */
const signedByUs = () => {
	const tsig = record();
	const capped = wire.messages.encode.capped(message(), { limit: 512, reserveTsig: wire.tsig.size(tsig) });
	const before = Uint8Array.from(capped.bytes);
	const signed = wire.tsig.append(capped, tsig);
	return { signed, before, tail: signed.slice(before.length), tsig };
};

const u16 = (v) => [v >> 8, v & 0xff];
const header = (qd, an, ns, ar) => [0x12, 0x34, 0x01, 0x00, ...u16(qd), ...u16(an), ...u16(ns), ...u16(ar)];
const label = (text) => [text.length, ...Buffer.from(text, "latin1")];

describe("tsig.split and tsig.variables (RFC 8945)", () => {
	it("every captured message of both programs: the MAC fits", () => {
		expect([...new Set(ENTRIES.map((e) => e.program))].sort()).toEqual(["BIND", "Knot DNS"]);
		expect(ENTRIES).toHaveLength(12);
		const checked = ENTRIES.flatMap((e) => firstTwo(e));
		expect(checked).toHaveLength(20);
		expect(checked.filter((c) => c.got !== c.sent).map((c) => c.what)).toEqual([]);
		// the capture holds what it says: an answer to a good key, and NOTAUTH to a bad one (RFC 8945 5.2)
		for (const entry of ENTRIES) expect(wire.decode(entry.messages[1].data).rcode, entry.name).toBe(entry.kind in SIGNED_ERRORS ? 9 : 0);
		for (const entry of ENTRIES.filter((e) => e.kind in SIGNED_ERRORS)) {
			// RFC 8945 5.2.1 says an unknown key is answered with an unsigned TSIG of error BADKEY; the captured Knot DNS
			// reply carries no TSIG at all
			if (entry.program === "Knot DNS" && entry.kind === "unknown-key") {
				expect(wire.tsig.split(entry.messages[1].data), entry.name).toBeNull();
				continue;
			}
			const { record: answered } = wire.tsig.split(entry.messages[1].data);
			expect(answered.data.mac, entry.name).toHaveLength(0);
			expect(answered.data.error, entry.name).toBe(SIGNED_ERRORS[entry.kind]);
		}
	});

	it("the later messages of both transfers: the MAC fits with timers", () => {
		const transfers = ENTRIES.filter((e) => e.kind === "axfr");
		expect(transfers).toHaveLength(2);
		for (const entry of transfers) {
			const [, first, ...later] = entry.messages;
			expect(later.length, entry.name).toBeGreaterThanOrEqual(2);
			let mac = wire.tsig.split(first.data).record.data.mac;
			let unsigned = [];
			let checked = 0;
			for (const [i, { data }] of later.entries()) {
				const found = wire.tsig.split(data);
				if (found === null) {
					unsigned.push(data);
					continue;
				}
				expect(digest(entry, [prior(mac), ...unsigned, found.unsigned, wire.tsig.variables(found.record, { timers: true })]), `${entry.name}: message ${i + 2}`).toBe(hex(found.record.data.mac));
				mac = found.record.data.mac;
				unsigned = [];
				checked++;
			}
			expect(checked, entry.name).toBeGreaterThanOrEqual(1);
			expect(unsigned, `${entry.name}: the last message is signed`).toEqual([]);
		}
	});

	it("an id changed on the way: the MAC still fits, and unsigned starts with the original id", () => {
		const change = (data) => {
			const out = data.slice();
			out[0] ^= 0xa5;
			out[1] ^= 0x5a;
			return out;
		};
		for (const entry of ENTRIES)
			for (const c of firstTwo(entry, change)) {
				expect(c.got, c.what).toBe(c.sent);
				expect((c.found.unsigned[0] << 8) | c.found.unsigned[1], c.what).toBe(c.found.record.data.originalId);
			}
	});

	it("compressed names: the octets before the TSIG are as they arrived", () => {
		const { tail } = signedByUs();
		const question = [...label("example"), ...label("com"), 0, ...u16(1), ...u16(1)];
		const rdata = (last) => [...u16(1), ...u16(1), 0, 0, 0, 60, 0, 4, 10, 0, 10, last];
		// the first owner written out where a pointer would do; the second pointing at "com" alone, then its own label
		// ahead of it: neither is what this encoder writes
		const written = [...label("example"), ...label("com"), 0, ...rdata(1)];
		const pointed = [...label("www"), 0xc0, 20, ...rdata(2)];
		const before = [...header(1, 2, 0, 0), ...question, ...written, ...pointed];
		const arrived = Uint8Array.from([...header(1, 2, 0, 1), ...before.slice(12), ...tail]);
		const found = wire.tsig.split(arrived);
		expect(hex(found.unsigned)).toBe(hex(before));
		expect(wire.decode(found.unsigned).answers.map((a) => a.name)).toEqual(["example.com.", "www.com."]);
	});

	it("a compressed TSIG name: the name is right and the cut is at the right octet", () => {
		const entry = ENTRIES.find((e) => e.kind === "soa" && e.key === "key256.example.com.");
		const arrived = entry.messages[0].data;
		const plain = wire.tsig.split(arrived);
		expect(plain.record.name).toBe("key256.example.com.");
		const rest = arrived.slice(arrived.length - 10 - wire.rdata.encode(TYPE_TSIG, plain.record.data).length);
		expect([rest[0], rest[1]]).toEqual([0, TYPE_TSIG]);
		// the question's name is "example.com." at offset 12: the key name is one label and a pointer to it
		const before = [...plain.unsigned];
		before[11] += 1;
		const made = Uint8Array.from([...before, ...label("key256"), 0xc0, 12, ...rest]);
		const found = wire.tsig.split(made);
		expect(found.record.name).toBe("key256.example.com.");
		expect(hex(found.unsigned)).toBe(hex(plain.unsigned));
	});

	it("mixed case in the key and algorithm name: the variables of the lower case", () => {
		const lower = record({}, { error: 18, otherData: Uint8Array.from([0, 0, 1, 2, 3, 4]) });
		const mixed = record({ name: "KeY.Example.COM." }, { error: 18, otherData: lower.data.otherData, algorithm: "HMAC-Sha256." });
		const names = (...labels) => hex([...labels.flatMap(label), 0]);
		const full = `${names("key", "example", "com")}00ff00000000${names("hmac-sha256")}010203040506012c00120006000001020304`;
		expect(hex(wire.tsig.variables(lower))).toBe(full);
		expect(hex(wire.tsig.variables(mixed))).toBe(full);
		expect(hex(wire.tsig.variables(mixed, { timers: false }))).toBe(full);
		expect(hex(wire.tsig.variables(mixed, { timers: true }))).toBe("010203040506012c");
	});

	it("no TSIG: null", () => {
		expect(wire.tsig.split(wire.encode(message()))).toBeNull();
		expect(wire.tsig.split(wire.encode(message({ questions: [] })))).toBeNull();
		expect(wire.tsig.split(wire.encode(message({ additionals: [address] })))).toBeNull();
		expect(wire.tsig.split(wire.encode(message({ edns: { udpSize: 1232 } })))).toBeNull();
		expect(wire.tsig.split(wire.encode(message({ additionals: [address], edns: { udpSize: 1232 } })))).toBeNull();
	});

	it("a TSIG not last, in another section or twice: the decoder's error", () => {
		const { tail } = signedByUs();
		const question = [...label("example"), ...label("com"), 0, ...u16(6), ...u16(1)];
		const a = [0, ...u16(1), ...u16(1), 0, 0, 0, 60, 0, 4, 10, 0, 10, 1];
		const cases = {
			"not last": [...header(1, 0, 0, 2), ...question, ...tail, ...a],
			"in the answers": [...header(1, 1, 0, 0), ...question, ...tail],
			"in the authorities": [...header(1, 0, 1, 0), ...question, ...tail],
			twice: [...header(1, 0, 0, 2), ...question, ...tail, ...tail]
		};
		for (const [what, list] of Object.entries(cases)) {
			const data = Uint8Array.from(list);
			expect(code(() => wire.tsig.split(data)), what).toBe("TSIG_MISPLACED");
			expect(code(() => wire.decode(data)), what).toBe("TSIG_MISPLACED");
		}
	});

	it("another class or TTL: BAD_RDATA, while decode takes it", () => {
		const { signed, before, tsig } = signedByUs();
		// behind the owner name: type, class, TTL
		const at = before.length + wire.domain.octets(tsig.name).length;
		for (const [what, offset, value] of [
			["class IN", at + 3, 1],
			["TTL 1", at + 7, 1],
			["TTL 0x80000000", at + 4, 0x80]
		]) {
			const data = signed.slice();
			data[offset] = value;
			if (what === "class IN") data[at + 2] = 0;
			expect(code(() => wire.decode(data)), what).toBe("no error");
			expect(code(() => wire.tsig.split(data)), what).toBe("BAD_RDATA");
		}
		expect(wire.tsig.split(signed).record.class).toBe(255);
	});

	it("cut off anywhere: a WireError, never a result", () => {
		const entry = ENTRIES.find((e) => e.kind === "soa");
		for (const { data } of entry.messages.slice(0, 2))
			for (let length = 0; length < data.length; length++) expect(code(() => wire.tsig.split(data.slice(0, length))), `${length} of ${data.length}`).not.toBe("no error");
	});

	it("octets after the TSIG: TRAILING_DATA", () => {
		const { signed } = signedByUs();
		expect(code(() => wire.tsig.split(Uint8Array.from([...signed, 0])))).toBe("TRAILING_DATA");
	});

	it("the input is not changed, and unsigned does not follow a later change", () => {
		const { signed, before } = signedByUs();
		const input = signed.slice();
		const found = wire.tsig.split(input);
		expect(hex(input)).toBe(hex(signed));
		input.fill(0xee);
		expect(hex(found.unsigned)).toBe(hex(before));
		expect(hex(found.record.data.mac)).toBe("00".repeat(32));
	});

	it("variables refuses another type, class or TTL, a long time and a timers that is no boolean", () => {
		const bad = {
			"type A": record({ type: 1 }),
			"class IN": record({ class: 1 }),
			"no class": record({ class: undefined }),
			"TTL 1": record({ ttl: 1 }),
			"time over 48 bits": record({}, { timeSigned: 2 ** 48 })
		};
		for (const [what, value] of Object.entries(bad)) expect(code(() => wire.tsig.variables(value)), what).toBe("VALUE_OUT_OF_RANGE");
		for (const timers of [1, 0, "true", null, {}]) expect(code(() => wire.tsig.variables(record(), { timers })), String(JSON.stringify(timers))).toBe("VALUE_OUT_OF_RANGE");
		expect(code(() => wire.tsig.variables(record(), Object.create({ timers: true })))).toBe("VALUE_OUT_OF_RANGE");
		expect(wire.tsig.variables(record(), {})).toEqual(wire.tsig.variables(record()));
	});

	it("decode gives the members it gave before", () => {
		for (const entry of ENTRIES)
			for (const { data } of entry.messages) {
				const decoded = wire.decode(data);
				expect(Object.keys(decoded), entry.name).toEqual(["id", "flags", "rcode", "questions", "answers", "authorities", "additionals", "edns"]);
				const last = decoded.additionals.at(-1);
				if (last !== undefined) expect(Object.keys(last), entry.name).toEqual(["name", "type", "class", "ttl", "data"]);
			}
	});

	it("hostile values in every argument: only WireError", () => {
		// the values of surface.test.vitest.mjs
		const revokedProxy = (() => {
			const { proxy, revoke } = Proxy.revocable({}, {});
			revoke();
			return proxy;
		})();
		const throwingGet = new Proxy({}, { get() { throw new RangeError("get trap"); } });
		const throwingProto = new Proxy({}, { getPrototypeOf() { throw new RangeError("getPrototypeOf trap"); } });
		const throwingView = new Proxy(new Uint8Array([1, 2, 3, 4]), { get() { throw new RangeError("get trap"); } });
		const throwingNull = Object.defineProperty({}, "x", { get() { throw null; }, enumerable: true });
		const throwingSymbol = Object.defineProperty({}, "x", { get() { throw Symbol("boom"); }, enumerable: true });
		const throwingObject = Object.defineProperty({}, "x", { get() { throw { message: { toString() { throw new Error("boom"); } } }; }, enumerable: true });
		const sparse = new Array(100);
		sparse[0] = 1;
		const deep = [];
		let inner = deep;
		for (let i = 0; i < 64; i++) {
			inner.push([]);
			inner = inner[0];
		}
		let flips = 0;
		const hostiles = [
			revokedProxy,
			throwingGet,
			throwingProto,
			throwingView,
			throwingNull,
			throwingSymbol,
			throwingObject,
			{ toString: 1, valueOf: 1 },
			{ toString: null },
			Object.create(null),
			Symbol("nope"),
			() => {},
			10n,
			sparse,
			deep,
			{ get v() { return ++flips % 2 ? { x: 1 } : undefined; } },
			{ [Symbol.toPrimitive]() { throw null; } },
			new BigInt64Array(4),
			null,
			undefined
		];
		const entries = {
			"split(data)": (h) => wire.tsig.split(h),
			"variables(record)": (h) => wire.tsig.variables(h),
			"variables(record, options)": (h) => wire.tsig.variables(record(), h),
			"variables timers": (h) => wire.tsig.variables(record(), { timers: h }),
			...Object.fromEntries(["name", "type", "class", "ttl", "data"].map((k) => [`variables record.${k}`, (h) => wire.tsig.variables(record({ [k]: h }))])),
			...Object.fromEntries(["algorithm", "timeSigned", "fudge", "error", "otherData"].map((k) => [`variables data.${k}`, (h) => wire.tsig.variables(record({}, { [k]: h }))])),
			"compare(a, b) a": (h) => wire.serial.compare(h, 1),
			"compare(a, b) b": (h) => wire.serial.compare(1, h)
		};
		const escapes = [];
		for (const [what, call] of Object.entries(entries))
			for (const [i, value] of hostiles.entries()) {
				try {
					call(value);
				} catch (err) {
					if (!wire.errors.is(err)) escapes.push(`${what} with hostile value ${i}: ${err?.constructor?.name}: ${err?.message}`);
				}
			}
		expect(escapes).toEqual([]);
	});

	it("the manifest lists the three", () => {
		for (const leaf of ["tsig.split", "tsig.variables", "serial.compare"]) expect(manifest.public).toContain(leaf);
	});
});
