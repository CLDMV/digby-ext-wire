/**
 *
 *	@Project: @cldmv/digby-ext-wire
 *	@Filename: tests/wire/tsig-fuzz.test.vitest.mjs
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
 * @fileoverview A seeded run over tsig.split (CLDMV/digby#27): generated messages are signed with a made-up MAC through
 * messages.encode.capped and tsig.append and split again, whole and with changed octets.
 *
 * The seed is printed on every run. Replay with DIGBY_FUZZ_SEED=<seed>; DIGBY_FUZZ_ITERATIONS sets the count.
 */

import { Buffer } from "node:buffer";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { CLASS, TYPE } from "../../src/lib/constants.mjs";
import { genMessage, genName, genRdata, prng, seedFromEnv } from "../helpers/wire-gen.mjs";

const req = createRequire(import.meta.url);
const slothlet = (await import(createRequire(req.resolve("@cldmv/rummage/package.json")).resolve("@cldmv/slothlet"))).default;
const { wire } = await slothlet({ base: fileURLToPath(new URL("../../src/api/", import.meta.url)), mode: "eager" });

/** What a call gives, or the codec's code for its refusal; anything that is not the codec's own error is thrown on. */
const attempt = (fn) => {
	try {
		return { value: fn() };
	} catch (err) {
		if (!wire.errors.is(err)) throw err;
		return { code: err.code };
	}
};

const hex = (bytes) => Buffer.from(bytes).toString("hex");

const SEED = seedFromEnv("DIGBY_FUZZ_SEED");
const ITERATIONS = Number(process.env.DIGBY_FUZZ_ITERATIONS || 20000);
const PER_INPUT_MS = 250;
console.log(`wire tsig fuzz: DIGBY_FUZZ_SEED=${SEED} iterations=${ITERATIONS}`);

/** A generated message, signed. In every other one the arrived id is changed after signing, as a forwarder may. */
function signed(g, i) {
	const m = genMessage(g);
	m.questions = m.questions.slice(0, 1);
	m.additionals = m.additionals.filter((r) => r.type !== TYPE.TSIG);
	const record = { name: genName(g), type: TYPE.TSIG, class: CLASS.ANY, ttl: 0, data: { ...genRdata(g, TYPE.TSIG), originalId: m.id } };
	const capped = wire.messages.encode.capped(m, { limit: 65535, truncate: false, reserveTsig: wire.tsig.size(record) });
	const before = Uint8Array.from(capped.bytes);
	const data = wire.tsig.append(capped, record);
	if (i % 2) data[0] ^= 0xa5;
	return { data, before, record };
}

/** What `split` gets wrong on one signed message, or nothing. */
function fault(split, { data, before, record }) {
	const found = split(data);
	if (found === null) return "no TSIG found";
	if (hex(found.unsigned) !== hex(before)) return "other octets before the TSIG";
	try {
		expect(found.record).toEqual(record);
	} catch {
		return "another record";
	}
	return undefined;
}

/**
 * Where the answer of `split` for any message disagrees with what `decode` reads in it, or nothing. `decode` shows a TTL
 * with the top bit set as 0, so a refusal for the TTL alone can't be told from a wrong one here.
 */
function disagreement(data, found) {
	const read = attempt(() => wire.decode(data));
	if (read.code !== undefined) return found.code === read.code ? undefined : `decode refuses it with ${read.code}, split says ${found.code ?? "yes"}`;
	const last = read.value.additionals.at(-1);
	if (last?.type !== TYPE.TSIG) return found.value === null ? undefined : "a TSIG where decode reads none";
	if (found.code !== undefined) return found.code === "BAD_RDATA" ? undefined : `refused with ${found.code}`;
	if (found.value === null) return "decode reads a TSIG, split none";
	const { record, unsigned } = found.value;
	if (last.class !== CLASS.ANY || last.ttl !== 0) return "a wrong class or TTL let through";
	try {
		expect(record).toEqual(last);
	} catch {
		return "another record than decode's";
	}
	// compressed names only make the record shorter
	if (data.length - unsigned.length > wire.tsig.size(record)) return "cut too early";
	const expected = data.slice(0, unsigned.length);
	const count = ((data[10] << 8) | data[11]) - 1;
	expected.set([last.data.originalId >> 8, last.data.originalId & 0xff]);
	expected.set([count >> 8, count & 0xff], 10);
	return unsigned.length < data.length && hex(unsigned) === hex(expected) ? undefined : "other octets before the TSIG";
}

/** A copy of the steps after the walk, with one fault planted. The offset comes from the real function. */
const planted = (plant) => (data) => {
	const { record, unsigned } = wire.tsig.split(data);
	const out = data.slice(0, unsigned.length - (plant === "cut early" ? 1 : 0));
	if (plant !== "count left") {
		const count = ((out[10] << 8) | out[11]) - 1;
		out[10] = count >> 8;
		out[11] = count & 0xff;
	}
	if (plant !== "arrived id kept") {
		out[0] = record.data.originalId >> 8;
		out[1] = record.data.originalId & 0xff;
	}
	return { record, unsigned: out };
};

describe(`wire tsig fuzz (seed ${SEED}, ${ITERATIONS} iterations)`, () => {
	it("split gives back exactly the octets that were capped, and the record", () => {
		const g = prng(SEED);
		const seen = new Set();
		for (let i = 0; i < ITERATIONS; i++) {
			const one = signed(g, i);
			seen.add(hex(one.data));
			const wrong = fault(wire.tsig.split, one);
			if (wrong) expect.unreachable(`${wrong} (seed ${SEED}, run ${i}) on ${hex(one.data)}`);
		}
		console.log(`random run: ${seen.size} different signed messages`);
		expect(seen.size).toBeGreaterThan(ITERATIONS * 0.99);
	}, 300_000);

	it("changed octets: a WireError or what decode reads, in time", () => {
		const g = prng(SEED ^ 0x5a5a5a5a);
		const seen = new Set();
		let refused = 0;
		for (let i = 0; i < ITERATIONS; i++) {
			const { data } = signed(g, i);
			for (let n = g.int(1, 4); n > 0; n--) data[g.int(0, data.length - 1)] = g.int(0, 255);
			seen.add(hex(data));
			const start = performance.now();
			let found;
			try {
				found = attempt(() => wire.tsig.split(data));
			} catch (err) {
				expect.unreachable(`not a WireError (seed ${SEED}) on ${hex(data)}: ${err?.stack ?? err}`);
			}
			const took = performance.now() - start;
			if (found.code !== undefined) refused++;
			const wrong = disagreement(data, found);
			if (wrong) expect.unreachable(`${wrong} (seed ${SEED}, run ${i}) on ${hex(data)}`);
			if (took > PER_INPUT_MS) expect.unreachable(`split took ${took.toFixed(0)} ms (seed ${SEED}) on ${hex(data)}`);
		}
		console.log(`random run: ${seen.size} different changed messages, ${refused} refused`);
		expect(seen.size).toBeGreaterThan(ITERATIONS * 0.99);
	}, 300_000);

	it("both runs find a planted fault: the count left, the arrived id kept, the cut one octet early", () => {
		const found = {};
		for (const plant of ["none", "count left", "arrived id kept", "cut early"]) {
			const g = prng(SEED);
			found[plant] = 0;
			for (let i = 0; i < 200; i++) {
				const one = signed(g, i);
				const wrong = fault(planted(plant), one) !== undefined;
				// the check of the second run says the same
				expect(disagreement(one.data, { value: planted(plant)(one.data) }) !== undefined, `${plant}, run ${i}`).toBe(wrong);
				if (wrong) found[plant]++;
			}
		}
		console.log(`random run: planted faults found in ${JSON.stringify(found)} of 200`);
		expect(found.none).toBe(0);
		expect(found["count left"]).toBe(200);
		expect(found["arrived id kept"]).toBe(100);
		expect(found["cut early"]).toBe(200);
	});
});
