/**
 *
 *	@Project: @cldmv/digby-ext-wire
 *	@Filename: tests/wire/fuzz.test.vitest.mjs
 *	@Date: 2026-11-21T23:43:50-08:00 (1795333430)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-12-20T15:09:38-08:00 (1797808178)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

/**
 * A bounded, seeded fuzz run over the decoder and the presentation parser. Inputs are random octets and mutations of valid
 * encoded messages (bit flips, octet overwrites, inserted compression pointers, inflated counts and lengths, cuts and splices).
 *
 * For each input: decode returns or throws WireError, within a per-input time bound; a successful decode re-encodes (or fails
 * MESSAGE_TOO_LARGE only), the re-encoding decodes to the same message, and every decoded record round-trips through its
 * presentation form. Random text fed to the record parser either parses or throws WireError.
 *
 * The seed is printed on every run. Replay a failure with DIGBY_FUZZ_SEED=<seed>; DIGBY_FUZZ_ITERATIONS sets the count.
 */

import { describe, expect, it } from "vitest";
import { CLASS, TYPE } from "../../src/lib/constants.mjs";
import { WireError, WireErrorCode } from "../../src/lib/errors.mjs";
import { decodeMessage, encodeMessage } from "../../src/lib/message.mjs";
import { canonicalName } from "../../src/lib/names.mjs";
import { formatRecord, parseRecord } from "../../src/lib/presentation.mjs";
import { TYPED, decodeRdataBytes, encodeRdataBytes, formatRdata, parseRdata } from "../../src/lib/rdata/index.mjs";
import { genMessage, genRdata, genRecord, hex, prng, seedFromEnv } from "../helpers/wire-gen.mjs";

const SEED = seedFromEnv("DIGBY_FUZZ_SEED");
const ITERATIONS = Number(process.env.DIGBY_FUZZ_ITERATIONS || 20000);
const PER_INPUT_MS = 250;
console.log(`wire fuzz: DIGBY_FUZZ_SEED=${SEED} iterations=${ITERATIONS}`);

/** A failure report carrying everything needed to replay it. */
function report(kind, input, err) {
	return new Error(`${kind} (seed ${SEED}) on input ${hex.to(input)}: ${err?.stack ?? err}`);
}

function mutate(g, base) {
	const b = Array.from(base);
	const rounds = g.int(1, 4);
	for (let k = 0; k < rounds; k++) {
		const at = b.length ? g.int(0, b.length - 1) : 0;
		switch (g.int(0, 8)) {
			case 0: // flip a bit
				if (b.length) b[at] ^= 1 << g.int(0, 7);
				break;
			case 1: // overwrite an octet
				if (b.length) b[at] = g.int(0, 255);
				break;
			case 2: // insert a compression pointer to anywhere (including forward and to itself)
				b.splice(at, 0, 0xc0 | g.int(0, 0x3f), g.int(0, 255));
				break;
			case 3: // inflate a header count
				if (b.length >= 12) {
					const c = 4 + 2 * g.int(0, 3);
					b[c] = g.int(0, 255);
					b[c + 1] = g.int(0, 255);
				}
				break;
			case 4: // cut the tail
				b.length = g.int(0, b.length);
				break;
			case 5: // delete a run
				b.splice(at, g.int(1, 8));
				break;
			case 6: // duplicate a run (repeats records, OPTs, labels)
				b.splice(at, 0, ...b.slice(at, at + g.int(1, 40)));
				break;
			case 7: // a large length byte pair somewhere (rdlength, option length, label length)
				b.splice(at, 2, g.int(0, 255), g.int(0, 255));
				break;
			default: // insert random octets
				for (let n = g.int(1, 6); n > 0; n--) b.splice(at, 0, g.int(0, 255));
		}
	}
	return Uint8Array.from(b.slice(0, 65535));
}

function checkInput(input) {
	const t0 = performance.now();
	let m;
	try {
		m = decodeMessage(input, { maxQuestions: 2 });
	} catch (err) {
		if (!(err instanceof WireError)) throw report("decode threw a non-WireError", input, err);
		if (!Object.values(WireErrorCode).includes(err.code)) throw report("decode threw an unknown code", input, err);
		return "rejected";
	} finally {
		const ms = performance.now() - t0;
		if (ms > PER_INPUT_MS) throw report(`decode took ${ms.toFixed(0)} ms`, input, "too slow");
	}
	let again;
	try {
		again = encodeMessage(m);
	} catch (err) {
		if (err instanceof WireError && err.code === WireErrorCode.MESSAGE_TOO_LARGE) return "accepted";
		// a mutation can turn a record into a TSIG; the encode refuses any message that carries one
		// (CLDMV/digby#39) — the refusal is the correct outcome for such a decode
		if (err instanceof WireError && err.code === WireErrorCode.TSIG_PRESENT) return "accepted";
		throw report("re-encoding a decoded message failed", input, err);
	}
	let back;
	try {
		back = decodeMessage(again, { maxQuestions: 2 });
	} catch (err) {
		throw report("the re-encoding did not decode", input, err);
	}
	try {
		// the encoder keeps record order — record order is meaning, even when a section's RRsets interleave
		// (CLDMV/digby#36) — so the re-encoding decodes to exactly what was decoded
		expect(back).toEqual(m);
	} catch (err) {
		throw report("the re-encoding decoded differently", input, err);
	}
	for (const rec of [...m.answers, ...m.authorities, ...m.additionals]) {
		let text;
		try {
			if (rec.type === 0) {
				// the presentation layer refuses the reserved types (CLDMV/digby#38), and so does the wire layer now:
				// readRecord refuses type 0 at message.mjs (f5a1908). This branch is dead by design — decode can no
				// longer hand a reserved-type record over — and stays as the honest invariant: formatRecord refuses
				// what it is handed rather than round-tripping it.
				expect(() => formatRecord(rec)).toThrow(WireError);
				continue;
			}
			if (rec.data === null) {
				// the RFC 2136 update form: the line is the bare head, and it must re-parse to the same data: null record
				// (CLDMV/digby#37)
				expect(parseRecord(formatRecord(rec))).toEqual(rec);
				continue;
			}
			text = formatRdata(rec.type, rec.data);
			expect(parseRdata(rec.type, text)).toEqual(rec.data);
			expect(parseRecord(formatRecord(rec))).toEqual(rec);
		} catch (err) {
			throw report(`presentation round-trip of type ${rec.type} failed (${text})`, input, err);
		}
	}
	return "accepted";
}

const TEXT_ALPHABET = ' \t\n()";\\.@$#abcAZ09-=,:/+=';
const TEXT_WORDS = ["A", "AAAA", "TXT", "MX", "SOA", "SVCB", "HTTPS", "NSEC", "RRSIG", "CAA", "IN", "3600", "\\#", "alpn=", "key65000", "TYPE99", "1.2.3.4", "::1", "example."];

describe(`wire fuzz (seed ${SEED}, ${ITERATIONS} iterations)`, () => {
	it("decode returns or throws WireError, and what it returns survives re-encoding and presentation", () => {
		const g = prng(SEED);
		// genMessage sometimes adds a TSIG record; the encode refuses any message that carries one (CLDMV/digby#39),
		// so the seeds are the unsigned forms
		const seeds = Array.from({ length: 64 }, () => {
			const m = genMessage(g);
			return encodeMessage({ ...m, additionals: m.additionals.filter((r) => r.type !== TYPE.TSIG) });
		});
		const tally = { accepted: 0, rejected: 0 };
		const heapBefore = process.memoryUsage().heapUsed;
		const started = performance.now();
		for (let i = 0; i < ITERATIONS; i++) {
			const input = g.chance(0.15) ? g.bytes(0, 600) : mutate(g, g.pick(seeds));
			tally[checkInput(input)]++;
		}
		const elapsed = performance.now() - started;
		const heapGrowth = process.memoryUsage().heapUsed - heapBefore;
		console.log(`wire fuzz: ${tally.accepted} accepted, ${tally.rejected} rejected in ${elapsed.toFixed(0)} ms, heap +${(heapGrowth / 1e6).toFixed(1)} MB`);
		// nothing is retained between inputs: the heap must not grow with the iteration count
		expect(heapGrowth).toBeLessThan(256 * 1024 * 1024);
		// both outcomes are exercised, or the mutator is not doing its job
		expect(tally.accepted).toBeGreaterThan(ITERATIONS / 50);
		expect(tally.rejected).toBeGreaterThan(ITERATIONS / 50);
	});

	it("the record parser parses or throws WireError on random text", () => {
		const g = prng(SEED ^ 0x9e3779b9);
		for (let i = 0; i < ITERATIONS / 4; i++) {
			let text = "";
			for (let n = g.int(0, 12); n > 0; n--) text += g.chance(0.5) ? g.pick(TEXT_WORDS) + " " : TEXT_ALPHABET[g.int(0, TEXT_ALPHABET.length - 1)];
			try {
				const rec = parseRecord(text, { origin: "example.", ttl: 60 });
				expect(parseRecord(formatRecord(rec))).toEqual(rec);
			} catch (err) {
				if (!(err instanceof WireError)) throw new Error(`parseRecord threw a non-WireError (seed ${SEED}) on ${JSON.stringify(text)}: ${err?.stack ?? err}`);
			}
		}
	});

	// Malformed API-supplied shapes must reach the formatters as WireError (or come back as valid text), never a TypeError,
	// undefined or injected record text (CLDMV/digby#37).
	const MANGLE_VALUES = [undefined, null, 0, -1, 1.5, 2 ** 32, true, "", "x;y", "1 IN A 9.9.9.9 ;", "a. b", [], {}, [1, 2, 3], { address: "1.2.3.4" }];

	/** A copy of a valid rdata / record object with one field deleted, mistyped or replaced wholesale. */
	function mangle(g, data) {
		if (data === null || typeof data !== "object") return g.pick(MANGLE_VALUES);
		const out = { ...data };
		const keys = Object.keys(out);
		if (!keys.length || g.chance(0.15)) return g.pick(MANGLE_VALUES);
		const k = g.pick(keys);
		switch (g.int(0, 3)) {
			case 0:
				delete out[k];
				break;
			case 1:
				out[k] = g.pick(MANGLE_VALUES);
				break;
			case 2:
				out[k] = Array.isArray(out[k]) ? [...out[k], g.pick(MANGLE_VALUES)] : [out[k], g.pick(MANGLE_VALUES)];
				break;
			default:
				out[k] = { ...out[k], extra: "1 IN A 9.9.9.9 ;" };
		}
		return out;
	}

	const reportShape = (kind, shape, err) => new Error(`${kind} (seed ${SEED}) on ${JSON.stringify(shape, (_, v) => (v instanceof Uint8Array ? hex.to(v) : String(v)))}: ${err?.stack ?? err}`);

	it("the formatters take malformed shapes only as WireError or valid text", () => {
		const g = prng(SEED ^ 0x811c9dc5);
		const codes = Object.values(WireErrorCode);
		for (let i = 0; i < ITERATIONS / 4; i++) {
			const type = g.chance(0.8) ? g.pick(TYPED) : 1234 + (i % 5000); // typed most of the time, otherwise generic
			const data = mangle(g, genRdata(g, type, []));
			try {
				const text = formatRdata(type, data);
				if (typeof text !== "string") throw reportShape("formatRdata returned a non-string", { type, data }, text);
				// formatRdata ACCEPTED the shape, so its output must re-parse to exactly the input's wire round-trip: a formatted
				// text that fails to re-parse, or parses to anything else, is a divergence too (CLDMV/digby#37)
				let canonical;
				try {
					canonical = decodeRdataBytes(type, encodeRdataBytes(type, data));
				} catch (err) {
					throw reportShape("formatRdata accepted the shape but the input does not survive a wire round-trip", { type, data }, err);
				}
				let parsed;
				try {
					parsed = parseRdata(type, text);
				} catch (err) {
					throw reportShape("the formatted text did not re-parse", { type, data }, err);
				}
				try {
					expect(parsed).toEqual(canonical);
				} catch (err) {
					throw reportShape("the formatted text re-parsed to a different value than the input's canonical form", { type, data }, err);
				}
			} catch (err) {
				if (!(err instanceof WireError) || !codes.includes(err.code)) throw reportShape("formatRdata threw a non-WireError", { type, data }, err);
			}
			const rec = genRecord(g, []);
			const field = g.pick(["name", "ttl", "class", "type", "data"]);
			const bad =
				field === "name"
					? { ...rec, name: g.pick(["a.", "a;b.", "", 5, "..", "@"]) }
					: field === "data"
						? { ...rec, data: mangle(g, rec.data) }
						: { ...rec, [field]: g.pick(MANGLE_VALUES) };
			try {
				const text = formatRecord(bad);
				if (typeof text !== "string") throw reportShape("formatRecord returned a non-string", bad, text);
				// formatRecord ACCEPTED the record, so its line must re-parse to exactly the record's canonical form: a formatted
				// line that fails to re-parse, or parses to anything else, is a divergence too (CLDMV/digby#37)
				const canonicalData = bad.data === null ? null : decodeRdataBytes(bad.type, encodeRdataBytes(bad.type, bad.data));
				let parsed;
				try {
					parsed = parseRecord(text);
				} catch (err) {
					throw reportShape("the formatted record did not re-parse", bad, err);
				}
				try {
					expect(parsed).toEqual({ name: canonicalName(bad.name), ttl: bad.ttl, class: bad.class ?? CLASS.IN, type: bad.type, data: canonicalData });
				} catch (err) {
					throw reportShape("the formatted record re-parsed to a different record than the input's canonical form", bad, err);
				}
			} catch (err) {
				if (!(err instanceof WireError) || !codes.includes(err.code)) throw reportShape("formatRecord threw a non-WireError", bad, err);
			}
		}
	});
});
