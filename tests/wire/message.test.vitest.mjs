/**
 *
 *	@Project: @cldmv/digby-ext-wire
 *	@Filename: tests/wire/message.test.vitest.mjs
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

import { describe, expect, it } from "vitest";
import { Writer } from "../../src/lib/buffer.mjs";
import { CLASS, OPCODE, TYPE } from "../../src/lib/constants.mjs";
import { WireError } from "../../src/lib/errors.mjs";
import { TC_BIT, packFlags, unpackFlags } from "../../src/lib/header.mjs";
import { decodeMessage, encodeCapped, encodeMessage, tsigRecordSize } from "../../src/lib/message.mjs";
import { parseRecord } from "../../src/lib/presentation.mjs";
import { genMessage } from "../helpers/capped-diff.mjs";
import { bigTxt, boundaryLimits, c1Shape, compareWithReference, ns, oracleCapped, txt, x63 } from "../helpers/capped-oracle.mjs";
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

const QUESTION = "07 6578616d706c65 03 636f6d 00 0001 0001"; // example.com. A IN
// example.com. A 3600 93.184.216.34, owner compressed to the question at offset 12
const ANSWER = "c00c 0001 0001 00000e10 0004 5db8d822";
// a record with no rdata: root owner, type SIG (24), class ANY, ttl 0, rdlength 0
const EMPTY_SIG = "00 0018 00ff 00000000 0000";
const FLAGS = { qr: false, opcode: 0, aa: false, tc: false, rd: false, ra: false, z: false, ad: false, cd: false };

describe("header", () => {
	it("packs and unpacks every flag", () => {
		const all = { qr: true, opcode: 15, aa: true, tc: true, rd: true, ra: true, z: true, ad: true, cd: true };
		expect(packFlags(all, 15)).toBe(0xffff);
		expect(unpackFlags(0xffff)).toEqual({ flags: all, rcode: 15 });
		expect(unpackFlags(0)).toEqual({ flags: FLAGS, rcode: 0 });
		expect(packFlags({ rd: true })).toBe(0x0100);
		expect(packFlags({ opcode: OPCODE.UPDATE })).toBe(0x2800);
		expect(packFlags()).toBe(0);
		expect(code(() => packFlags({ opcode: 16 }))).toBe("VALUE_OUT_OF_RANGE");
		expect(code(() => packFlags(null))).toBe("VALUE_OUT_OF_RANGE");
	});
});

describe("messages", () => {
	it("decodes a query and re-encodes it byte for byte", () => {
		const q = hex.from(`abcd 0100 0001 0000 0000 0000 ${QUESTION}`);
		const m = decodeMessage(q);
		expect(m).toEqual({
			id: 0xabcd,
			flags: { ...FLAGS, rd: true },
			rcode: 0,
			questions: [{ name: "example.com.", type: 1, class: 1 }],
			answers: [],
			authorities: [],
			additionals: [],
			edns: null
		});
		expect(hex.to(encodeMessage(m))).toBe(hex.to(q));
	});

	it("decodes a response with a compressed answer and compresses the same way", () => {
		const r = hex.from(`abcd 8180 0001 0001 0000 0000 ${QUESTION} ${ANSWER}`);
		const m = decodeMessage(r);
		expect(m.answers).toEqual([{ name: "example.com.", type: 1, class: 1, ttl: 3600, data: { address: "93.184.216.34" } }]);
		expect(hex.to(encodeMessage(m))).toBe(hex.to(r));
		expect(encodeMessage(m, { compress: false }).length).toBe(r.length + 11);
	});

	it("accepts an ArrayBuffer and a Buffer view", () => {
		const r = hex.from(`abcd 8180 0001 0001 0000 0000 ${QUESTION} ${ANSWER}`);
		expect(decodeMessage(r.buffer)).toEqual(decodeMessage(r));
		const padded = Buffer.concat([Buffer.from([9, 9]), Buffer.from(r)]).subarray(2);
		expect(decodeMessage(padded)).toEqual(decodeMessage(r));
		expect(code(() => decodeMessage("x"))).toBe("VALUE_OUT_OF_RANGE");
	});

	it("does not alias the input: decoded octets are copies", () => {
		const b = hex.from(`0000 0000 0000 0001 0000 0000 00 0010 0001 00000000 0002 0161`);
		const m = decodeMessage(b);
		b[b.length - 1] = 0x62;
		expect(m.answers[0].data.strings[0]).toEqual(Uint8Array.of(0x61));
	});

	it("reads a TTL with the top bit set as 0 (RFC 2181 8)", () => {
		const b = hex.from(`0000 8000 0000 0001 0000 0000 00 0001 0001 80000000 0004 01020304`);
		expect(decodeMessage(b).answers[0].ttl).toBe(0);
		expect(code(() => encodeMessage({ id: 0, answers: [{ name: ".", type: 1, ttl: 0x80000000, data: { address: "1.2.3.4" } }] }))).toBe("VALUE_OUT_OF_RANGE");
	});

	it("keeps the update forms: class ANY / NONE with empty rdata as data: null", () => {
		const b = hex.from(`0000 2800 0000 0000 0001 0000 00 0001 00ff 00000000 0000`);
		const m = decodeMessage(b);
		expect(m.flags.opcode).toBe(OPCODE.UPDATE);
		expect(m.authorities).toEqual([{ name: ".", type: 1, class: CLASS.ANY, ttl: 0, data: null }]);
		expect(hex.to(encodeMessage(m))).toBe(hex.to(b));
		// the same in class IN is malformed A rdata
		expect(code(() => decodeMessage(hex.from(`0000 2800 0000 0000 0001 0000 00 0001 0001 00000000 0000`)))).toBe("BAD_RDATA");
		expect(code(() => encodeMessage({ id: 0, answers: [{ name: ".", type: 1, ttl: 0, data: null }] }))).toBe("VALUE_OUT_OF_RANGE");
	});

	it("refuses the empty-rdata update form for types that never carry zone data (CLDMV/digby#38)", () => {
		const empty = (type) => `00 ${type.toString(16).padStart(4, "0")} 00ff 00000000 0000`; // root owner, class ANY, no rdata
		// TSIG, TKEY, IXFR, AXFR, MAILA, MAILB: a TSIG verifier reading data.mac on a data: null record would throw a TypeError
		for (const type of [TYPE.TSIG, 249, 251, 252, 253, 254]) {
			expect(code(() => decodeMessage(hex.from(`0000 2800 0000 0000 0000 0001 ${empty(type)}`)))).toBe("BAD_RDATA");
		}
		// a real RR type keeps the RFC 2136 form
		const b = hex.from(`0000 2800 0000 0000 0001 0000 00 0001 00ff 00000000 0000`);
		expect(decodeMessage(b).authorities[0]).toEqual({ name: ".", type: 1, class: CLASS.ANY, ttl: 0, data: null });
		// and the encode side refuses the same types — a TSIG record meets the TSIG_PRESENT refusal first (CLDMV/digby#39
		// refuses any TSIG through an encode), so the empty-rdata rule shows on the decode side and for non-TSIG types
		expect(code(() => encodeMessage({ id: 0, additionals: [{ name: ".", type: TYPE.TSIG, class: CLASS.ANY, ttl: 0, data: null }] }))).toBe("TSIG_PRESENT");
	});

	it("refuses an empty SIG record: SIG(0) is class ANY and its rdata is mandatory (CLDMV/digby#38)", () => {
		// SIG is type 24 and SIG(0) travels as class ANY, so the empty-rdata update form reached it and data read back null
		expect(code(() => decodeMessage(hex.from(`0000 2800 0000 0000 0000 0001 ${EMPTY_SIG}`)))).toBe("BAD_RDATA");
		expect(code(() => encodeMessage({ id: 0, additionals: [{ name: ".", type: TYPE.SIG, class: CLASS.ANY, ttl: 0, data: null }] }))).toBe("VALUE_OUT_OF_RANGE");
	});

	it("refuses records of the reserved type 65535 (CLDMV/digby#38)", () => {
		expect(code(() => decodeMessage(hex.from(`0000 0000 0000 0001 0000 0000 00 ffff 0001 00000000 0000`)))).toBe("BAD_RDATA");
		expect(code(() => encodeMessage({ id: 0, answers: [{ name: ".", type: 65535, ttl: 0, data: { data: new Uint8Array(0) } }] }))).toBe("VALUE_OUT_OF_RANGE");
		expect(code(() => parseRecord("a. 3600 IN TYPE65535 \\# 0"))).toBe("BAD_PRESENTATION");
	});

	it("refuses records of the reserved type 0 (RFC 6895; CLDMV/digby#38)", () => {
		// the questions, the type bitmaps and RRSIG's typeCovered already refuse it; the record envelope does too now
		expect(code(() => decodeMessage(hex.from(`0000 0000 0000 0001 0000 0000 00 0000 0001 00000000 0000`)))).toBe("BAD_RDATA");
		expect(code(() => encodeMessage({ id: 0, answers: [{ name: ".", type: 0, ttl: 0, data: { data: new Uint8Array(0) } }] }))).toBe("VALUE_OUT_OF_RANGE");
	});

	it("keeps a SIG(0) record: typeCovered 0 stays unchecked (RFC 2931; CLDMV/digby#38)", () => {
		// SIG rdata is RFC 3597 octets to the codec and its first field is the typeCovered, which a SIG(0) transaction
		// signature sets to 0 (RFC 2931) — the codec must never start checking it
		const b = hex.from(`0000 0000 0000 0001 0000 0000 00 0018 00ff 00000000 0016 0000 03 00 0000000a 0000000a 0000000a 0000 0161 0062`);
		const m = decodeMessage(b);
		expect(m.answers[0].type).toBe(TYPE.SIG);
		expect(hex.to(encodeMessage(m))).toBe(hex.to(b));
	});

	it("refuses a question of a reserved type: 0 and 65535 (CLDMV/digby#38)", () => {
		// one question of type 0 / 65535, class IN
		expect(code(() => decodeMessage(hex.from("0000 0000 0001 0000 0000 0000 00 0000 0001")))).toBe("BAD_RDATA");
		expect(code(() => decodeMessage(hex.from("0000 0000 0001 0000 0000 0000 00 ffff 0001")))).toBe("BAD_RDATA");
		expect(code(() => encodeMessage({ id: 0, questions: [{ name: ".", type: 0 }] }))).toBe("VALUE_OUT_OF_RANGE");
		expect(code(() => encodeMessage({ id: 0, questions: [{ name: ".", type: 65535 }] }))).toBe("VALUE_OUT_OF_RANGE");
	});

	it("keeps unknown types and classes as RFC 3597 octets", () => {
		const b = hex.from(`0000 8000 0000 0001 0000 0000 00 04d2 03e8 00000001 0003 aabbcc`);
		expect(decodeMessage(b).answers).toEqual([{ name: ".", type: 1234, class: 1000, ttl: 1, data: { data: hex.from("aabbcc") } }]);
		expect(hex.to(encodeMessage(decodeMessage(b)))).toBe(hex.to(b));
	});

	it("defaults omitted fields on encode", () => {
		expect(hex.to(encodeMessage({}))).toBe("000000000000000000000000");
		expect(hex.to(encodeMessage({ id: 7, questions: [{ name: ".", type: TYPE.NS }] }))).toBe("000700000001000000000000 00 0002 0001".replace(/ /g, ""));
	});

	it("refuses malformed messages with the codec's error", () => {
		expect(code(() => decodeMessage(new Uint8Array(11)))).toBe("TRUNCATED");
		expect(code(() => decodeMessage(new Uint8Array(65536)))).toBe("INPUT_TOO_LARGE");
		// claims 65535 questions with none present: no allocation, just TRUNCATED
		expect(code(() => decodeMessage(hex.from("0000 0000 ffff ffff ffff ffff")))).toBe("TRUNCATED");
		expect(code(() => decodeMessage(hex.from(`0000 0000 0001 0000 0000 0000 ${QUESTION} 00`)))).toBe("TRAILING_DATA");
		expect(decodeMessage(hex.from(`0000 0000 0001 0000 0000 0000 ${QUESTION} 00`), { allowTrailing: true }).questions).toHaveLength(1);
		// rdlength past the end
		expect(code(() => decodeMessage(hex.from(`0000 8000 0001 0001 0000 0000 ${QUESTION} c00c 0001 0001 00000e10 0005 5db8d822`)))).toBe("TRUNCATED");
		// rdlength longer than the rdata the type parses: the A codec sees 5 octets
		expect(code(() => decodeMessage(hex.from(`0000 8000 0001 0001 0000 0000 ${QUESTION} c00c 0001 0001 00000e10 0005 5db8d82200`)))).toBe("BAD_RDATA");
		// an MX whose name ends before its rdlength
		expect(code(() => decodeMessage(hex.from(`0000 8000 0001 0001 0000 0000 ${QUESTION} c00c 000f 0001 00000e10 0004 000a 00 ff`)))).toBe("RDLENGTH_MISMATCH");
		// an MX whose name runs past its rdlength
		expect(code(() => decodeMessage(hex.from(`0000 8000 0001 0001 0000 0000 ${QUESTION} c00c 000f 0001 00000e10 0003 000a 01 61 00`)))).toBe("TRUNCATED");
	});

	it("resolves compression pointers inside rdata against the whole message", () => {
		// an MX pointing at the question name
		const b = hex.from(`0000 8000 0001 0001 0000 0000 ${QUESTION} c00c 000f 0001 00000e10 0004 000a c00c`);
		expect(decodeMessage(b).answers[0].data).toEqual({ preference: 10, exchange: "example.com." });
		expect(hex.to(encodeMessage(decodeMessage(b)))).toBe(hex.to(b));
		// SRV targets are decompressed on decode (RFC 3597 4) but never compressed on encode
		const srv = hex.from(`0000 8000 0001 0001 0000 0000 ${QUESTION} c00c 0021 0001 00000e10 0008 0000 0000 0035 c00c`);
		const m = decodeMessage(srv);
		expect(m.answers[0].data.target).toBe("example.com.");
		expect(encodeMessage(m).length).toBe(srv.length + 11);
	});

	it("TSIG must be the last record", () => {
		const tsig = "00 00fa 00ff 00000000 0011 00 000000000000 012c 0000 0000 0000 0000";
		const a = "00 0001 0001 00000000 0004 01020304";
		expect(decodeMessage(hex.from(`0000 0000 0000 0000 0000 0001 ${tsig}`)).additionals[0].type).toBe(TYPE.TSIG);
		expect(code(() => decodeMessage(hex.from(`0000 0000 0000 0000 0000 0002 ${tsig} ${a}`)))).toBe("TSIG_MISPLACED");
		expect(code(() => decodeMessage(hex.from(`0000 0000 0000 0001 0000 0000 ${tsig}`)))).toBe("TSIG_MISPLACED");
		const t = decodeMessage(hex.from(`0000 0000 0000 0000 0000 0001 ${tsig}`)).additionals[0];
		const rec = { name: ".", type: 1, class: 1, ttl: 0, data: { address: "1.2.3.4" } };
		// the encode refuses any TSIG (CLDMV/digby#39, round 5): re-encoding a signed message cannot keep the MAC
		// valid, so a TSIG never passes through encodeMessage — signing happens only via appendTsig
		expect(code(() => encodeMessage({ id: 0, additionals: [t, rec] }))).toBe("TSIG_PRESENT");
		expect(code(() => encodeMessage({ id: 0, answers: [t] }))).toBe("TSIG_PRESENT");
	});

	it("refuses malformed message objects with WireError", () => {
		expect(code(() => encodeMessage(null))).toBe("VALUE_OUT_OF_RANGE");
		expect(code(() => encodeMessage({ id: 65536 }))).toBe("VALUE_OUT_OF_RANGE");
		expect(code(() => encodeMessage({ questions: "x" }))).toBe("VALUE_OUT_OF_RANGE");
		expect(code(() => encodeMessage({ questions: [null] }))).toBe("VALUE_OUT_OF_RANGE");
		expect(code(() => encodeMessage({ questions: [{ name: 5, type: 1 }] }))).toBe("VALUE_OUT_OF_RANGE");
		expect(code(() => encodeMessage({ answers: [null] }))).toBe("VALUE_OUT_OF_RANGE");
		expect(code(() => encodeMessage({ answers: [{ name: ".", type: 1, ttl: 1 }] }))).toBe("VALUE_OUT_OF_RANGE");
		expect(code(() => encodeMessage({ answers: [{ name: 1, type: 1, ttl: 1, data: { address: "1.2.3.4" } }] }))).toBe("VALUE_OUT_OF_RANGE");
		expect(code(() => encodeMessage({}, { maxSize: 70000 }))).toBe("VALUE_OUT_OF_RANGE");
	});

	it("refuses an encoding over maxSize", () => {
		const big = { id: 0, answers: Array.from({ length: 40 }, (_, i) => ({ name: `h${i}.example.`, type: 1, ttl: 1, data: { address: "1.2.3.4" } })) };
		expect(code(() => encodeMessage(big, { maxSize: 512 }))).toBe("MESSAGE_TOO_LARGE");
		expect(encodeMessage(big).length).toBeGreaterThan(512);
		expect(code(() => encodeMessage({ questions: [{ name: "example.com.", type: 1 }] }, { maxSize: 20 }))).toBe("MESSAGE_TOO_LARGE");
	});
});

describe("encodeCapped and TSIG (CLDMV/digby#39)", () => {
	const A = (i) => ({ name: "ns.example.", type: 1, class: 1, ttl: 60, data: { address: `10.0.0.${i}` } });
	const TXT = (name, n) => ({ name, type: TYPE.TXT, class: 1, ttl: 60, data: { strings: [Uint8Array.from({ length: n }, () => 0x78)] } });
	const message = (sections) => ({ id: 1, flags: { qr: true }, rcode: 0, questions: [], answers: [], authorities: [], additionals: [], ...sections });

	it("refuses a message that already carries a TSIG record", () => {
		const tsig = decodeMessage(hex.from(`0000 0000 0000 0000 0000 0001 00 00fa 00ff 00000000 0011 00 000000000000 012c 0000 0000 0000 0000`)).additionals[0];
		const rec = { name: ".", type: 1, class: 1, ttl: 0, data: { address: "1.2.3.4" } };
		// even well-formed and last: truncating a signed message invalidates its MAC (RFC 8945 5)
		expect(code(() => encodeCapped(message({ additionals: [rec, tsig] }), { limit: 512 }))).toBe("TSIG_PRESENT");
		expect(code(() => encodeCapped(message({ answers: [tsig] }), { limit: 512 }))).toBe("TSIG_PRESENT");
		// the refusal points at the issue, so a caller passing pre-signed input learns the flow instead of a bare code
		try {
			encodeCapped(message({ additionals: [tsig] }), { limit: 512 });
			expect.unreachable("encodeCapped accepted a pre-signed message");
		} catch (err) {
			expect(err).toBeInstanceOf(WireError);
			expect(err.message).toContain("CLDMV/digby#39");
		}
		// and encodeMessage refuses it too (CLDMV/digby#39, round 5): re-encoding a signed message cannot keep the
		// MAC valid, so a TSIG never passes through any encode — sign the capped result with appendTsig instead
		expect(code(() => encodeMessage(message({ additionals: [tsig] })))).toBe("TSIG_PRESENT");
	});

	it("reserves octets: the result plus the reservation fits the cap", () => {
		// one question: a truncating encode of a message without exactly one question is refused (CLDMV/digby#43)
		const m = message({ questions: [{ name: "example.", type: TYPE.A, class: 1 }], answers: [TXT("p1.example.", 200), A(1)], additionals: [A(2)] });
		const full = encodeMessage(m).length;
		// the default stays exactly what it was: bytes and truncated, nothing reserved
		const base = encodeCapped(m, { limit: full });
		expect(base.truncated).toBe(false);
		expect(base.reserved).toBe(0);
		expect(decodeMessage(base.bytes).answers).toEqual([TXT("p1.example.", 200), A(1)]);
		const need = 84; // a hmac-sha256 TSIG record is about this size; any nonzero reserve must shrink the budget
		const capped = encodeCapped(m, { limit: full, reserveTsig: need });
		expect(capped.reserved).toBe(need);
		expect(capped.bytes.length + need).toBeLessThanOrEqual(full);
		// the shrunken budget dropped an answer RRset, so TC sets exactly as it would for a kept TSIG record
		expect(capped.truncated).toBe(true);
		const d = decodeMessage(capped.bytes);
		expect(d.flags.tc).toBe(true);
		expect(d.answers).toEqual([]);
		expect(d.additionals).toEqual([]);
		// with room for both the message and the reservation nothing is dropped
		const roomy = encodeCapped(m, { limit: full + need, reserveTsig: need });
		expect(roomy.truncated).toBe(false);
		expect(roomy.bytes.length).toBe(full);
	});

	it("tsigRecordSize measures a TSIG record only (CLDMV/digby#39)", () => {
		// an A record is 26 octets on the wire, but the reservation is for a TSIG record: measuring anything else would
		// have appendTsig refuse it later anyway, so refuse it here
		expect(code(() => tsigRecordSize({ name: ".", type: 1, class: 1, ttl: 0, data: { address: "1.2.3.4" } }))).toBe("VALUE_OUT_OF_RANGE");
		expect(code(() => tsigRecordSize(null))).toBe("VALUE_OUT_OF_RANGE");
	});
});

describe("truncation refuses messages whose meaning it would destroy (CLDMV/digby#43)", () => {
	const SOA = (serial) => ({
		name: "example.",
		type: TYPE.SOA,
		class: 1,
		ttl: 60,
		data: { mname: "ns.example.", rname: "host.example.", serial, refresh: 0, retry: 0, expire: 0, minimum: 0 }
	});
	const A = (i) => ({ name: `h${i}.example.`, type: TYPE.A, class: 1, ttl: 60, data: { address: "10.0.0.1" } });
	// the records between the SOAs make the message need truncation at a 512-octet limit
	const transfer = (type) => ({
		id: 1,
		flags: { qr: true },
		questions: [{ name: "example.", type, class: 1 }],
		answers: [SOA(3), ...Array.from({ length: 40 }, (_, i) => A(i)), SOA(3)]
	});
	const update = {
		id: 1,
		flags: { opcode: OPCODE.UPDATE },
		questions: [],
		authorities: [SOA(3), ...Array.from({ length: 40 }, (_, i) => A(i)), SOA(3)]
	};

	it("refuses to truncate an UPDATE (TRUNCATION_REFUSED)", () => {
		// dropping whole RRsets out of an update section changes the update it describes
		expect(code(() => encodeCapped(update, { limit: 512 }))).toBe("TRUNCATION_REFUSED");
		// when the message fits it still encodes normally
		const capped = encodeCapped(update, { limit: 65535 });
		expect(capped.truncated).toBe(false);
		expect(decodeMessage(capped.bytes).authorities).toHaveLength(42);
	});

	it.each([TYPE.AXFR, TYPE.IXFR])("refuses to truncate a transfer with a type-%s question (TRUNCATION_REFUSED)", (type) => {
		// an AXFR's SOA bookends and an IXFR's SOA-diff structure break when whole RRsets drop
		expect(code(() => encodeCapped(transfer(type), { limit: 512 }))).toBe("TRUNCATION_REFUSED");
		const capped = encodeCapped(transfer(type), { limit: 65535 });
		expect(capped.truncated).toBe(false);
		expect(decodeMessage(capped.bytes).answers).toHaveLength(42);
	});

	it("refuses to truncate an UPDATE whose additionals alone drop (CLDMV/digby#43)", () => {
		// dropping additionals never sets TC (RFC 2181 9: they are optional data), but it still changes the update
		// the message describes — the refusal keys on any drop, not on TC
		const small = {
			id: 1,
			flags: { opcode: OPCODE.UPDATE },
			questions: [],
			answers: [A(0), A(1)],
			additionals: Array.from({ length: 60 }, (_, i) => A(2 + i))
		};
		expect(code(() => encodeCapped(small, { limit: 200 }))).toBe("TRUNCATION_REFUSED");
		// when everything fits it still encodes normally
		const capped = encodeCapped(small, { limit: 65535 });
		expect(capped.truncated).toBe(false);
		expect(decodeMessage(capped.bytes).additionals).toHaveLength(60);
	});

	it.each([TYPE.AXFR, TYPE.IXFR])("refuses to truncate a type-%s transfer whose additionals alone drop (CLDMV/digby#43)", (type) => {
		// the transfer refusal used to key on truncation actually happening (TC), which additionals-only drops
		// never set — the answers fit, the additionals do not, and the SOA bookends are still broken
		const small = {
			id: 1,
			flags: { qr: true },
			questions: [{ name: "example.", type, class: 1 }],
			answers: [SOA(3), A(0), A(1), SOA(3)],
			additionals: Array.from({ length: 60 }, (_, i) => A(2 + i))
		};
		expect(code(() => encodeCapped(small, { limit: 220 }))).toBe("TRUNCATION_REFUSED");
		const capped = encodeCapped(small, { limit: 65535 });
		expect(capped.truncated).toBe(false);
		expect(decodeMessage(capped.bytes).additionals).toHaveLength(60);
	});

	it("refuses to truncate unless there is exactly one question (CLDMV/digby#43)", () => {
		// an AXFR continuation may carry no question at all (RFC 5936 2.2.1), and other messages may carry more than
		// one; without exactly one question the encode cannot tell what the message is, so a drop is refused — the
		// 40 A records plus a trailing SOA at a 200-octet limit used to truncate to ~190 octets with the SOA dropped
		const noQuestion = {
			id: 1,
			flags: { qr: true, aa: true },
			questions: [],
			answers: [...Array.from({ length: 40 }, (_, i) => A(i)), SOA(3)]
		};
		expect(code(() => encodeCapped(noQuestion, { limit: 200 }))).toBe("TRUNCATION_REFUSED");
		// two questions: same refusal
		const two = { ...noQuestion, questions: [{ name: "example.", type: TYPE.A, class: 1 }, { name: "example.", type: TYPE.NS, class: 1 }] };
		expect(code(() => encodeCapped(two, { limit: 200 }))).toBe("TRUNCATION_REFUSED");
		// when nothing drops, no question (or several) still encodes normally
		const capped = encodeCapped(noQuestion, { limit: 65535 });
		expect(capped.truncated).toBe(false);
		expect(decodeMessage(capped.bytes).answers).toHaveLength(41);
	});
});


describe("encodeCapped: 0x4000-straddling goldens (CLDMV/digby#43)", () => {
	// The goldens the round-8 review pinned on this file, kept here; the differential families that shared it (the
	// decision-boundary sweeps, the random interleavings, the C1 family and the c1x shift-landing sweep) live in
	// tests/wire/capped-boundary.test.vitest.mjs, trimmed to fixed case counts so no single test can outlast a
	// default-stall pod run.

	it("never outputs more than the limit when an insertion pushes a kept registration past 0x4000", () => {
		// The round-3 probe's bound covers only the set being measured: keeping set k shifts every kept record
		// after set k's first position by set k's size, and a name that registered a suffix below 0x4000 can land
		// at or past it — a later record that compressed against it then writes out in full, past the bound. The
		// repro: answers t.test. TXT(filler), z.test. NS n1, b.test. TXT 200, z.test. NS n2.<63x>, z.test. NS
		// n3.<63x> — answers 2, 4 and 5 are ONE RRset (z.test. NS), so keeping it inserts two records between
		// b.test. and the registrations it made.
		for (const filler of [16100, 16107, 16114]) {
			const m = {
				id: 1,
				flags: { qr: true },
				questions: [],
				answers: [bigTxt("t.test.", filler), ns("z.test.", "n1.aaaa.example."), txt("b.test.", 200), ns("z.test.", `n2.${x63}.example.`), ns("z.test.", `n3.${x63}.example.`)]
			};
			compareWithReference(m, 16546, `filler ${filler}`);
		}
	});
	it("never encodes past the limit when a kept set's registration belongs to a later record (CLDMV/digby#43)", () => {
		// The model registered a target by ANY kept record, including one at a LATER stream position: writeName registers
		// targets even for names it never compresses (an SRV target, an RRSIG signer), so the first SRV's set is measured
		// with its second record's target compressing against the registration the b.t. NS record's measurement will make
		// LATER — the real stream writes that name in full, the fit check passed on the 2-octet phantom, and the output
		// went over the limit. Repro: question `q.` A; answers `a.t.` SRV -> s1.example., `b.t.` NS -> <60xl>.example.,
		// `a.t.` SRV -> <60xl>.example. (records 0 and 2 are one RRset; record 1 is its own NS set). Full encode 217
		// octets; at limits 156..216 the buggy encode returned all 217 with truncated:false, the best-fit reference
		// returns 140 with truncated:true. Every limit in the window is compared byte for byte, and the output stays
		// within the limit — the encoder must never return more octets than the limit.
		const l60 = "l".repeat(60);
		const srv = (target) => ({ name: "a.t.", type: TYPE.SRV, class: CLASS.IN, ttl: 60, data: { priority: 1, weight: 2, port: 3, target } });
		const m = {
			id: 1,
			flags: { qr: true },
			questions: [{ name: "q.", type: TYPE.A, class: CLASS.IN }],
			answers: [srv("s1.example."), { name: "b.t.", type: TYPE.NS, class: CLASS.IN, ttl: 60, data: { target: `${l60}.example.` } }, srv(`${l60}.example.`)]
		};
		const full = encodeMessage(m).length;
		expect(full, "the repro's full encode").toBe(217);
		for (let limit = 140; limit <= full; limit++) {
			const capped = encodeCapped(m, { limit });
			expect(capped.bytes.length, `limit=${limit}: the encoder never returns more octets than the limit`).toBeLessThanOrEqual(limit);
			const reference = oracleCapped(m, { limit });
			expect(capped.truncated, `limit=${limit}: the truncation flag matches the best-fit reference`).toBe(reference.truncated);
			expect(hex.to(capped.bytes), `limit=${limit}: the bytes match the best-fit reference`).toBe(hex.to(reference.bytes));
		}
		// the window the bug sat in: the best-fit reference truncates to 140 octets well before the full encode, and
		// every limit inside the window gets the 140-octet stream (the phantom pointer saved rec1's 61-octet target
		// suffix, so the window opens at 217 - 61 = 156 — the window the finding reports)
		for (const limit of [156, 180, 200, 216]) {
			const reference = oracleCapped(m, { limit });
			expect(reference.truncated, `limit=${limit}: the reference truncates inside the window`).toBe(true);
			expect(reference.bytes.length, `limit=${limit}: the reference's kept stream`).toBe(140);
		}
	});

	it("treats a registration whose real offset lands exactly on 0x4000 as absent (CLDMV/digby#43)", () => {
		// Set 0 is a two-record TXT RRset (positions 0 and 2); set 1 is a three-record NS RRset (positions 1, 3, 4)
		// whose rdata names share the <63x>.example. suffix. At set 1's measurement set 0 is kept, so a suffix
		// registered while writing the record at position 3 lands at its probe offset plus the kept record at
		// position 2's octets — the shift — which puts it at exactly 16,384. The compression pointer range ends at
		// 0x3fff, so the registration does not exist, and the record at position 4 writes the shared suffix in full.
		// The boundary mutant (`< 0x4000` -> `<= 0x4000` at the three sites that implement the rule: the probe
		// registration, the model lookup and the flip scan) keeps that registration: the record at position 4 then
		// measures 62 octets shorter, the keep decision flips, and the encode goes out over its limit — this golden
		// is the failure evidence for that mutant (tmp/agents/r5-capped/ev-evidence.out in the round-5 work area
		// holds the pod run).
		// g is the filler size at which the registration lands exactly on the boundary, found empirically (the
		// hand arithmetic for a 16 KB stream is not trustworthy — see tmp/agents/r5-capped/findg.out in the round-5
		// work area)
		const g = 231;
		const m = {
			id: 1,
			flags: { qr: true },
			questions: [{ name: "example.", type: TYPE.A, class: CLASS.IN }],
			answers: [bigTxt("a.test.", 16000), ns("b.test.", "n0.example."), bigTxt("a.test.", g), ns("b.test.", `n1.${x63}.example.`), ns("b.test.", `n2.${x63}.example.`)]
		};
		// the limit sits inside the flip window: the whole message does not fit, set 1 does not fit either under the
		// correct boundary (the record at position 4 writes the shared suffix in full), but does under the mutant
		// (it measures 62 octets shorter)
		const full = encodeMessage(m).length;
		const capped = encodeCapped(m, { limit: full - 30 });
		expect(capped.truncated, "the truncation flag").toBe(true);
		expect(capped.bytes.length, "within the limit").toBeLessThanOrEqual(full - 30);
		// the kept stream: header + the whole a.test. TXT set at its positions — all three b.test. NS records are
		// ONE RRset (position 1 among them), so the drop takes b0 with its set, and the kept records sit before every
		// dropped one, so their own whole-message encode is byte for byte what the truncating encode kept
		const kept = [m.answers[0], m.answers[2]];
		expect(capped.bytes.length, "the b.test. NS set dropped whole").toBe(encodeMessage({ ...m, answers: kept }).length);
		const d = decodeMessage(capped.bytes);
		expect(d.flags.tc, "TC set").toBe(true);
		expect(d.answers.map((r) => r.name)).toEqual(["a.test.", "a.test."]);
		expect(d.answers[0].data.strings.reduce((n, s) => n + s.length, 0)).toBe(16000);
		expect(d.answers[1].data.strings.reduce((n, s) => n + s.length, 0)).toBe(g);
	});
	it("returns whole a message whose full encode fits though a prefix's drop-here stream does not (CLDMV/digby#43)", () => {
		for (const [trailing, fullExpected] of [
			[8, 17142],
			[3, 16762]
		]) {
			const m = c1Shape(trailing);
			const full = encodeMessage(m).length;
			for (const limit of [full, full + 1]) {
				const capped = encodeCapped(m, { limit });
				expect(capped.truncated, `trailing=${trailing} limit=${limit}: the whole message fits, no TC`).toBe(false);
				expect(hex.to(capped.bytes), `trailing=${trailing} limit=${limit}: the whole message, byte for byte`).toBe(hex.to(encodeMessage(m)));
				const d = decodeMessage(capped.bytes);
				expect(d.answers, `trailing=${trailing} limit=${limit}: every answer survives`).toHaveLength(m.answers.length);
				expect(d.flags.tc, `trailing=${trailing} limit=${limit}: no TC`).toBe(false);
			}
			// and the differential holds across the window the bug sat in: below the full size the largest-fit
			// truncation applies and must match the best-fit reference byte for byte
			const limits = boundaryLimits(m);
			for (let i = 0; i < limits.length; i++) compareWithReference(m, limits[i], `trailing=${trailing} limit=${limits[i]}`);
			// the repro's size, pinned last so the property above is what a failure reports
			expect(full, `trailing=${trailing}: the repro's full encode (the finding's number)`).toBe(fullExpected);
		}
	}, 300_000);

	// Repro A of round 8 (CLDMV/digby#43): the C1 shape (filler 16,236, the trigger r7 found) with one more RRset at
	// the end. Full size 17,160; at 17,159 the largest fitting prefix drops ONLY the trailing z.t. set — 17,142
	// octets, 13 of 14 answers — while round 7's stop-at-first-miss scan stopped three answers in and returned
	// 16,502 octets (measured on 9e04bed; the finding's figures 17,220/17,202/16,562 are 60 octets higher — filler
	// 16,296 — the anchor here is the filler r7 pinned, and the sizes are measured).
	it("keeps the longest fitting prefix just under the full size: only the trailing set drops (CLDMV/digby#43, repro A)", () => {
		const base = c1Shape(8);
		const m = { ...base, answers: [...base.answers, { name: "z.t.", type: TYPE.A, class: CLASS.IN, ttl: 60, data: { address: "1.2.3.4" } }] };
		const full = encodeMessage(m).length;
		expect(full, "the repro's full encode (the finding's structure: 13 answers + z.t.)").toBe(17160);
		const capped = encodeCapped(m, { limit: full - 1 });
		expect(capped.truncated, "TC set").toBe(true);
		expect(capped.bytes.length, "dropping only z.t. fits, and that is what comes back").toBe(17142);
		const d = decodeMessage(capped.bytes);
		expect(d.answers, "13 of the 14 answers survive").toHaveLength(13);
		expect(d.flags.tc, "TC set").toBe(true);
		// byte for byte the filtered message's own encode, TC patched
		const ref = encodeMessage({ ...m, answers: m.answers.slice(0, 13) });
		ref[2] |= TC_BIT >>> 8;
		expect(hex.to(capped.bytes)).toBe(hex.to(ref));
	}, 60_000);

	// Repro B of round 8 (CLDMV/digby#43): a middle set (z.t. A) is the only one that has to drop. Full size 16,644
	// (the finding's number — which pins the filler at 16,236, the trigger r7 found, not the 16,176 the finding
	// named); at 16,626 the largest fitting prefix keeps everything around it — 7 of 8 answers, 16,626 octets —
	// while round 7's scan stopped at the first miss and returned 16,502 octets with 3 answers. This shape is also
	// the mutant frame of R8-2: the z.t. set's keep is what the drain lie (m3) used to let past the fit check.
	it("keeps the longest fitting prefix when a middle set drops (CLDMV/digby#43, repro B)", () => {
		const N = `${"w".repeat(60)}.${"x".repeat(63)}.example.`;
		const m = {
			id: 1,
			flags: { qr: true },
			questions: [{ name: "q.", type: TYPE.A, class: CLASS.IN }],
			answers: [
				bigTxt("f.t.", 16236),
				ns("e.t.", "s.q."),
				ns("l.t.", "s.q."),
				ns("y.t.", N),
				ns("e.t.", `p63.${N}`),
				ns("l.t.", `${"a".repeat(60)}1.${N}`),
				{ name: "z.t.", type: TYPE.A, class: CLASS.IN, ttl: 60, data: { address: "1.2.3.4" } },
				ns("y.t.", `b.${N}`)
			]
		};
		const full = encodeMessage(m).length;
		expect(full, "the repro's full encode (the finding's number)").toBe(16644);
		const capped = encodeCapped(m, { limit: full - 18 });
		expect(capped.truncated, "TC set").toBe(true);
		expect(capped.bytes.length, "dropping only z.t. fits, and that is what comes back").toBe(16626);
		const d = decodeMessage(capped.bytes);
		expect(d.answers, "7 of the 8 answers survive").toHaveLength(7);
		expect(d.answers.map((r) => r.name)).toEqual(["f.t.", "e.t.", "l.t.", "y.t.", "e.t.", "l.t.", "y.t."]);
		expect(d.flags.tc, "TC set").toBe(true);
	}, 60_000);
});

describe("encodeCapped: out-of-range registrations a shrink pulls back under 0x4000 (CLDMV/digby#43, round 10)", () => {
	const txtFiller = (n) => {
		const strings = [];
		let left = n;
		while (left > 255) {
			strings.push(new Uint8Array(255).fill(0x78));
			left -= 255;
		}
		if (left > 0) strings.push(new Uint8Array(left).fill(0x78));
		return { strings };
	};
	const bigTxt = (name, n) => ({ name, type: TYPE.TXT, class: CLASS.IN, ttl: 60, data: txtFiller(n) });
	const ns = (name, target) => ({ name, type: TYPE.NS, class: CLASS.IN, ttl: 60, data: { target } });

	// The drop-here stream's registration of a compression key is the key's FIRST write in stream order — and it is
	// a registration only while its real offset stays under 0x4000. The round-9 code dropped a registration whose
	// real offset was at or past 0x4000 at the moment its set folded, so the shrink that later pulled it back under
	// the boundary went unwatched: the examiner that had folded in the meantime kept writing the name in full in the
	// model, the total overcounted, and the prefix that fits was hidden (the model's one uncorrectable lie). Both
	// tests below pin shapes the round-9 tip got wrong; the fix records every registration and watches the
	// out-of-range ones in the drift-in heap (CLDMV/digby#43, round 10).

	it("keeps the 4-set prefix exactly when an out-of-range registration drifts back under and its examiner folds (CLDMV/digby#43, repro A)", () => {
		// The y.t. record's K registration lands past 0x4000 while its set folds (the kept l.t. records between the
		// measured ones shift it), the l.t. shrink compressing against y.t.'s earlier N pulls it back under, and the
		// e.t. examiner folded in between — so with the round-9 gate the model kept e.t.'s octets stale-high, the
		// 4-set prefix's total overcounted past the limit, and the encode returned the 3-set prefix: 16,376 octets
		// + TC at a limit the 4-set prefix (16,394) fits exactly (measured on the round-9 tip,
		// tmp/agents/r10-attachments/timing.tip.log).
		const N = `${"n".repeat(20)}.zz.`, K = `${"k".repeat(10)}.kk.`;
		const m = {
			id: 1,
			flags: { qr: true },
			questions: [{ name: "q.", type: TYPE.A, class: CLASS.IN }],
			answers: [bigTxt("f.t.", 16178), ns("l.t.", "s.q."), ns("y.t.", N), ns("l.t.", `a.${N}`), ns("y.t.", K), ns("e.t.", `c.${K}`), bigTxt("z.t.", 3000)]
		};
		const prefix4 = encodeMessage({ ...m, answers: m.answers.slice(0, 6) }).length;
		expect(prefix4, "the 4-set prefix the round-9 encode fell short of (the finding's number)").toBe(16394);
		const capped = encodeCapped(m, { limit: 16394 });
		expect(capped.truncated, "the z.t. set drops: TC").toBe(true);
		expect(capped.bytes.length, "the 4-set prefix fits the limit exactly").toBe(16394);
		const ref = encodeMessage({ ...m, answers: m.answers.slice(0, 6) });
		ref[2] |= TC_BIT >>> 8;
		expect(hex.to(capped.bytes), "byte for byte the 4-set prefix, TC patched").toBe(hex.to(ref));
		// and the differential holds across the limits from below the 4-set boundary through the full encode
		const full = encodeMessage(m).length;
		for (let limit = prefix4 - 800; limit <= full + 2; limit++) {
			const got = encodeCapped(m, { limit });
			const reference = oracleCapped(m, { limit });
			expect(got.truncated, `limit=${limit}: the truncation flag matches the best-fit reference`).toBe(reference.truncated);
			expect(hex.to(got.bytes), `limit=${limit}: the bytes match the best-fit reference`).toBe(hex.to(reference.bytes));
		}
	}, 120_000);

	it("matches the best-fit reference on the seed-101301 random shape at every prefix boundary (CLDMV/digby#43)", () => {
		// The review harness' random differential failed this seed at limits 16,430/16,431: got 16,208 + TC against
		// the best-fit 16,430 — an out-of-range registration the gate dropped, pulled back under by a shrink, its
		// examiner's octets stale-high, the fitting prefix hidden. The shape is generated by the committed seeded
		// generator (tests/helpers/capped-diff.mjs), so the case count is fixed, not wall-time.
		const m = genMessage(101301);
		const full = encodeMessage(m).length;
		// the decision boundaries: every first-appearance set prefix's size and its neighbours (the review harness'
		// limit set), via the shared helper
		const limits = boundaryLimits(m);
		expect(full, "the seed's full encode (the finding's number)").toBe(18465);
		expect(limits, "the harness' failing prefix size is among the boundaries").toContain(16430);
		for (const limit of limits) {
			const got = encodeCapped(m, { limit });
			const reference = oracleCapped(m, { limit });
			expect(got.truncated, `limit=${limit}: the truncation flag matches the best-fit reference`).toBe(reference.truncated);
			expect(hex.to(got.bytes), `limit=${limit}: the bytes match the best-fit reference`).toBe(hex.to(reference.bytes));
		}
	}, 120_000);
});
