/**
 *
 *	@Project: @cldmv/digby-ext-wire
 *	@Filename: tests/wire/dnssec.test.vitest.mjs
 *	@Date: 2026-12-23T20:22:51-08:00 (1798086171)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-12-23T20:22:51-08:00 (1798086171)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

/**
 * @fileoverview What the codec adds for DNSSEC (CLDMV/digby#16): rdata.canonical, domain.compare, domain.octets,
 * key.tag, base32.encode and base32.decode, all through the composed api.
 *
 * Vectors are copied from the RFC texts named beside them. RFC 4034 gives no canonical rdata vector, so the expected
 * octets of rdata.canonical are written out here from the rules of RFC 4034 6.2, RFC 3597 7 and RFC 6840 5.1.
 */

import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { composeTestHost } from "@cldmv/rummage/testing";
import { self } from "@cldmv/rummage/runtime";
import manifest from "../../rummage.manifest.mjs";
import { genName, genRdata, prng } from "../helpers/wire-gen.mjs";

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
const raw = (text) => Uint8Array.from(Buffer.from(text.replaceAll(" ", ""), "hex"));
const ascii = (text) => Uint8Array.from(Buffer.from(text, "latin1"));
const cat = (...parts) => Uint8Array.from(parts.flatMap((p) => [...p]));
/** A name in wire form from its labels, case as given. */
const n = (...labels) => cat(...labels.map((l) => cat([l.length], ascii(l))), [0]);

const LETTERS_UP = n("Host", "EXAMPLE");
const LETTERS_LOW = n("host", "example");
const NAME = "Host.EXAMPLE.";
const OTHER = "Mail.Example.";
const OTHER_LOW = n("mail", "example");
const OTHER_UP = n("Mail", "Example");

// ---------------------------------------------------------------- RFC vectors

/** [source, flags, protocol, algorithm, key tag, public key] */
const KEYS = [
	["RFC 4034 5.4", 256, 3, 5, 60485, "AQOeiiR0GOMYkDshWoSKz9XzfwJr1AYtsmx3TGkJaNXVbfi/2pHm822aJ5iI9BMzNXxeYCmZDRD99WYwYqUSdjMmmAphXdvxegXd/M5+X7OrzKBaMbCVdFLUUh6DhweJBjEVv5f2wwjM9XzcnOf+EPbtG9DMBmADjFDc2w/rljwvFw=="],
	["RFC 6605", 257, 3, 13, 55648, "GojIhhXUN/u4v54ZQqGSnyhWJwaubCvTmeexv7bR6edbkrSqQpF64cYbcB7wNcP+e+MAnLr+Wi9xMWyQLc8NAA=="],
	["RFC 6605", 257, 3, 14, 10771, "xKYaNhWdGOfJ+nPrL8/arkwf2EY3MDJ+SErKivBVSum1w/egsXvSADtNJhyem5RCOpgQ6K8X1DRSEkrbYQ+OB+v8/uX45NBwY8rp65F6Glur8I/mlVNgF6W/qTI37m40"],
	["RFC 8080", 257, 3, 15, 3613, "l02Woi0iS8Aa25FQkUd9RMzZHJpBoRQwAQEX1SxZJA4="],
	["RFC 8080", 257, 3, 15, 35217, "zPnZ/QwEe7S8C5SPz2OfS5RR40ATk2/rYnE9xHIEijs="],
	["RFC 8080", 257, 3, 16, 9713, "3kgROaDjrh0H2iuixWBrc8g2EpBBLCdGzHmn+G2MpTPhpj/OiBVHHSfPodx1FYYUcJKm1MDpJtIA"],
	["RFC 8080", 257, 3, 16, 38353, "kkreGWoccSDmUBGAe7+zsbG6ZAFQp+syPmYUurBRQc3tDjeMCJcVMRDmgcNLp5HlHAMy12VoISsA"],
	["RFC 5702", 256, 3, 8, 9033, "AwEAAcFcGsaxxdgiuuGmCkVImy4h99CqT7jwY3pexPGcnUFtR2Fh36BponcwtkZ4cAgtvd4Qs8PkxUdp6p/DlUmObdk="],
	["RFC 5702", 256, 3, 10, 3740, "AwEAAdHoNTOW+et86KuJOWRDp1pndvwb6Y83nSVXXyLA3DLroROUkN6X0O6pnWnjJQujX/AyhqFDxj13tOnD9u/1kTg7cV6rklMrZDtJCQ5PCl/D7QNPsgVsMu1J2Q8gpMpztNFLpPBz1bWXjDtaR7ZQBlZ3PFY12ZTSncorffcGmhOL"],
];

/** RFC 5155 appendix A: the hashed owners, in the order its NSEC3 records chain them (each "next" is the next owner). */
const HASHED = [
	"0p9mhaveqvm6t7vbl5lop2u3t2rp3tom",
	"2t7b4g4vsa5smi47k61mv5bv1a22bojr",
	"2vptu5timamqttgl4luu9kg21e0aor3s",
	"35mthgpgcu1qg68fab165klnsnk3dpvl",
	"b4um86eghhds6nea196smvmlo4ors995",
	"gjeqe526plbf1g8mklp59enfd789njgi",
	"ji6neoaepv8b5o6k4ev33abha8ht9fgc",
	"k8udemvp1j2f7eg6jebps17vp3n8i58h",
	"kohar7mbb8dc2ce8a9qvl8hon4k53uhi",
	"q04jkcevqvmu85r014c7dkba38o0ji5r",
	"r53bq7cc2uvmubfu5ocmm6pers9tk9en",
	"t644ebqk9bibcna874givr6joj62mlhv",
];

/** RFC 4034 6.1: "the following names are sorted in canonical DNS name order". */
const ORDER = [
	"example.",
	"a.example.",
	"yljkjljk.a.example.",
	"Z.a.example.",
	"zABC.a.EXAMPLE.",
	"z.example.",
	"\\001.z.example.",
	"*.z.example.",
	"\\200.z.example.",
];

describe("key.tag (RFC 4034 appendix B)", () => {
	for (const [source, flags, protocol, algorithm, tag, publicKey] of KEYS) {
		it(`${source}: algorithm ${algorithm} has key tag ${tag}`, () => {
			const data = { flags, protocol, algorithm, publicKey: Uint8Array.from(Buffer.from(publicKey, "base64")) };
			const before = hex(data.publicKey);
			expect(wire.key.tag(data)).toBe(tag);
			expect(hex(data.publicKey)).toBe(before);
		});
	}

	it("folds the carry once: an rdata whose sum passes 16 bits", () => {
		// ffff + ffff (flags, protocol, algorithm) + ffff = 0x2fffd; adding the carry 2 gives 0x2ffff, cut to 0xffff
		expect(wire.key.tag({ flags: 0xffff, protocol: 255, algorithm: 255, publicKey: raw("ffff") })).toBe(0xffff);
		// an odd last octet counts as the upper half of its group: 0101 + 030d + ab00
		expect(wire.key.tag({ flags: 257, protocol: 3, algorithm: 13, publicKey: raw("ab") })).toBe(0xaf0e);
	});

	it("refuses algorithm 1, whose rule appendix B.1 words two ways", () => {
		expect(code(() => wire.key.tag({ flags: 256, protocol: 3, algorithm: 1, publicKey: raw("0103aabbccdd") }))).toBe("VALUE_OUT_OF_RANGE");
	});

	it("checks its input like the rdata encoder", () => {
		expect(code(() => wire.key.tag(null))).toBe("VALUE_OUT_OF_RANGE");
		expect(code(() => wire.key.tag({ flags: 256, protocol: 3, algorithm: 13, publicKey: new Uint8Array(0) }))).toBe("BAD_RDATA");
		expect(code(() => wire.key.tag({ flags: 70000, protocol: 3, algorithm: 13, publicKey: raw("aa") }))).toBe("VALUE_OUT_OF_RANGE");
	});
});

describe("domain.compare (RFC 4034 6.1)", () => {
	it("orders the RFC's example, every pair both ways", () => {
		for (let i = 0; i < ORDER.length; i++)
			for (let j = 0; j < ORDER.length; j++) expect(wire.domain.compare(ORDER[i], ORDER[j]), `${ORDER[i]} against ${ORDER[j]}`).toBe(Math.sign(i - j));
	});

	it("the root first, a zero octet after no octet, escapes as their octets, case as nothing", () => {
		expect(wire.domain.compare(".", "\\000.")).toBe(-1);
		expect(wire.domain.compare("a.", "a\\000.")).toBe(-1);
		expect(wire.domain.compare("a\\000.", "a\\001.")).toBe(-1);
		expect(wire.domain.compare("\\065.", "a.")).toBe(0);
		// one label holding a dot is not two labels
		expect(wire.domain.compare("a\\.b.", "a.b.")).not.toBe(0);
		// "[" is 0x5b, below the lower case letters and above the upper case ones: folding goes to lower case
		expect(wire.domain.compare("[.", "A.")).toBe(-1);
		expect(wire.domain.compare(".", ".")).toBe(0);
	});

	it("refuses what is not an absolute name", () => {
		expect(code(() => wire.domain.compare("a", "a."))).toBe("RELATIVE_NAME");
		expect(code(() => wire.domain.compare("a.", "a"))).toBe("RELATIVE_NAME");
		expect(code(() => wire.domain.compare("a.", 5))).toBe("BAD_PRESENTATION");
		expect(code(() => wire.domain.compare("a..", "a."))).toBe("BAD_PRESENTATION");
	});
});

describe("domain.octets (RFC 4034 6.2)", () => {
	it("is the wire form, lower case, uncompressed", () => {
		expect(hex(wire.domain.octets("."))).toBe("00");
		expect(hex(wire.domain.octets(NAME))).toBe(hex(LETTERS_LOW));
		expect(hex(wire.domain.octets("A\\000\\.Z\\200.example."))).toBe(hex(cat([5, 0x61, 0, 0x2e, 0x7a, 200], n("example"))));
		// only US-ASCII letters fold: @ [ and the octets 0xc1, 0xe1 stay
		expect(hex(wire.domain.octets("\\064\\091\\193\\225."))).toBe("04405bc1e100");
	});

	it("refuses what is not an absolute name", () => {
		expect(code(() => wire.domain.octets("www"))).toBe("RELATIVE_NAME");
		expect(code(() => wire.domain.octets(""))).toBe("BAD_PRESENTATION");
		expect(code(() => wire.domain.octets(`${"a".repeat(64)}.`))).toBe("LABEL_TOO_LONG");
	});
});

describe("base32 (RFC 4648 7, RFC 5155 3.3)", () => {
	// RFC 4648 10, BASE32-HEX, with the padding taken off (RFC 5155 writes none)
	for (const [plain, text] of [["", ""], ["f", "CO"], ["fo", "CPNG"], ["foo", "CPNMU"], ["foob", "CPNMUOG"], ["fooba", "CPNMUOJ1"], ["foobar", "CPNMUOJ1E8"]]) {
		it(`RFC 4648: "${plain}" is "${text}"`, () => {
			expect(wire.base32.encode(ascii(plain))).toBe(text);
			expect(hex(wire.base32.decode(text))).toBe(hex(ascii(plain)));
			expect(hex(wire.base32.decode(text.toLowerCase()))).toBe(hex(ascii(plain)));
		});
	}

	it("RFC 5155 appendix A: every hashed owner is 20 octets, there and back, and the chain is in octet order", () => {
		const octets = HASHED.map((h) => wire.base32.decode(h));
		for (const [i, o] of octets.entries()) {
			expect(o.length).toBe(20);
			expect(wire.base32.encode(o)).toBe(HASHED[i].toUpperCase());
		}
		for (let i = 1; i < octets.length; i++) expect(Buffer.compare(octets[i - 1], octets[i])).toBe(-1);
	});

	it("refuses every other character, padding, a length no octets give and stray bits", () => {
		for (const bad of ["CO======", " CO", "CO ", "C O", "CO\n", "WW", "C!", "C", "CPN", "CPNMUO", "CP", "CPNH", "\u0131\u0131", "\u017f\u017f"])
			expect(code(() => wire.base32.decode(bad)), JSON.stringify(bad)).toBe("BAD_PRESENTATION");
		for (const bad of [undefined, null, 5, {}, ["CO"]]) expect(code(() => wire.base32.decode(bad))).toBe("BAD_PRESENTATION");
	});

	it("encodes octets only, and leaves them alone", () => {
		for (const bad of ["CO", null, 5, [1, 2], {}]) expect(code(() => wire.base32.encode(bad))).toBe("VALUE_OUT_OF_RANGE");
		expect(code(() => wire.base32.encode(new Uint8Array(new SharedArrayBuffer(4))))).toBe("NOT_CLONEABLE");
		const input = ascii("foobar");
		wire.base32.encode(input);
		expect(hex(input)).toBe(hex(ascii("foobar")));
	});
});

// ---------------------------------------------------------------- rdata.canonical

/** [what, type, data, expected octets]: the names of a listed type come out in lower case and nothing else changes. */
const LOWERED = [
	["NS", 2, { target: NAME }, LETTERS_LOW],
	["CNAME", 5, { target: NAME }, LETTERS_LOW],
	["PTR", 12, { target: NAME }, LETTERS_LOW],
	["MD", 3, { data: LETTERS_UP }, LETTERS_LOW],
	["MF", 4, { data: LETTERS_UP }, LETTERS_LOW],
	["MB", 7, { data: LETTERS_UP }, LETTERS_LOW],
	["MG", 8, { data: LETTERS_UP }, LETTERS_LOW],
	["MR", 9, { data: LETTERS_UP }, LETTERS_LOW],
	["DNAME, still raw octets in this codec", 39, { data: LETTERS_UP }, LETTERS_LOW],
	["SOA", 6, { mname: NAME, rname: OTHER, serial: 0x41424344, refresh: 0x45464748, retry: 1, expire: 2, minimum: 3 }, cat(LETTERS_LOW, OTHER_LOW, raw("41424344 45464748 00000001 00000002 00000003"))],
	["MX", 15, { preference: 0x4142, exchange: NAME }, cat(raw("4142"), LETTERS_LOW)],
	["MINFO", 14, { data: cat(LETTERS_UP, OTHER_UP) }, cat(LETTERS_LOW, OTHER_LOW)],
	["RP", 17, { data: cat(LETTERS_UP, OTHER_UP) }, cat(LETTERS_LOW, OTHER_LOW)],
	["AFSDB", 18, { data: cat(raw("4142"), LETTERS_UP) }, cat(raw("4142"), LETTERS_LOW)],
	["RT", 21, { data: cat(raw("4142"), LETTERS_UP) }, cat(raw("4142"), LETTERS_LOW)],
	["KX", 36, { data: cat(raw("4142"), LETTERS_UP) }, cat(raw("4142"), LETTERS_LOW)],
	["PX", 26, { data: cat(raw("4142"), LETTERS_UP, OTHER_UP) }, cat(raw("4142"), LETTERS_LOW, OTHER_LOW)],
	["SIG", 24, { data: cat(ascii("ABCDEFGHIJKLMNOPQR"), LETTERS_UP, ascii("SIG")) }, cat(ascii("ABCDEFGHIJKLMNOPQR"), LETTERS_LOW, ascii("SIG"))],
	["NXT", 30, { data: cat(LETTERS_UP, ascii("AB")) }, cat(LETTERS_LOW, ascii("AB"))],
	["SRV", 33, { priority: 0x4142, weight: 0x4344, port: 0x4546, target: NAME }, cat(raw("414243444546"), LETTERS_LOW)],
	["NAPTR", 35, { order: 0x4142, preference: 0x4344, flags: ascii("U"), services: ascii("E2U+SIP"), regexp: ascii("!A!B!"), replacement: NAME }, cat(raw("41424344"), [1], ascii("U"), [7], ascii("E2U+SIP"), [5], ascii("!A!B!"), LETTERS_LOW)],
	["A6 with no prefix", 38, { data: cat([0], ascii("ABCDEFGHIJKLMNOP")) }, cat([0], ascii("ABCDEFGHIJKLMNOP"))],
	["A6 with a prefix of 64", 38, { data: cat([64], ascii("ABCDEFGH"), LETTERS_UP) }, cat([64], ascii("ABCDEFGH"), LETTERS_LOW)],
	["A6 with a prefix of 127", 38, { data: cat([127], [0x41], LETTERS_UP) }, cat([127], [0x41], LETTERS_LOW)],
	["A6 with a prefix of 128", 38, { data: cat([128], LETTERS_UP) }, cat([128], LETTERS_LOW)],
	["RRSIG, signer lowered (RFC 6840 5.1)", 46, { typeCovered: 1, algorithm: 13, labels: 2, originalTtl: 3600, expiration: 0x41424344, inception: 0x45464748, keyTag: 0x4142, signerName: NAME, signature: ascii("SIG") }, cat(raw("0001 0d 02 00000e10 41424344 45464748 4142"), LETTERS_LOW, ascii("SIG"))]
];

/** [what, type, data, text the canonical octets must still hold]: not listed, so what rdata.encode writes. */
const KEPT = [
	["NSEC, next name keeps its case (RFC 6840 5.1)", 47, { next: NAME, types: [1] }, "EXAMPLE"],
	["SVCB (RFC 3597 7)", 64, { priority: 1, target: NAME, params: [] }, "EXAMPLE"],
	["HTTPS (RFC 3597 7)", 65, { priority: 1, target: NAME, params: [] }, "EXAMPLE"],
	["TSIG", 250, { algorithm: "HMAC-SHA256.", timeSigned: 1, fudge: 300, mac: ascii("MAC"), originalId: 1, error: 0, otherData: new Uint8Array(0) }, "HMAC-SHA256"],
	["HINFO holds no name (RFC 6840 5.1)", 13, { data: cat([3], ascii("CPU"), [2], ascii("OS")) }, "CPU"],
	["an unknown type", 65280, { data: LETTERS_UP }, "EXAMPLE"],
	["A", 1, { address: "10.0.10.65" }, ""],
	["AAAA", 28, { address: "2001:db8::41" }, ""],
	["TXT", 16, { strings: [ascii("ABC")] }, "ABC"],
	["OPT", 41, { options: [] }, ""],
	["DS", 43, { keyTag: 1, algorithm: 13, digestType: 2, digest: ascii("ABC") }, "ABC"],
	["SSHFP", 44, { algorithm: 1, fpType: 1, fingerprint: ascii("ABC") }, "ABC"],
	["DNSKEY", 48, { flags: 257, protocol: 3, algorithm: 13, publicKey: ascii("ABC") }, "ABC"],
	["NSEC3", 50, { hashAlgorithm: 1, flags: 0, iterations: 0, salt: ascii("AB"), nextHashed: ascii("CDE"), types: [1] }, "CDE"],
	["NSEC3PARAM", 51, { hashAlgorithm: 1, flags: 0, iterations: 0, salt: ascii("AB") }, "AB"],
	["TLSA", 52, { usage: 3, selector: 1, matchingType: 1, data: ascii("ABC") }, "ABC"],
	["CDS", 59, { keyTag: 1, algorithm: 13, digestType: 2, digest: ascii("ABC") }, "ABC"],
	["CDNSKEY", 60, { flags: 257, protocol: 3, algorithm: 13, publicKey: ascii("ABC") }, "ABC"],
	["CAA", 257, { flags: 0, tag: "ISSUE", value: ascii("CA.EXAMPLE") }, "CA.EXAMPLE"]
];

describe("rdata.canonical (RFC 4034 6.2, RFC 6840 5.1)", () => {
	for (const [what, type, data, expected] of LOWERED) {
		it(`lowers the names of ${what}`, () => {
			const before = structuredClone(data);
			expect(hex(wire.rdata.canonical(type, data))).toBe(hex(expected));
			expect(data).toEqual(before);
		});
	}

	for (const [what, type, data, held] of KEPT) {
		it(`keeps the octets of ${what}`, () => {
			const got = wire.rdata.canonical(type, data);
			expect(hex(got)).toBe(hex(wire.rdata.encode(type, data)));
			expect(Buffer.from(got).toString("latin1")).toContain(held);
		});
	}

	it("covers every type the codec has a typed codec for", () => {
		const covered = new Set([...LOWERED, ...KEPT].map((row) => row[1]));
		const typed = [1, 2, 5, 6, 12, 15, 16, 28, 33, 35, 41, 43, 44, 46, 47, 48, 50, 51, 52, 59, 60, 64, 65, 250, 257];
		expect(typed.filter((t) => !covered.has(t))).toEqual([]);
	});

	it("covers every type on the list of RFC 3597 7 (NSEC out, HINFO holding no name)", () => {
		const lowered = new Set(LOWERED.map((row) => row[1]));
		const listed = [2, 3, 4, 5, 6, 7, 8, 9, 12, 14, 15, 17, 18, 21, 24, 26, 30, 33, 35, 36, 38, 39, 46];
		expect([...lowered].sort((a, b) => a - b)).toEqual(listed);
	});

	it("answers a fresh array and leaves the caller's octets", () => {
		const data = { data: cat(LETTERS_UP) };
		const got = wire.rdata.canonical(39, data);
		expect(hex(data.data)).toBe(hex(LETTERS_UP));
		expect(got).not.toBe(data.data);
	});

	it("refuses raw octets that do not hold the names the type says", () => {
		const long = cat(...Array.from({ length: 4 }, () => cat([63], new Uint8Array(63).fill(0x61))), [0]);
		for (const [what, type, octets, expected] of [
			["a compression pointer", 39, raw("c000"), "BAD_RDATA"],
			["a pointer behind a label", 3, raw("0161c000"), "BAD_RDATA"],
			["an extended label type", 39, raw("4100"), "BAD_LABEL_TYPE"],
			["no root label", 39, raw("0161"), "TRUNCATED"],
			["a label past the end", 39, raw("0561"), "TRUNCATED"],
			["nothing at all", 39, raw(""), "TRUNCATED"],
			["a name of 257 octets", 39, long, "NAME_TOO_LONG"],
			["octets after the name", 39, raw("016100ff"), "RDLENGTH_MISMATCH"],
			["one name where two belong", 14, LETTERS_UP, "TRUNCATED"],
			["a number cut short", 36, raw("00"), "TRUNCATED"],
			["a signature header cut short", 24, raw("0001"), "TRUNCATED"],
			["A6 with nothing", 38, raw(""), "TRUNCATED"],
			["A6 with a prefix of 129", 38, raw("81"), "BAD_RDATA"],
			["A6 with a short suffix", 38, raw("404142"), "TRUNCATED"],
			["A6 with no prefix and a name", 38, cat([0], new Uint8Array(16), n("a")), "RDLENGTH_MISMATCH"],
			["A6 with a prefix and no name", 38, raw("80"), "TRUNCATED"]
		])
			expect(code(() => wire.rdata.canonical(type, { data: octets })), what).toBe(expected);
	});

	it("checks the type and the data like rdata.encode", () => {
		for (const type of [0, 65535, -1, 1.5, "NS", undefined]) expect(code(() => wire.rdata.canonical(type, { data: LETTERS_UP }))).toBe("VALUE_OUT_OF_RANGE");
		expect(code(() => wire.rdata.canonical(2, null))).toBe("VALUE_OUT_OF_RANGE");
		expect(code(() => wire.rdata.canonical(2, { target: "relative" }))).toBe("RELATIVE_NAME");
		expect(code(() => wire.rdata.canonical(39, { data: "x" }))).toBe("VALUE_OUT_OF_RANGE");
	});
});

// ---------------------------------------------------------------- seeded random runs

const SEED = 0x16c1;
// octets chosen to collide and to sit beside one another: zero, both cases, the characters around them, dot, backslash, 255
const OCTETS = [0, 1, 0x2a, 0x2e, 0x40, 0x41, 0x42, 0x5a, 0x5b, 0x5c, 0x61, 0x62, 0x7a, 0x7b, 0x80, 0xc1, 0xe1, 0xff];

/**
 * A generator that counts its draws and the different neighbouring pairs of values, so a run can show it did not go
 * round in a circle: in a cycle shorter than the run, pairs come back. (Single values may match by chance.)
 */
const counted = (seed) => {
	const g = prng(seed);
	const windows = new Set();
	let previous = -1;
	let draws = 0;
	const next = () => {
		const value = g.next();
		draws++;
		windows.add(`${previous} ${value}`);
		previous = value;
		return value;
	};
	const int = (lo, hi) => lo + Math.floor(next() * (hi - lo + 1));
	return { int, pick: (list) => list[int(0, list.length - 1)], report: () => ({ draws, distinct: windows.size }) };
};

const genLabels = (g) => Array.from({ length: g.int(0, 3) }, () => Array.from({ length: g.int(1, 3) }, () => g.pick(OCTETS)));
/** Labels as a name, every octet written `\DDD`: independent of the package's formatter. */
const spell = (labels) => (labels.length === 0 ? "." : labels.map((l) => l.map((o) => `\\${String(o).padStart(3, "0")}`).join("")).join(".") + ".");
const fold = (labels) => labels.map((l) => l.map((o) => (o >= 0x41 && o <= 0x5a ? o + 32 : o)));
const swap = (labels) => labels.map((l) => l.map((o) => (o >= 0x41 && o <= 0x5a ? o + 32 : o >= 0x61 && o <= 0x7a ? o - 32 : o)));

/** The reference order: the labels reversed, folded, compared as octet strings; then the count. */
const byReversedLabels = (a, b) => {
	const x = fold(a).reverse();
	const y = fold(b).reverse();
	for (let i = 0; i < Math.min(x.length, y.length); i++) {
		const order = Buffer.compare(Uint8Array.from(x[i]), Uint8Array.from(y[i]));
		if (order !== 0) return order;
	}
	return Math.sign(x.length - y.length);
};

/** How many of the seeded pairs `compare` answers differently from the reference, and how many different pairs ran. */
const orderRun = (compare) => {
	const g = counted(SEED);
	const pairs = new Set();
	let wrong = 0;
	for (let i = 0; i < 4000; i++) {
		const a = genLabels(g);
		// half the pairs share an ancestor, so the deeper labels decide them
		const b = g.int(0, 1) ? [...genLabels(g), ...a.slice(g.int(0, a.length))].slice(0, 6) : genLabels(g);
		pairs.add(`${spell(a)} ${spell(b)}`);
		if (compare(spell(a), spell(b)) !== byReversedLabels(a, b)) wrong++;
	}
	return { wrong, pairs: pairs.size, ...g.report() };
};

describe("seeded random runs", () => {
	it("domain.compare agrees with sorting the reversed labels, both ways round, and is total", () => {
		const run = orderRun((a, b) => wire.domain.compare(a, b));
		console.info(`DNSSEC order: ${run.pairs} different pairs, ${run.draws} draws, ${run.distinct} distinct neighbouring pairs`);
		expect(run.wrong).toBe(0);
		expect(run.pairs).toBeGreaterThan(3000);
		expect(run.distinct).toBe(run.draws);
		const g = counted(SEED + 1);
		const names = Array.from({ length: 400 }, () => genLabels(g));
		for (let i = 1; i < names.length; i++) {
			const [a, b] = [spell(names[i - 1]), spell(names[i])];
			expect(wire.domain.compare(a, b) + wire.domain.compare(b, a)).toBe(0);
			expect(wire.domain.compare(a, b) === 0).toBe(wire.domain.equal(a, b));
		}
		const sorted = names.map(spell).sort((a, b) => wire.domain.compare(a, b));
		expect(sorted).toEqual([...names].sort(byReversedLabels).map(spell));
		// transitive: no later name sorts before an earlier one
		for (let i = 0; i < sorted.length; i++) for (let j = i + 1; j < sorted.length; j += 7) expect(wire.domain.compare(sorted[i], sorted[j])).not.toBe(1);
	});

	it("the order run finds a planted fault: text order, and case taken as it is", () => {
		const text = (a, b) => (a < b ? -1 : a > b ? 1 : 0);
		const cased = (a, b) => {
			const key = (name) => name.split(".").filter(Boolean).reverse().join("\u0000");
			return text(key(a), key(b));
		};
		for (const fault of [text, cased]) expect(orderRun(fault).wrong).toBeGreaterThan(100);
	});

	it("domain.octets read back gives the same name, and case never matters", () => {
		const g = counted(SEED + 2);
		const seen = new Set();
		for (let i = 0; i < 2000; i++) {
			const labels = genLabels(g);
			const name = spell(labels);
			seen.add(name);
			const octets = wire.domain.octets(name);
			const back = wire.rdata.decode(2, octets).target;
			expect(wire.domain.equal(back, name)).toBe(true);
			expect(hex(wire.domain.octets(back))).toBe(hex(octets));
			expect(hex(wire.domain.octets(spell(swap(labels))))).toBe(hex(octets));
			expect(wire.domain.compare(spell(swap(labels)), name)).toBe(0);
		}
		console.info(`DNSSEC octets: ${seen.size} different names`);
		expect(seen.size).toBeGreaterThan(1000);
		expect(g.report().distinct).toBe(g.report().draws);
	});

	it("rdata.canonical: canonical of canonical is the same, for typed and unknown types", () => {
		const g = prng(SEED + 3);
		const pool = ["Host.Example.", "a.B.c.example.", "."];
		const typed = [1, 2, 5, 6, 12, 15, 16, 28, 33, 35, 43, 44, 46, 47, 48, 50, 51, 52, 59, 60, 64, 65, 257, 65280];
		const seen = new Set();
		for (let i = 0; i < 2000; i++) {
			const type = typed[i % typed.length];
			const data = genRdata(g, type, i % 2 ? pool : [genName(g, pool)]);
			const once = wire.rdata.canonical(type, data);
			seen.add(`${type} ${hex(once)}`);
			expect(hex(wire.rdata.canonical(type, wire.rdata.decode(type, once)))).toBe(hex(once));
		}
		console.info(`DNSSEC canonical: ${seen.size} different rdata`);
		expect(seen.size).toBeGreaterThan(1000);
	});

	it("rdata.canonical: in a listed type the case of a name never matters, in NSEC, SVCB and HTTPS it does", () => {
		const g = counted(SEED + 4);
		const seen = new Set();
		for (let i = 0; i < 500; i++) {
			const labels = [...genLabels(g), [0x61 + g.int(0, 25)]];
			const [a, b] = [spell(labels), spell(swap(labels))];
			seen.add(a);
			for (const [type, data] of [
				[2, (name) => ({ target: name })],
				[6, (name) => ({ mname: name, rname: name, serial: 1, refresh: 2, retry: 3, expire: 4, minimum: 5 })],
				[15, (name) => ({ preference: 1, exchange: name })],
				[33, (name) => ({ priority: 1, weight: 2, port: 3, target: name })],
				[46, (name) => ({ typeCovered: 1, algorithm: 13, labels: 1, originalTtl: 1, expiration: 2, inception: 1, keyTag: 1, signerName: name, signature: raw("01") })]
			])
				expect(hex(wire.rdata.canonical(type, data(a)))).toBe(hex(wire.rdata.canonical(type, data(b))));
			for (const [type, data] of [
				[47, (name) => ({ next: name, types: [1] })],
				[64, (name) => ({ priority: 1, target: name, params: [] })],
				[65, (name) => ({ priority: 1, target: name, params: [] })]
			])
				expect(hex(wire.rdata.canonical(type, data(a)))).not.toBe(hex(wire.rdata.canonical(type, data(b))));
		}
		console.info(`DNSSEC case: ${seen.size} different names`);
		expect(seen.size).toBeGreaterThan(300);
		expect(g.report().distinct).toBe(g.report().draws);
	});

	it("base32: there and back in either case, octet order kept, a stray character refused", () => {
		const g = counted(SEED + 5);
		const seen = new Set();
		let previous = new Uint8Array(20);
		for (let i = 0; i < 1500; i++) {
			const octets = Uint8Array.from({ length: i % 2 ? 20 : g.int(0, 40) }, () => g.int(0, 255));
			const text = wire.base32.encode(octets);
			seen.add(text);
			expect(text).toMatch(/^[0-9A-V]*$/);
			expect(text.length).toBe(Math.ceil((octets.length * 8) / 5));
			expect(hex(wire.base32.decode(text))).toBe(hex(octets));
			expect(hex(wire.base32.decode(text.toLowerCase()))).toBe(hex(octets));
			const at = g.int(0, text.length);
			expect(code(() => wire.base32.decode(`${text.slice(0, at)}${g.pick(["=", " ", "W", "z", "-", "\u0131"])}${text.slice(at)}`))).toBe("BAD_PRESENTATION");
			if (i % 2) {
				expect(text < wire.base32.encode(previous) ? -1 : 1).toBe(Buffer.compare(octets, previous) < 0 ? -1 : 1);
				previous = octets;
			}
		}
		console.info(`DNSSEC base32: ${seen.size} different texts`);
		expect(seen.size).toBeGreaterThan(1000);
		expect(g.report().distinct).toBe(g.report().draws);
	});
});

// ---------------------------------------------------------------- the surface

const NEW = ["rdata.canonical", "domain.compare", "domain.octets", "key.tag", "base32.encode", "base32.decode"];

describe("the six new leaves are published to peers", () => {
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
		const got = await host.run(() => [
			node().rdata.canonical(2, { target: "A." }).length,
			node().domain.compare("a.", "b."),
			node().domain.octets("A.").length,
			node().key.tag({ flags: 257, protocol: 3, algorithm: 13, publicKey: new Uint8Array([0xab]) }),
			node().base32.encode(new Uint8Array([0x66])),
			node().base32.decode("CO").length
		]);
		expect(got).toEqual([3, -1, 3, 0xaf0e, "CO", 1]);
	});
});
