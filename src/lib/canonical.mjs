/**
 *
 *	@Project: @cldmv/digby-ext-wire
 *	@Filename: src/lib/canonical.mjs
 *	@Date: 2026-12-23T20:20:56-08:00 (1798086056)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-12-23T20:20:56-08:00 (1798086056)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

/**
 * @fileoverview The canonical forms DNSSEC signs and orders by (RFC 4034 6), with no hashing and no cryptography.
 *
 * RFC 4034 6.2 point 3, as RFC 3597 7 and RFC 6840 5.1 leave it: "all uppercase US-ASCII letters in the DNS names
 * contained within the RDATA are replaced by the corresponding lowercase US-ASCII letters" for NS, MD, MF, CNAME, SOA,
 * MB, MG, MR, PTR, MINFO, MX, RP, AFSDB, RT, SIG, PX, NXT, NAPTR, KX, SRV, DNAME, A6 and RRSIG.
 *
 * RFC 4034 also lists HINFO and NSEC. RFC 6840 5.1: "DNS names in the RDATA section of NSEC resource records are not
 * converted to lowercase. DNS names in the RDATA section of RRSIG resource records are converted to lowercase" and
 * "Since HINFO records contain no domain names, they are not subject to case conversion".
 *
 * Every type not listed keeps its octets (RFC 3597 7: for "all other RR types ... no downcasing of embedded domain names
 * takes place"), SVCB, HTTPS and TSIG and unknown types among them.
 */

import { WireErrorCode, fail } from "./errors.mjs";
import { MAX_NAME, parseName } from "./names.mjs";
import { encodeRdataBytes } from "./rdata/index.mjs";

/** ASCII upper case to lower case, in place, over `octets[start, end)`; every other octet stays. */
function lower(octets, start = 0, end = octets.length) {
	for (let i = start; i < end; i++) if (octets[i] >= 0x41 && octets[i] <= 0x5a) octets[i] += 0x20;
	return octets;
}

/**
 * A name's wire form in lower case and uncompressed (RFC 4034 6.2 points 1 and 2).
 * @param {string} name - presentation form; must be absolute
 * @returns {Uint8Array}
 */
export function nameOctets(name) {
	const labels = parseName(name);
	let length = 1;
	for (const l of labels) length += l.length + 1;
	const out = new Uint8Array(length);
	let at = 0;
	for (const l of labels) {
		out[at++] = l.length;
		out.set(l, at);
		lower(out, at, at + l.length);
		at += l.length;
	}
	return out;
}

/** Two labels as "unsigned left-justified octet strings": "the absence of a octet sorts before a zero value octet". */
function compareLabels(a, b) {
	const n = Math.min(a.length, b.length);
	for (let i = 0; i < n; i++) if (a[i] !== b[i]) return a[i] < b[i] ? -1 : 1;
	return a.length === b.length ? 0 : a.length < b.length ? -1 : 1;
}

/**
 * Canonical DNS name order (RFC 4034 6.1): "sorting the names according to their most significant (rightmost) labels",
 * then the next, with "uppercase US-ASCII letters ... treated as if they were lowercase".
 * @param {string} a - absolute presentation form
 * @param {string} b - absolute presentation form
 * @returns {-1 | 0 | 1}
 */
export function compareNames(a, b) {
	const left = parseName(a).map((l) => lower(l));
	const right = parseName(b).map((l) => lower(l));
	for (let i = left.length - 1, j = right.length - 1; i >= 0 && j >= 0; i--, j--) {
		const order = compareLabels(left[i], right[j]);
		if (order !== 0) return order;
	}
	// every shared label is equal: the name that runs out of labels first sorts first
	return left.length === right.length ? 0 : left.length < right.length ? -1 : 1;
}

/**
 * Lower the name starting at `at` in place and return the offset behind it. The octets may be a caller's, for the types
 * the codec holds as raw octets, so the name is checked: no pointer (it has no message to point into), no extended label
 * type, within the rdata, at most 255 octets.
 */
function lowerName(octets, at) {
	const start = at;
	for (;;) {
		if (at >= octets.length) fail(WireErrorCode.TRUNCATED, "a name runs past the end of its field", at);
		const length = octets[at];
		if ((length & 0xc0) === 0xc0) fail(WireErrorCode.BAD_RDATA, "canonical rdata cannot be made from a compressed name", at);
		if (length & 0xc0) fail(WireErrorCode.BAD_LABEL_TYPE, `label type 0x${(length & 0xc0).toString(16)} is not supported`, at);
		const next = at + 1 + length;
		if (next > octets.length) fail(WireErrorCode.TRUNCATED, "a label runs past the end of its field", at);
		if (next - start > MAX_NAME) fail(WireErrorCode.NAME_TOO_LONG, `a name is longer than ${MAX_NAME} octets`, at);
		if (length === 0) return next;
		lower(octets, at + 1, next);
		at = next;
	}
}

// A step of a layout is a count of octets to pass over, or one of these.
const NAME = "name";
const STRING = "string"; // a length-prefixed character-string
const REST = "rest"; // whatever is left

const ONE_NAME = [NAME];
const TWO_NAMES = [NAME, NAME];
const NUMBER_NAME = [2, NAME]; // a 16-bit preference or subtype, then a name
const SIGNATURE = [18, NAME, REST]; // SIG (RFC 2535 4.1) and RRSIG (RFC 4034 3.1)

/** Where the names lie in the rdata of each listed type. A6 has a layout of its own, {@link lowerA6}. */
const LAYOUTS = new Map([
	[2, ONE_NAME], // NS
	[3, ONE_NAME], // MD
	[4, ONE_NAME], // MF
	[5, ONE_NAME], // CNAME
	[6, [NAME, NAME, 20]], // SOA
	[7, ONE_NAME], // MB
	[8, ONE_NAME], // MG
	[9, ONE_NAME], // MR
	[12, ONE_NAME], // PTR
	[14, TWO_NAMES], // MINFO (RFC 1035 3.3.7)
	[15, NUMBER_NAME], // MX
	[17, TWO_NAMES], // RP (RFC 1183 2.2)
	[18, NUMBER_NAME], // AFSDB (RFC 1183 1)
	[21, NUMBER_NAME], // RT (RFC 1183 3.3)
	[24, SIGNATURE], // SIG
	[26, [2, NAME, NAME]], // PX (RFC 2163 4)
	[30, [NAME, REST]], // NXT (RFC 2535 5.2)
	[33, [6, NAME]], // SRV
	[35, [4, STRING, STRING, STRING, NAME]], // NAPTR
	[36, NUMBER_NAME], // KX (RFC 2230 3.1)
	[39, ONE_NAME], // DNAME (RFC 6672 2.1)
	[46, SIGNATURE] // RRSIG
]);

const A6 = 38;

/** Lower the names of rdata laid out as `layout`; the layout must cover the rdata exactly. */
function lowerNames(octets, layout) {
	let at = 0;
	for (const step of layout) {
		if (step === NAME) at = lowerName(octets, at);
		else if (step === REST) at = octets.length;
		else {
			if (step === STRING && at >= octets.length) fail(WireErrorCode.TRUNCATED, "a character-string is missing", at);
			at += step === STRING ? 1 + octets[at] : step;
			if (at > octets.length) fail(WireErrorCode.TRUNCATED, "the rdata is cut short", octets.length);
		}
	}
	if (at !== octets.length) fail(WireErrorCode.RDLENGTH_MISMATCH, `${octets.length - at} octet(s) left over in the rdata`, at);
}

/**
 * A6 (RFC 2874 3.1.1): a prefix length of 0 to 128, "exactly enough octets" for the other 128 - length bits of the
 * address, then the prefix name, which "SHALL NOT be present if the prefix length is zero".
 */
function lowerA6(octets) {
	if (octets.length === 0) fail(WireErrorCode.TRUNCATED, "A6 rdata is empty", 0);
	const prefix = octets[0];
	if (prefix > 128) fail(WireErrorCode.BAD_RDATA, `an A6 prefix length is at most 128, got ${prefix}`, 0);
	const suffix = 1 + Math.ceil((128 - prefix) / 8);
	if (suffix > octets.length) fail(WireErrorCode.TRUNCATED, "the A6 address suffix is cut short", octets.length);
	const end = prefix === 0 ? suffix : lowerName(octets, suffix);
	if (end !== octets.length) fail(WireErrorCode.RDLENGTH_MISMATCH, `${octets.length - end} octet(s) left over in the rdata`, end);
}

/**
 * The rdata octets in the form that gets signed: no compression, and the names of the listed types in lower case. A
 * type with a typed codec takes its typed data; any other takes `{ data }`, its octets.
 * @param {number} type - an integer in 0..0xffff, neither reserved value
 * @param {object} data - as for `rdata.encode`
 * @returns {Uint8Array} a fresh array
 */
export function canonicalRdata(type, data) {
	// the encode checks the type and the data, copies the input and writes every name uncompressed
	const octets = encodeRdataBytes(type, data);
	if (type === A6) lowerA6(octets);
	else {
		const layout = LAYOUTS.get(type);
		if (layout) lowerNames(octets, layout);
	}
	return octets;
}
