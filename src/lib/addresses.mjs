/**
 *
 *	@Project: @cldmv/digby-ext-wire
 *	@Filename: src/lib/addresses.mjs
 *	@Date: 2026-12-23T23:18:15-08:00 (1798096695)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-12-23T23:18:15-08:00 (1798096695)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

/**
 * @fileoverview IP addresses as octets: reading one from text, the IPv4 address an IPv6 one carries, ranges, and which
 * addresses are private (CLDMV/digby#16, CLDMV/digby#122). An address is 4 or 16 octets. Nothing here changes what it
 * is given.
 */

import { intrinsicView } from "./buffer.mjs";
import { WireError, WireErrorCode, fail } from "./errors.mjs";
import { bytes } from "./rdata/common.mjs";
import { parseIPv4, parseIPv6 } from "./text.mjs";

/** The bits of octet `i` that a prefix of `length` bits covers. */
const maskAt = (length, i) => (0xff << (8 - Math.min(8, Math.max(0, length - 8 * i)))) & 0xff;

/** A range: `size` octets that start with `head`, the rest zero, and a prefix length. */
const block = (size, length, ...head) => Object.freeze({ octets: Object.freeze(Array.from({ length: size }, (_, i) => head[i] ?? 0)), length });

/** The private ranges: RFC 1918, 1122 (loopback), 3927, 6598, 4291 (loopback, link-local) and 4193. */
const STANDARD = Object.freeze([
	block(4, 8, 10),
	block(4, 12, 172, 16),
	block(4, 16, 192, 168),
	block(4, 8, 127),
	block(4, 16, 169, 254),
	block(4, 10, 100, 64),
	block(16, 128, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1),
	block(16, 10, 0xfe, 0x80),
	block(16, 7, 0xfc)
]);

/** The IPv6 ranges that carry an IPv4 address: the form, the range, and the octet the IPv4 address starts at. */
const CARRIERS = Object.freeze([
	["mapped", block(16, 96, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff), 12],
	["translated", block(16, 96, 0, 0x64, 0xff, 0x9b), 12],
	["tunnelled", block(16, 16, 0x20, 0x02), 2]
]);

/** The translation prefix for use inside one network (RFC 8215). */
const LOCAL_TRANSLATION = block(16, 48, 0, 0x64, 0xff, 0x9b, 0, 0x01);

/** Whether the octets are of the range's family and start with its prefix. */
function covers(range, octets) {
	if (range.octets.length !== octets.length) return false;
	for (let i = 0; i * 8 < range.length; i++) if ((range.octets[i] ^ octets[i]) & maskAt(range.length, i)) return false;
	return true;
}

/** The octets, when they are an address: a plain view of them, so nothing set on the array is read after this. */
function address(octets) {
	bytes(octets, "an address");
	// the size the array really has: an own `length` property must not stand in for it (CLDMV/digby#39)
	const { buffer, byteOffset, byteLength: size } = intrinsicView(octets);
	if (size !== 4 && size !== 16) fail(WireErrorCode.VALUE_OUT_OF_RANGE, "an address is 4 or 16 octets");
	return new Uint8Array(buffer, byteOffset, size);
}

/** A range's octets and length, each read once, when they are a range. */
function rangeOf(range) {
	let given;
	let length;
	try {
		({ octets: given, length } = range);
	} catch {
		// null, undefined, or a getter that throws
		fail(WireErrorCode.VALUE_OUT_OF_RANGE, "a range is { octets, length }");
	}
	const octets = address(given);
	if (!Number.isInteger(length) || length < 0 || length > octets.length * 8) fail(WireErrorCode.VALUE_OUT_OF_RANGE, "a range's length does not fit its address");
	return { octets, length };
}

/**
 * The octets of an address written as text, read as A and AAAA rdata are.
 * @param {string} text
 * @returns {Uint8Array|null} 4 or 16 octets; null for anything that is no address (a zone index, a port and brackets
 *   included)
 */
export function addressOctets(text) {
	if (typeof text !== "string") return null;
	try {
		return text.includes(":") ? parseIPv6(text) : parseIPv4(text);
	} catch (err) {
		if (err instanceof WireError) return null;
		throw err;
	}
}

/**
 * The IPv4 address inside a mapped (`::ffff:0:0/96`), translated (`64:ff9b::/96`) or tunnelled (`2002::/16`) one.
 * @param {Uint8Array} octets
 * @returns {{ form: "mapped"|"translated"|"tunnelled", octets: Uint8Array }|null}
 */
export function innerAddress(octets) {
	octets = address(octets);
	for (const [form, range, at] of CARRIERS) {
		if (covers(range, octets)) return { form, octets: Uint8Array.of(octets[at], octets[at + 1], octets[at + 2], octets[at + 3]) };
	}
	return null;
}

/**
 * A range written as `address/length`, or one address as the range of just itself. A mapped range of /96 or longer is
 * the IPv4 range.
 * @param {string} text
 * @returns {{ octets: Uint8Array, length: number, exact: boolean }|null} bits after the prefix are cleared, and `exact`
 *   says that none was set; null when the text is no range
 */
export function addressRange(text) {
	if (typeof text !== "string") return null;
	const slash = text.indexOf("/");
	const given = addressOctets(slash < 0 ? text : text.slice(0, slash));
	if (given === null) return null;
	let length = given.length * 8;
	if (slash >= 0) {
		const prefix = text.slice(slash + 1);
		if (!/^(?:0|[1-9]\d{0,2})$/.test(prefix) || Number(prefix) > length) return null;
		length = Number(prefix);
	}
	const octets = given.map((o, i) => o & maskAt(length, i));
	const exact = octets.every((o, i) => o === given[i]);
	// only a length of /96 or more leaves a mapped address mapped
	const carried = innerAddress(octets);
	if (carried?.form === "mapped") return { octets: carried.octets, length: length - 96, exact };
	return { octets, length, exact };
}

/**
 * Whether the address is inside the range. An address of the other family never is.
 * @param {{ octets: Uint8Array, length: number }} range
 * @param {Uint8Array} octets
 * @returns {boolean}
 */
export function rangeHolds(range, octets) {
	return covers(rangeOf(range), address(octets));
}

/**
 * Whether the address is in one of the private ranges, exactly as given: an IPv4 address carried inside it is not read.
 * @param {Uint8Array} octets
 * @returns {boolean}
 */
export function standardAddress(octets) {
	octets = address(octets);
	for (const range of STANDARD) if (covers(range, octets)) return true;
	return false;
}

/**
 * Whether the address is private, for hiding and refusing: it is in a private range, or the IPv4 address it carries is,
 * or it lies in `64:ff9b:1::/48`.
 * @param {Uint8Array} octets
 * @returns {boolean}
 */
export function privateAddress(octets) {
	octets = address(octets);
	if (standardAddress(octets) || covers(LOCAL_TRANSLATION, octets)) return true;
	const carried = innerAddress(octets);
	return carried !== null && standardAddress(carried.octets);
}
