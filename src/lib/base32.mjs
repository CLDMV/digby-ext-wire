/**
 *
 *	@Project: @cldmv/digby-ext-wire
 *	@Filename: src/lib/base32.mjs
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
 * @fileoverview Base32hex without padding, as NSEC3 writes a hashed owner name (RFC 4648 7, RFC 5155 3.3: "an unpadded
 * sequence of case-insensitive base32 digits, without whitespace").
 */

import { asBytes } from "./buffer.mjs";
import { WireErrorCode, fail } from "./errors.mjs";
import { fromBase32Hex, toBase32Hex } from "./text.mjs";

/**
 * @param {Uint8Array | ArrayBuffer | ArrayBufferView} octets
 * @returns {string} upper case, no padding
 */
export function encodeBase32(octets) {
	return toBase32Hex(asBytes(octets));
}

/**
 * Strict: the 32 characters in either case and nothing else (no padding, no whitespace), a length that whole octets can
 * give, and zero in the bits left over.
 * @param {string} text
 * @returns {Uint8Array}
 */
export function decodeBase32(text) {
	// the alphabet is checked on the text as given: upper-casing first would turn U+0131 and U+017F into I and S
	if (typeof text !== "string" || !/^[0-9A-Va-v]*$/.test(text)) fail(WireErrorCode.BAD_PRESENTATION, "base32hex text holds only 0-9 and A-V, without padding");
	return fromBase32Hex(text, "base32hex text");
}
