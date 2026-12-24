/**
 *
 *	@Project: @cldmv/digby-ext-wire
 *	@Filename: src/lib/serial.mjs
 *	@Date: 2026-12-24T01:15:40-08:00 (1798103740)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-12-24T01:15:40-08:00 (1798103740)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

/**
 * @fileoverview Serial number arithmetic on 32 bits (RFC 1982), as SOA serials are compared.
 */

import { checkInt } from "./buffer.mjs";

/** 2 ^ (SERIAL_BITS - 1). */
const HALF = 0x80000000;

/**
 * What `a` is, seen from `b`. RFC 1982 3.2: s1 is greater than s2 when "(i1 < i2 and i2 - i1 > 2^(SERIAL_BITS - 1)) or
 * (i1 > i2 and i1 - i2 < 2^(SERIAL_BITS - 1))", less than it in the mirrored cases, and for some pairs "s1 is neither
 * greater than, nor less than, s2": those exactly half the range apart, which answer "none" both ways round.
 *
 * @param {number} a - a whole number from 0 to 4294967295
 * @param {number} b - the same
 * @returns {"newer" | "older" | "same" | "none"}
 * @throws {WireError} VALUE_OUT_OF_RANGE
 */
export function compareSerials(a, b) {
	checkInt(a, 0xffffffff, "serial");
	checkInt(b, 0xffffffff, "serial");
	// how far a is ahead of b, going round the 32 bits
	const ahead = (a - b) >>> 0;
	if (ahead === 0) return "same";
	if (ahead === HALF) return "none";
	return ahead < HALF ? "newer" : "older";
}
