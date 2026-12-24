/**
 *
 *	@Project: @cldmv/digby-ext-wire
 *	@Filename: src/lib/key.mjs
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
 * @fileoverview The DNSKEY key tag (RFC 4034 appendix B).
 */

import { TYPE } from "./constants.mjs";
import { WireErrorCode, fail } from "./errors.mjs";
import { encodeRdataBytes } from "./rdata/index.mjs";

/**
 * The key tag of a DNSKEY (or CDNSKEY) rdata: "the sum of the wire format of the DNSKEY RDATA broken into 2 octet
 * groups ... ignoring any carry bits", as the reference function of RFC 4034 appendix B computes it.
 *
 * Algorithm 1 (RSA/MD5) is refused. Appendix B.1 gives it another rule, and words it two ways that disagree: "the most
 * significant 16 bits of the least significant 24 bits in the public key modulus (in other words, the 4th to last and
 * 3rd to last octets of the public key modulus)". Of the last three octets, the upper two are the 3rd and 2nd to last.
 * @param {{ flags: number, protocol: number, algorithm: number, publicKey: Uint8Array }} data
 * @returns {number} 0 to 65535
 */
export function keyTag(data) {
	const octets = encodeRdataBytes(TYPE.DNSKEY, data);
	// read from the encoded copy, so the check and the sum see the same value
	if (octets[3] === 1) fail(WireErrorCode.VALUE_OUT_OF_RANGE, "no key tag for algorithm 1 (RSA/MD5): RFC 4034 appendix B.1 is not supported");
	let sum = 0;
	for (let i = 0; i < octets.length; i++) sum += i & 1 ? octets[i] : octets[i] << 8;
	sum += (sum >>> 16) & 0xffff;
	return sum & 0xffff;
}
