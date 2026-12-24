/**
 *
 *	@Project: @cldmv/digby-ext-wire
 *	@Filename: src/lib/tsig.mjs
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
 * @fileoverview What goes into a TSIG digest besides the message (RFC 8945 4.3.3, 5.3.1). No hashing and no keys: the
 * MAC is computed and checked by whoever holds the key.
 */

import { MAX_MESSAGE, Writer, cloneOptions } from "./buffer.mjs";
import { nameOctets } from "./canonical.mjs";
import { WireErrorCode, describe, fail } from "./errors.mjs";
import { checkedTsigRecord } from "./message.mjs";
import { bytes, obj, string } from "./rdata/common.mjs";

/**
 * The octets that follow the message in the digest. RFC 8945 4.3.3, in the order of its table: the key name "in
 * canonical wire format", class, TTL, the algorithm name "in canonical wire format", time signed, fudge, error, other
 * length, and other data "exactly as transmitted". The MAC and the original ID are not among them.
 *
 * With `timers` only time signed and fudge, 8 octets, for the second and later messages of a transfer (RFC 8945 5.3.1:
 * "only the timers are included in the second and subsequent messages, not all the TSIG variables").
 *
 * @param {object} record - a TSIG record: as tsig.split gives it, or one made for signing. Its MAC and original ID are
 *   not read
 * @param {object} [options]
 * @param {boolean} [options.timers=false]
 * @returns {Uint8Array} a fresh array
 * @throws {WireError}
 */
export function tsigVariables(record, options) {
	const o = cloneOptions(options, "the tsigVariables options");
	const timers = o.timers === undefined ? false : o.timers;
	if (typeof timers !== "boolean") fail(WireErrorCode.VALUE_OUT_OF_RANGE, `timers is true or false, got ${describe(timers)}`);
	const rec = checkedTsigRecord(record, "tsig.variables takes a TSIG record");
	obj(rec.data, "TSIG");
	const w = new Writer({ max: MAX_MESSAGE, compress: false });
	if (!timers) {
		w.raw(nameOctets(string(rec.name, "record name")));
		w.u16(rec.class);
		w.u32(rec.ttl);
		w.raw(nameOctets(string(rec.data.algorithm, "TSIG algorithm")));
	}
	w.u48(rec.data.timeSigned);
	w.u16(rec.data.fudge);
	if (!timers) {
		w.u16(rec.data.error);
		const other = bytes(rec.data.otherData, "TSIG other data");
		w.u16(other.length);
		w.raw(other);
	}
	return w.finish();
}
