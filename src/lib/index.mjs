/**
 *
 *	@Project: @cldmv/digby-ext-wire
 *	@Filename: src/lib/index.mjs
 *	@Date: 2026-11-26T18:14:40-08:00 (1795745680)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-12-20T15:09:36-08:00 (1797808176)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

/**
 * @fileoverview The DNS wire codec's public surface. A pure module: no I/O, no network, `node:` built-ins only.
 *
 * - messages: {@link decodeMessage}, {@link encodeMessage}, {@link encodeCapped}, {@link appendTsig}, {@link tsigRecordSize}
 * - transports: {@link encodeForTransport}, {@link udpLimit}, {@link frameTcp}, {@link TcpFramer}
 * - rdata: {@link decodeRdataBytes}, {@link encodeRdataBytes}, {@link parseRdata}, {@link formatRdata}
 * - records in presentation form: {@link parseRecord}, {@link formatRecord}, {@link parseTtl}
 * - names: {@link canonicalName}, {@link namesEqual}, {@link parseName}, {@link formatName}
 * - constants and mnemonics: {@link TYPE}, {@link CLASS}, {@link RCODE}, {@link OPCODE}, {@link EDNS_OPTION}, {@link SVC_KEY}
 * - errors: {@link WireError}, {@link WireErrorCode}
 */

export { WireError, WireErrorCode } from "./errors.mjs";
export {
	CLASS,
	EDNS_OPTION,
	OPCODE,
	RCODE,
	SVC_KEY,
	TYPE,
	classFromString,
	classToString,
	svcKeyFromString,
	svcKeyToString,
	typeFromString,
	typeToString
} from "./constants.mjs";
export { MAX_MESSAGE } from "./buffer.mjs";
export { MAX_LABEL, MAX_NAME, MAX_NAME_OCTETS, canonicalName, formatName, labelCount, nameKey, namesEqual, parseName } from "./names.mjs";
export { appendTsig, decodeMessage, encodeCapped, encodeMessage, tsigRecordSize } from "./message.mjs";
export { DEFAULT_UDP_CAP, TCP_MAX, TcpFramer, UDP_MIN, encodeForTransport, frameTcp, udpLimit } from "./limits.mjs";
export { TYPED, decodeRdataBytes, encodeRdataBytes, formatGeneric, formatRdata, isTyped, parseRdata } from "./rdata/index.mjs";
export { formatRecord, parseRecord, parseTtl } from "./presentation.mjs";
