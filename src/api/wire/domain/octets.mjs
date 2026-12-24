/**
 *
 *	@Project: @cldmv/digby-ext-wire
 *	@Filename: src/api/wire/domain/octets.mjs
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
 * @fileoverview Slothlet leaf — exposed at self.wire.domain.octets; re-exports the codec's nameOctets from src/lib/canonical.mjs. A name in wire form, lower case and uncompressed (RFC 4034 6.2).
 */

import { nameOctets } from "../../../lib/canonical.mjs";

export { nameOctets as octets };
