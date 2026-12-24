/**
 *
 *	@Project: @cldmv/digby-ext-wire
 *	@Filename: src/api/wire/rdata/canonical.mjs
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
 * @fileoverview Slothlet leaf — exposed at self.wire.rdata.canonical; re-exports the codec's canonicalRdata from src/lib/canonical.mjs. The rdata octets in the form DNSSEC signs (RFC 4034 6.2).
 */

import { canonicalRdata } from "../../../lib/canonical.mjs";

export { canonicalRdata as canonical };
