/**
 *
 *	@Project: @cldmv/digby-ext-wire
 *	@Filename: src/api/wire/base32/decode.mjs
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
 * @fileoverview Slothlet leaf — exposed at self.wire.base32.decode; re-exports the codec's decodeBase32 from src/lib/base32.mjs. Strict base32hex without padding (RFC 4648 7).
 */

import { decodeBase32 } from "../../../lib/base32.mjs";

export { decodeBase32 as decode };
