/**
 *
 *	@Project: @cldmv/digby-ext-wire
 *	@Filename: src/api/wire/domain/compare.mjs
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
 * @fileoverview Slothlet leaf — exposed at self.wire.domain.compare; re-exports the codec's compareNames from src/lib/canonical.mjs. Canonical DNS name order (RFC 4034 6.1).
 */

import { compareNames } from "../../../lib/canonical.mjs";

export { compareNames as compare };
