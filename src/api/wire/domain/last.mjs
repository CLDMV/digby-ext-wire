/**
 *
 *	@Project: @cldmv/digby-ext-wire
 *	@Filename: src/api/wire/domain/last.mjs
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
 * @fileoverview Slothlet leaf — exposed at self.wire.domain.last; re-exports the codec's lastLabels from src/lib/names.mjs. The last labels of a name.
 */

import { lastLabels } from "../../../lib/names.mjs";

export { lastLabels as last };
