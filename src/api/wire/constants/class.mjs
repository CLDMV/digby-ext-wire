/**
 *
 *	@Project: @cldmv/digby-ext-wire
 *	@Filename: src/api/wire/constants/class.mjs
 *	@Date: 2026-11-27T14:00:26-08:00 (1795816826)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-12-20T15:09:34-08:00 (1797808174)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

/**
 * @fileoverview Slothlet leaf — exposed at self.wire.constants.class; answers the codec's frozen class table from src/lib/constants.mjs (the leaf function is `klass` — `class` is a reserved word). Cross-extension callers reach the codec only through this leaf — never a deep import of another extension's lib. The leaf's named export matches its filename, so slothlet's single-export flatten places the codec's own export at the api path — that is what the ext-host's api.add mount needs, where a top-level default export would become the mount node itself (CLDMV/digby#42). Data composes as a zero-arg leaf function returning the frozen table or constant (CLDMV/digby#42 A1: an object export composes as a namespace wrapper — the table itself is not what a caller reads back).
 */

import { CLASS } from "../../../lib/constants.mjs";

export { klass as class };

function klass() {
	return CLASS;
}
