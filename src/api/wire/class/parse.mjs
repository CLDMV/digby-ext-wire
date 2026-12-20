/**
 *
 *	@Project: @cldmv/digby-ext-wire
 *	@Filename: src/api/wire/class/parse.mjs
 *	@Date: 2026-11-27T14:01:15-08:00 (1795816875)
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
 * @fileoverview Slothlet leaf — exposed at self.wire.class.parse; re-exports the codec's classFromString from src/lib/constants.mjs. Cross-extension callers reach the codec only through this leaf — never a deep import of another extension's lib. The leaf's named export matches its filename, so slothlet's single-export flatten places the codec's own export at the api path (CLDMV/digby#42).
 */

import { classFromString } from "../../../lib/constants.mjs";

export { classFromString as parse };