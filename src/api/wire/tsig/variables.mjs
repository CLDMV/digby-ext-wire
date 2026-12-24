/**
 *
 *	@Project: @cldmv/digby-ext-wire
 *	@Filename: src/api/wire/tsig/variables.mjs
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
 * @fileoverview Slothlet leaf — exposed at self.wire.tsig.variables; re-exports the codec's tsigVariables from src/lib/tsig.mjs. Cross-extension callers reach the codec only through this leaf — never a deep import of another extension's lib. The leaf's named export matches its filename, so slothlet's single-export flatten places the codec's own export at the api path — that is what the ext-host's api.add mount needs, where a top-level default export would become the mount node itself (CLDMV/digby#42).
 */

import { tsigVariables } from "../../../lib/tsig.mjs";

export { tsigVariables as variables };
