/**
 *
 *	@Project: @cldmv/digby-ext-wire
 *	@Filename: src/api/wire/key/tag.mjs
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
 * @fileoverview Slothlet leaf — exposed at self.wire.key.tag; re-exports the codec's keyTag from src/lib/key.mjs. The DNSKEY key tag (RFC 4034 appendix B).
 */

import { keyTag } from "../../../lib/key.mjs";

export { keyTag as tag };
