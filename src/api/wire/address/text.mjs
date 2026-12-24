/**
 *
 *	@Project: @cldmv/digby-ext-wire
 *	@Filename: src/api/wire/address/text.mjs
 *	@Date: 2026-12-23T23:50:07-08:00 (1798098607)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-12-23T23:50:07-08:00 (1798098607)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

/**
 * @fileoverview Slothlet leaf — exposed at self.wire.address.text; re-exports the codec's addressText from src/lib/addresses.mjs. An address written as text.
 */

import { addressText } from "../../../lib/addresses.mjs";

export { addressText as text };
