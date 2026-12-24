/**
 *
 *	@Project: @cldmv/digby-ext-wire
 *	@Filename: src/api/wire/address/table.mjs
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
 * @fileoverview Slothlet leaf — exposed at self.wire.address.table; re-exports the codec's addressTable from src/lib/addresses.mjs. A table that finds the most specific range holding an address.
 */

import { addressTable } from "../../../lib/addresses.mjs";

export { addressTable as table };
