/**
 *
 *	@Project: @cldmv/digby-ext-wire
 *	@Filename: src/api/wire/address/private.mjs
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
 * @fileoverview Slothlet leaf — exposed at self.wire.address.private; re-exports the codec's privateAddress from src/lib/addresses.mjs. Whether an address is private, the IPv4 address inside it read too.
 */

import { privateAddress } from "../../../lib/addresses.mjs";

export { privateAddress as private };
