/**
 *	@Project: @cldmv/digby-ext-wire
 *	@Filename: /tests/vitest-regex-guard.test.vitest.mjs
 *	@Date: 2026-11-30T00:00:00-08:00
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-11-30T00:00:00-08:00
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

/**
 * @fileoverview The vacuous-subset-matcher guard itself (see helpers/vitest-regex-guard.mjs): every committed test
 * file must be free of RegExp literals used as property values inside `toMatchObject(...)` — on vitest 5.1.1/5.1.2
 * such an assertion matches anything — and the checker must flag the exact shapes it exists for and nothing else
 * (the self-test, over inline fixtures). Red-first by construction: if the checker stops matching, the self-test's
 * `toHaveLength(1)` assertions fail before the tree-wide scan can ever report a clean tree.
 */

import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { findVacuousRegexMatchers, listTests } from "./helpers/vitest-regex-guard.mjs";

const TESTS = fileURLToPath(new URL(".", import.meta.url));

describe("no test asserts with a RegExp property value inside toMatchObject (the vacuous-subset-matcher guard)", () => {
	it("every committed test file is free of the vacuous shape", () => {
		const files = listTests(TESTS);
		expect(files.length).toBeGreaterThan(0);
		const violations = files.flatMap((file) => findVacuousRegexMatchers(file, readFileSync(file, "utf8")));
		expect(violations, `vacuous matchers:\n${violations.join("\n")}`).toEqual([]);
	});

	it("the checker flags the exact shapes it exists for — and nothing else (the self-test)", () => {
		// The vacuous shapes (vitest 5.1.1/5.1.2): a RegExp property value, at any depth, in any toMatchObject form.
		const bad = "expect(x).toMatchObject({ ok: false, message: /nope/ });";
		expect(findVacuousRegexMatchers("t.test.vitest.mjs", bad)).toHaveLength(1);
		const nested = "expect(x).toMatchObject({ a: { m: /zzz/ } });";
		expect(findVacuousRegexMatchers("t.test.vitest.mjs", nested)).toHaveLength(1);
		const rejects = "await expect(p).rejects.toMatchObject({ message: /zzz/ });";
		expect(findVacuousRegexMatchers("t.test.vitest.mjs", rejects)).toHaveLength(1);
		const resolves = "await expect(p).resolves.toMatchObject({ m: /zzz/ });";
		expect(findVacuousRegexMatchers("t.test.vitest.mjs", resolves)).toHaveLength(1);
		// …and none of the shapes that are fine: plain values, the stringMatching fix, and every matcher that is not vacuous.
		const plain = 'expect(x).toMatchObject({ ok: false, name: "TypeError" });';
		expect(findVacuousRegexMatchers("t.test.vitest.mjs", plain)).toEqual([]);
		const stringMatching = "expect(x).toMatchObject({ m: expect.stringMatching(/zzz/) });";
		expect(findVacuousRegexMatchers("t.test.vitest.mjs", stringMatching)).toEqual([]);
		const otherMatchers = 'expect(x).toEqual({ m: /zzz/ }); expect(x).toHaveProperty("m", /zzz/); expect(x).toStrictEqual({ m: /zzz/ });';
		expect(findVacuousRegexMatchers("t.test.vitest.mjs", otherMatchers)).toEqual([]);
		// The parser sees nodes, not text: a quoted pattern or a comment cannot produce a finding.
		const quoted = 'const s = "expect(x).toMatchObject({ m: /zzz/ });";';
		expect(findVacuousRegexMatchers("t.test.vitest.mjs", quoted)).toEqual([]);
		const commented = "// expect(x).toMatchObject({ m: /zzz/ });";
		expect(findVacuousRegexMatchers("t.test.vitest.mjs", commented)).toEqual([]);
	});
});
