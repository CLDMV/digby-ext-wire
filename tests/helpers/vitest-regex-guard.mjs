/**
 *	@Project: @cldmv/digby-ext-wire
 *	@Filename: /tests/helpers/vitest-regex-guard.mjs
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
 * @fileoverview The vacuous-subset-matcher guard (the digby#59 part 3 B2 finding, generalized to this package): on
 * vitest 5.1.1/5.1.2 a RegExp literal used as a property value inside `toMatchObject(...)` matches ANYTHING — the
 * assertion checks nothing. This is the only vacuous shape (measured on both 5.1.1 and 5.1.2): `expect.objectContaining`
 * standalone, inside `toHaveBeenCalledWith`, or wrapped inside `toMatchObject`, plus `toHaveProperty(path, /re/)`,
 * `toStrictEqual` and `toEqual`, all compare a non-matching RegExp correctly. The guard therefore flags exactly one
 * thing: a RegExp literal sitting as the VALUE of a property, at any nesting depth, inside any `toMatchObject(...)`
 * call — including the `.rejects.` and `.resolves.` forms. Fix an assertion with `expect.stringMatching(/re/)` or a
 * separate `.toMatch(/re/)`.
 *
 * Like the catch-sites checker this parses, never greps: every test file is parsed with Vite's exported `parseAst`
 * (estree) — resolved from this package's graph when possible, else out of vitest's own dependency tree, with no new
 * dependency — so comments and strings can never produce a finding, and the text-adjacent shapes a regex scan would
 * misread (a ternary's `: /re/` arm, a division, a quoted pattern) are invisible to it.
 */

import { createRequire } from "node:module";
import { readdirSync } from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";

const req = createRequire(import.meta.url);

/** Vite's `parseAst` — resolved from this package's graph when possible, else out of vitest's own dependency tree. */
let parseAst;
try {
	({ parseAst } = await import("vite"));
} catch {
	// vite is vitest's dependency, not this package's — resolve it from vitest's own node_modules.
	const viteEntry = req.resolve("vite", { paths: [path.dirname(req.resolve("vitest/package.json"))] });
	({ parseAst } = await import(pathToFileURL(viteEntry).href));
}

/** Every `.test.vitest.mjs` under a directory, recursively (the fleet test-file naming convention). */
export function listTests(dir) {
	const files = [];
	const walk = (d) => {
		for (const entry of readdirSync(d, { withFileTypes: true })) {
			const p = path.join(d, entry.name);
			if (entry.isDirectory()) walk(p);
			else if (entry.name.endsWith(".test.vitest.mjs")) files.push(p);
		}
	};
	walk(dir);
	return files.sort();
}

/** Line number (1-based) of a character offset, given the precomputed line-start offsets. */
function lineOf(starts, offset) {
	if (starts.length === 0 || offset < starts[0]) return 1;
	let lo = 0;
	let hi = starts.length - 1;
	while (lo < hi) {
		const mid = (lo + hi + 1) >> 1;
		if (starts[mid] <= offset) lo = mid;
		else hi = mid - 1;
	}
	return lo + 2;
}

/** Walk an estree AST, skipping the position fields and the type tag itself. */
function walkAst(node, visit) {
	if (!node || typeof node !== "object") return;
	visit(node);
	for (const key of Object.keys(node)) {
		if (key === "type" || key === "start" || key === "end") continue;
		const value = node[key];
		if (Array.isArray(value)) {
			for (const child of value) walkAst(child, visit);
		} else if (value && typeof value === "object" && typeof value.type === "string") {
			walkAst(value, visit);
		}
	}
}

/** A RegExp literal: estree gives `Literal` nodes a `regex` descriptor (pattern + flags); other literals have none. */
function isRegexLiteral(node) {
	return node?.type === "Literal" && typeof node.regex === "object" && node.regex !== null;
}

/** The member name a call's callee selects — "toMatchObject" for both `x.toMatchObject(` and `x["toMatchObject"](`. */
function calleeName(callee) {
	if (callee?.type !== "MemberExpression") return null;
	if (callee.computed) {
		return callee.property?.type === "Literal" && typeof callee.property.value === "string" ? callee.property.value : null;
	}
	return callee.property?.type === "Identifier" ? callee.property.name : null;
}

/**
 * Every RegExp literal used as a property VALUE inside a `toMatchObject(...)` call in `source`, as
 * `file:line — message` strings (the catch-sites checker's shape). A property value at ANY depth counts —
 * `{ a: { m: /re/ } }` is as vacuous as `{ m: /re/ }` — while `expect.stringMatching(/re/)` does not: it is a
 * CallExpression's argument, not a property value.
 */
export function findVacuousRegexMatchers(file, source) {
	const starts = [];
	for (let i = 0; i < source.length; i++) if (source[i] === "\n") starts.push(i + 1);
	const ast = parseAst(source);
	const out = [];
	walkAst(ast, (node) => {
		if (node.type !== "CallExpression" || calleeName(node.callee) !== "toMatchObject") return;
		for (const arg of node.arguments) {
			walkAst(arg, (n) => {
				if (n.type === "Property" && isRegexLiteral(n.value)) {
					out.push(`${file}:${lineOf(starts, n.value.start)} — a RegExp literal as a property value inside toMatchObject(...) matches anything; assert with expect.stringMatching or toMatch`);
				}
			});
		}
	});
	return out;
}
