/**
 *
 *	@Project: @cldmv/digby-ext-wire
 *	@Filename: tests/wire/brand-check.test.vitest.mjs
 *	@Date: 2026-12-23T05:59:56-08:00 (1798034396)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-12-23T05:59:56-08:00 (1798034396)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

/**
 * @fileoverview The SharedArrayBuffer brand check on the encode path (CLDMV/digby#69, CLDMV/digby#39). The check must refuse
 * every SharedArrayBuffer form exactly as before and must not throw and catch for the plain values it is asked about: the
 * throws are counted, never timed.
 */

import { runInNewContext } from "node:vm";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { intrinsicBuffer, intrinsicView, isSharedBuffer } from "../../src/lib/buffer.mjs";
import { TYPE } from "../../src/lib/constants.mjs";
import { formatName } from "../../src/lib/names.mjs";
import { bytes } from "../../src/lib/rdata/common.mjs";
import { WireError } from "../../src/lib/errors.mjs";
import { decodeMessage, encodeCapped, encodeMessage } from "../../src/lib/message.mjs";
import { countThrows, startThrowCounter, stopThrowCounter } from "../helpers/throw-counter.mjs";

const flags = { qr: true, opcode: 0, aa: true, tc: false, rd: false, ra: false, z: false, ad: false, cd: false };
const message = (answers, authorities = []) => ({
	id: 1,
	flags,
	rcode: 0,
	questions: [{ name: "www.example.com.", type: TYPE.A, class: 1 }],
	answers,
	authorities,
	additionals: [],
	edns: null
});
const A = (i) => ({ name: "www.example.com.", type: TYPE.A, class: 1, ttl: 60, data: { address: `10.0.0.${i}` } });
const SOA = { name: "example.com.", type: TYPE.SOA, class: 1, ttl: 60, data: { mname: "ns.example.com.", rname: "host.example.com.", serial: 1, refresh: 1, retry: 1, expire: 1, minimum: 1 } };
const RRSIG = {
	name: "www.example.com.",
	type: TYPE.RRSIG,
	class: 1,
	ttl: 60,
	data: { typeCovered: TYPE.A, algorithm: 13, labels: 3, originalTtl: 60, expiration: 2000000000, inception: 1000000000, keyTag: 1, signerName: "example.com.", signature: new Uint8Array(64).fill(7) }
};
const generic = (data) => message([{ name: "x.example.com.", type: 999, class: 1, ttl: 0, data: { data } }]);
const code = (fn) => {
	try {
		fn();
	} catch (err) {
		if (!(err instanceof WireError)) throw err;
		return err.code;
	}
	return "no error";
};

/** Every way a SharedArrayBuffer, or a view over one, can arrive. Each is [name, make]. */
const sabForms = [
	["a bare SharedArrayBuffer", () => new SharedArrayBuffer(8)],
	["a growable SharedArrayBuffer", () => new SharedArrayBuffer(8, { maxByteLength: 16 })],
	["a Uint8Array over a SharedArrayBuffer", () => new Uint8Array(new SharedArrayBuffer(8))],
	["a DataView over a SharedArrayBuffer", () => new DataView(new SharedArrayBuffer(8))],
	["a SharedArrayBuffer wearing ArrayBuffer.prototype", () => Object.setPrototypeOf(new SharedArrayBuffer(8), ArrayBuffer.prototype)],
	["a SharedArrayBuffer with a faked ArrayBuffer tag", () => Object.defineProperty(new SharedArrayBuffer(8), Symbol.toStringTag, { value: "ArrayBuffer" })],
	[
		"a view over a SharedArrayBuffer with a faked ArrayBuffer tag",
		() => new Uint8Array(Object.defineProperty(new SharedArrayBuffer(8), Symbol.toStringTag, { value: "ArrayBuffer" }))
	],
	["a view over a SharedArrayBuffer wearing a faked tag itself", () => Object.defineProperty(new Uint8Array(new SharedArrayBuffer(8)), Symbol.toStringTag, { value: "Object" })],
	["a view over a SharedArrayBuffer with a swapped prototype", () => Object.setPrototypeOf(new Uint8Array(new SharedArrayBuffer(8)), Object.prototype)],
	["a DataView over a SharedArrayBuffer wearing Uint8Array.prototype", () => Object.setPrototypeOf(new DataView(new SharedArrayBuffer(8)), Uint8Array.prototype)],
	["a cross-realm SharedArrayBuffer", () => runInNewContext("new SharedArrayBuffer(8)")],
	["a cross-realm Uint8Array over a SharedArrayBuffer", () => runInNewContext("new Uint8Array(new SharedArrayBuffer(8))")],
	["a cross-realm DataView over a SharedArrayBuffer", () => runInNewContext("new DataView(new SharedArrayBuffer(8))")],
	[
		"a view over a SharedArrayBuffer with an own buffer property holding a plain ArrayBuffer",
		() => Object.defineProperty(new Uint8Array(new SharedArrayBuffer(8)), "buffer", { value: new ArrayBuffer(8) })
	],
	[
		"a view over a SharedArrayBuffer with an own buffer getter returning a plain ArrayBuffer",
		() => Object.defineProperty(new Uint8Array(new SharedArrayBuffer(8)), "buffer", { get: () => new ArrayBuffer(8) })
	]
];

/** The forms that are a buffer, not a view over one. */
const bareSabs = [
	["a bare SharedArrayBuffer", () => new SharedArrayBuffer(8)],
	["a growable SharedArrayBuffer", () => new SharedArrayBuffer(8, { maxByteLength: 16 })],
	["a SharedArrayBuffer wearing ArrayBuffer.prototype", () => Object.setPrototypeOf(new SharedArrayBuffer(8), ArrayBuffer.prototype)],
	["a SharedArrayBuffer with a faked ArrayBuffer tag", () => Object.defineProperty(new SharedArrayBuffer(8), Symbol.toStringTag, { value: "ArrayBuffer" })],
	["a cross-realm SharedArrayBuffer", () => runInNewContext("new SharedArrayBuffer(8)")]
];

/** Values that are not a SharedArrayBuffer and carry no buffer: the check must answer "no" without a throw. */
const notBuffers = [
	["a plain object", () => ({ address: "10.0.0.1" })],
	["a plain array", () => [1, 2, 3]],
	["a string", () => "example.com."],
	["a number", () => 60],
	["null", () => null],
	["undefined", () => undefined],
	["a plain ArrayBuffer", () => new ArrayBuffer(8)],
	["an object with a SharedArrayBuffer tag", () => ({ [Symbol.toStringTag]: "SharedArrayBuffer" })],
	["a plain ArrayBuffer with a SharedArrayBuffer tag", () => Object.defineProperty(new ArrayBuffer(8), Symbol.toStringTag, { value: "SharedArrayBuffer" })],
	["a Proxy over a SharedArrayBuffer", () => new Proxy(new SharedArrayBuffer(8), {})],
	["a Proxy over a plain object", () => new Proxy({}, {})],
	[
		"a revoked Proxy",
		() => {
			const { proxy, revoke } = Proxy.revocable({}, {});
			revoke();
			return proxy;
		}
	]
];

/** Normal views: they have a buffer and it is not shared. */
const normalViews = [
	["a Uint8Array", () => new Uint8Array([1, 2, 3, 4])],
	["a Uint8Array window", () => new Uint8Array(new ArrayBuffer(16), 4, 8)],
	["a Buffer", () => Buffer.from([1, 2, 3])],
	["a DataView", () => new DataView(new ArrayBuffer(8), 2, 4)],
	["a cross-realm Uint8Array", () => runInNewContext("new Uint8Array(4)")],
	["a cross-realm DataView", () => runInNewContext("new DataView(new ArrayBuffer(4))")],
	["a view with an own buffer property holding a SharedArrayBuffer", () => Object.defineProperty(new Uint8Array(4), "buffer", { value: new SharedArrayBuffer(4) })]
];

describe("the throw counter, and the encode path counted with it", () => {
	beforeAll(startThrowCounter);
	afterAll(stopThrowCounter);

	it("counts a caught exception, and counts none when nothing is thrown", () => {
		expect(countThrows(() => {})).toBe(0);
		expect(
			countThrows(() => {
				try {
					null.x;
				} catch {}
			})
		).toBe(1);
		expect(
			countThrows(() => {
				for (let i = 0; i < 3; i++)
					try {
						throw new Error("x");
					} catch {}
			})
		).toBe(3);
	});

	describe("no exception is thrown on the encode path (CLDMV/digby#69)", () => {
		const replies = {
			"one A record": message([A(1)]),
			"ten A records": message(Array.from({ length: 10 }, (_, i) => A(i))),
			"sixty A records": message(Array.from({ length: 60 }, (_, i) => A(i))),
			"a NODATA reply with a SOA": message([], [SOA]),
			"a signed answer": message([A(1), RRSIG])
		};
		for (const [what, reply] of Object.entries(replies))
			it(`encoding ${what} throws nothing`, () => {
				encodeMessage(reply); // a first call outside the count, so lazy module setup is not in it
				expect(countThrows(() => encodeMessage(reply))).toBe(0);
			});

		it("a capped encode and a decode throw nothing either", () => {
			const reply = replies["a signed answer"];
			const bytes = encodeMessage(reply);
			encodeCapped(reply, { limit: 512 });
			decodeMessage(bytes);
			expect(countThrows(() => encodeCapped(reply, { limit: 512 }))).toBe(0);
			expect(countThrows(() => decodeMessage(bytes))).toBe(0);
		});

		it("the brand check answers a plain value with no throw", () => {
			for (const [what, make] of notBuffers) {
				const v = make();
				expect(
					countThrows(() => isSharedBuffer(v)),
					what
				).toBe(0);
			}
		});

		it("the buffer read answers any value with no throw", () => {
			for (const [what, make] of [...notBuffers, ...normalViews]) {
				const v = make();
				expect(
					countThrows(() => intrinsicBuffer(v)),
					what
				).toBe(0);
				expect(
					countThrows(() => intrinsicView(v)),
					what
				).toBe(0);
			}
		});
	});
});

describe("the brand check keeps refusing every SharedArrayBuffer form (CLDMV/digby#39)", () => {
	it("isSharedBuffer says yes to a SharedArrayBuffer however it is dressed, and no to everything else", () => {
		for (const [what, make] of bareSabs) expect(isSharedBuffer(make()), what).toBe(true);
		for (const [what, make] of notBuffers) expect(isSharedBuffer(make()), what).toBe(false);
	});

	it("intrinsicBuffer reads the real buffer of a view and null for anything that is not one", () => {
		for (const [what, make] of notBuffers) expect(intrinsicBuffer(make()), what).toBe(null);
		for (const [what, make] of normalViews) {
			const buffer = intrinsicBuffer(make());
			expect(buffer, what).not.toBe(null);
			expect(isSharedBuffer(buffer), what).toBe(false);
		}
		const sabView = new Uint8Array(new SharedArrayBuffer(4));
		expect(isSharedBuffer(intrinsicBuffer(sabView))).toBe(true);
		// an own buffer property never redirects the read, in either direction
		const shadowed = Object.defineProperty(new Uint8Array(new SharedArrayBuffer(4)), "buffer", { value: new ArrayBuffer(4) });
		expect(isSharedBuffer(intrinsicBuffer(shadowed))).toBe(true);
		const shadowedPlain = Object.defineProperty(new Uint8Array(4), "buffer", { value: new SharedArrayBuffer(4) });
		expect(isSharedBuffer(intrinsicBuffer(shadowedPlain))).toBe(false);
	});

	it("intrinsicView reports the offset and length of a window, of a DataView and of a cross-realm view", () => {
		expect(intrinsicView(new Uint8Array(new ArrayBuffer(16), 4, 8))).toMatchObject({ byteOffset: 4, byteLength: 8 });
		expect(intrinsicView(new DataView(new ArrayBuffer(16), 2, 6))).toMatchObject({ byteOffset: 2, byteLength: 6 });
		expect(intrinsicView(runInNewContext("new DataView(new ArrayBuffer(16), 1, 3)"))).toMatchObject({ byteOffset: 1, byteLength: 3 });
		expect(intrinsicView(runInNewContext("new Uint8Array(new ArrayBuffer(16), 5, 2)"))).toMatchObject({ byteOffset: 5, byteLength: 2 });
		expect(intrinsicView({})).toBe(null);
	});

	describe("a DataView whose buffer is detached or shrunk", () => {
		const detached = () => {
			const ab = new ArrayBuffer(8);
			const dv = new DataView(ab);
			structuredClone(ab, { transfer: [ab] });
			return dv;
		};
		const shrunk = () => {
			const ab = new ArrayBuffer(8, { maxByteLength: 16 });
			const dv = new DataView(ab, 0, 8);
			ab.resize(4);
			return dv;
		};
		for (const [what, make] of [
			["detached", detached],
			["shrunk", shrunk]
		]) {
			it(`${what}: the view reads answer null and every entry refuses it as a WireError, never a raw error`, () => {
				expect(intrinsicView(make())).toBe(null);
				expect(intrinsicBuffer(make())).toBe(null);
				expect(code(() => bytes(make(), "r"))).toBe("VALUE_OUT_OF_RANGE");
				expect(code(() => formatName([make()]))).toBe("VALUE_OUT_OF_RANGE");
				// refused or encoded, but a raw error would escape code() and fail the row
				code(() => encodeMessage(generic(make())));
			});
		}
	});

	for (const [what, make] of sabForms)
		it(`encodeMessage refuses ${what} as record data`, () => {
			expect(code(() => encodeMessage(generic(make())))).toBe("NOT_CLONEABLE");
		});

	for (const [what, make] of normalViews.filter(([w]) => !/DataView/.test(w)))
		it(`encodeMessage still takes ${what} as record data`, () => {
			expect(code(() => encodeMessage(generic(make())))).toBe("no error");
		});

	it("a Proxy over a SharedArrayBuffer or a view is refused as a WireError, never a raw error", () => {
		for (const make of [() => new Proxy(new SharedArrayBuffer(8), {}), () => new Proxy(new Uint8Array(new SharedArrayBuffer(8)), {})])
			expect(["NOT_CLONEABLE", "VALUE_OUT_OF_RANGE"]).toContain(code(() => encodeMessage(generic(make()))));
	});

	it("a shared tag on a plain buffer or view does not make it shared, and is not refused", () => {
		const taggedBuffer = Object.defineProperty(new ArrayBuffer(8), Symbol.toStringTag, { value: "SharedArrayBuffer" });
		expect(isSharedBuffer(taggedBuffer)).toBe(false);
		const taggedView = Object.defineProperty(new Uint8Array(4), Symbol.toStringTag, { value: "SharedArrayBuffer" });
		expect(isSharedBuffer(intrinsicBuffer(taggedView))).toBe(false);
	});
});

describe("the check reads functions taken at load, never the live ones (CLDMV/digby#39)", () => {
	// every getter and function the brand check can use, patched to lie after the module loaded
	const patches = () => {
		const restore = [];
		const lie = (obj, key, descriptor) => {
			const saved = Object.getOwnPropertyDescriptor(obj, key);
			Object.defineProperty(obj, key, { configurable: true, ...descriptor });
			restore.push(() => Object.defineProperty(obj, key, saved));
		};
		const typed = Object.getPrototypeOf(Uint8Array.prototype);
		lie(ArrayBuffer.prototype, "byteLength", { get: () => 0 });
		lie(SharedArrayBuffer.prototype, "byteLength", {
			get() {
				throw new TypeError("patched");
			}
		});
		lie(typed, "buffer", { get: () => new ArrayBuffer(1) });
		lie(typed, "byteOffset", { get: () => 0 });
		lie(typed, "byteLength", { get: () => 0 });
		lie(typed, Symbol.toStringTag, { get: () => "Uint8Array" });
		lie(DataView.prototype, "buffer", { get: () => new ArrayBuffer(1) });
		lie(DataView.prototype, "byteOffset", { get: () => 0 });
		lie(DataView.prototype, "byteLength", { get: () => 0 });
		return () => restore.reverse().forEach((fn) => fn());
	};

	it("a SharedArrayBuffer is still refused and a plain one still accepted with every getter and `util.types` brand test patched", async () => {
		const { types } = await import("node:util");
		const brandTests = ["isSharedArrayBuffer", "isDataView", "isTypedArray", "isArrayBuffer"];
		const savedTypes = Object.fromEntries(brandTests.map((name) => [name, types[name]]));
		const sabInputs = sabForms.map(([what, make]) => [what, make()]);
		const plain = new Uint8Array([1, 2, 3]);
		const undo = patches();
		for (const name of brandTests) types[name] = () => false;
		try {
			for (const [what, v] of sabInputs) expect(code(() => encodeMessage(generic(v))), what).toBe("NOT_CLONEABLE");
			expect(code(() => encodeMessage(generic(plain)))).toBe("no error");
		} finally {
			for (const name of brandTests) types[name] = savedTypes[name];
			undo();
		}
	});
});
