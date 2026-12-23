/**
 *
 *	@Project: @cldmv/digby-ext-wire
 *	@Filename: tests/helpers/throw-counter.mjs
 *	@Date: 2026-12-23T05:59:00-08:00 (1798034340)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-12-23T05:59:00-08:00 (1798034340)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

/**
 * @fileoverview Counts the exceptions a synchronous function throws, caught or not, with no timing involved
 * (CLDMV/digby#69). A worker thread attaches an inspector session to the main thread and pauses on every exception; each
 * pause is counted and resumed at once. The function under test runs on the main thread, and the main thread spins (never
 * blocks) while it waits for the worker, so the inspector's interrupts are served.
 */
import { Worker } from "node:worker_threads";

const WORKER_SOURCE = `
const { parentPort, workerData } = require("node:worker_threads");
const { Session } = require("node:inspector");
const ctl = new Int32Array(workerData.control);
const session = new Session();
session.connectToMainThread();
let counting = false;
session.on("Debugger.paused", (message) => {
	if (counting && (message.params.reason === "exception" || message.params.reason === "promiseRejection")) Atomics.add(ctl, 1, 1);
	session.post("Debugger.resume");
});
const post = (method, params) => new Promise((resolve, reject) => session.post(method, params, (err) => (err ? reject(err) : resolve())));
parentPort.on("message", async (message) => {
	if (message === "start") {
		await post("Debugger.enable");
		await post("Debugger.setPauseOnExceptions", { state: "all" });
		counting = true;
		Atomics.store(ctl, 0, 1);
	} else if (message === "stop") {
		counting = false;
		await post("Debugger.setPauseOnExceptions", { state: "none" });
		await post("Debugger.disable");
		Atomics.store(ctl, 0, 2);
	}
});
Atomics.store(ctl, 0, -1);
`;

const control = new SharedArrayBuffer(8);
const ctl = new Int32Array(control);
let worker = null;

/** Spin until the control word holds `value`, or fail after `ms`. The main thread keeps running, so the inspector can interrupt it. */
const spin = (value, ms) => {
	const end = Date.now() + ms;
	while (Atomics.load(ctl, 0) !== value) if (Date.now() > end) throw new Error(`throw counter: worker did not reach state ${value} within ${ms} ms`);
};

/** Start the counting worker. Call once before the first {@link countThrows}. */
export async function startThrowCounter() {
	if (worker !== null) return;
	Atomics.store(ctl, 0, 0);
	worker = new Worker(WORKER_SOURCE, { eval: true, workerData: { control } });
	await new Promise((resolve, reject) => {
		const deadline = Date.now() + 10000;
		const timer = setInterval(() => {
			if (Atomics.load(ctl, 0) === -1) {
				clearInterval(timer);
				resolve();
			} else if (Date.now() > deadline) {
				clearInterval(timer);
				reject(new Error("throw counter: the worker did not start within 10000 ms"));
			}
		}, 5);
		worker.once("error", (err) => {
			clearInterval(timer);
			reject(err);
		});
	});
}

/** Stop the counting worker. */
export async function stopThrowCounter() {
	if (worker === null) return;
	await worker.terminate();
	worker = null;
}

/**
 * Run `fn` and return how many exceptions were thrown while it ran, caught or not.
 * @param {() => void} fn - synchronous
 * @returns {number}
 */
export function countThrows(fn) {
	if (worker === null) throw new Error("throw counter: call startThrowCounter() first");
	Atomics.store(ctl, 1, 0);
	Atomics.store(ctl, 0, 0);
	worker.postMessage("start");
	let failed = false;
	try {
		spin(1, 10000);
		// one known exception first: a count that is not listening reads 0 here and fails, so it can never pass as "no throws"
		try {
			throw new Error("throw counter probe");
		} catch {}
		fn();
	} catch (err) {
		failed = true;
		throw err;
	} finally {
		worker.postMessage("stop");
		// a failed wait here is an error of its own, unless fn already threw
		try {
			spin(2, 10000);
		} catch (err) {
			if (!failed) throw err;
		}
	}
	const counted = Atomics.load(ctl, 1);
	if (counted < 1) throw new Error("throw counter: the probe exception was not counted");
	return counted - 1;
}
