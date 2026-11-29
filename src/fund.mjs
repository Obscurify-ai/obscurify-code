// /fund: pay for Obscurify from inside the agent without tying the payment to the account.
//
// It is @obscurify/cli's blind-voucher flow, run here: open an order with no account attached,
// show where to pay (with a QR code), make fresh vouchers on this machine once the payment
// confirms and have them signed blind, then deposit them into the account after a random
// 5 to 60 minute wait, so the payment and the credit can't be matched by time. The unlinkable
// proxy then draws on that balance for its own session vouchers. Vouchers wait in the same
// wallet file the CLI uses (~/.local/share/obscurify/<site>/vouchers.json), so either tool can
// finish what the other started. Card payments need Stripe's form: obscurify.ai/account.

import { randomBytes } from "node:crypto";
import { closeSync, mkdirSync, openSync, readFileSync, rmSync, writeSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname } from "node:path";
import * as vouchers from "@obscurify/cli/lib/vouchers.mjs";
import { walletPath } from "@obscurify/cli/lib/wallet.mjs";

const qrcode = createRequire(import.meta.url)("qrcode-terminal");
export const METHODS = ["xmr", "btc", "lightning", "usdc", "usdt", "eth"];
const dollars = (c) => `$${(c / 100).toFixed(2)}`;
const sleepSync = (ms) => Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);

const qr = (text) => new Promise((resolve) => qrcode.generate(text, { small: true }, resolve));

/** Payment URI a wallet app understands, where there's a standard one. */
function uri(coin, address, amount) {
	const c = coin.toUpperCase();
	if (c === "XMR") return `monero:${address}${amount ? `?tx_amount=${amount}` : ""}`;
	if (c === "BTC") return `bitcoin:${address}${amount ? `?amount=${amount}` : ""}`;
	if (c === "LIGHTNING" || /^ln(bc|tb)/i.test(address)) return `lightning:${address}`;
	return address;
}

// One process at a time touches the voucher wallet: two sessions collecting or redeeming at
// once would each load, change and save the file, and one would drop the other's vouchers.
export function lock(path) {
	const file = `${path}.lock`;
	mkdirSync(dirname(file), { recursive: true, mode: 0o700 });
	const mine = `${process.pid}:${randomBytes(8).toString("hex")}`;
	for (let attempt = 0; attempt < 3; attempt++) {
		try {
			const fd = openSync(file, "wx", 0o600);
			try {
				writeSync(fd, mine);
			} finally {
				closeSync(fd);
			}
			return () => {
				try {
					if (readFileSync(file, "utf8").trim() === mine) rmSync(file, { force: true });
				} catch {}
			};
		} catch (e) {
			if (e.code !== "EEXIST") throw e;
			let raw = "";
			for (let r = 0; r < 3; r++) {
				try {
					raw = readFileSync(file, "utf8").trim();
				} catch {
					raw = "";
				}
				if (raw) break;
				sleepSync(25);
			}
			const pid = Number(raw.split(":")[0]);
			let alive = false;
			if (Number.isInteger(pid) && pid > 0) {
				try {
					process.kill(pid, 0);
					alive = true;
				} catch (err) {
					alive = err.code !== "ESRCH";
				}
			}
			if (alive) return undefined;
			rmSync(file, { force: true });
		}
	}
	return undefined;
}

export function createFunding({ origin, apiKey, notify, onFunded, pollMs = 10_000 }) {
	const ctx = () => vouchers.context(origin(), undefined);
	const watching = new Map(); // order id -> deadline ms
	let release; // held while this process has active funding work on the wallet
	const own = () => (release ??= lock(walletPath(origin())));
	const busy = () => new Error("Another obscurify-code (or a /fund in another session) is working the voucher wallet right now; try again when it's done.");
	let queue = Promise.resolve();
	let inFlight = 0;
	let timer;
	let pollTimer;
	let pollActive = false;
	let stopped = false;

	const maybeRelease = () => {
		if (inFlight === 0 && watching.size === 0 && !timer) {
			release?.();
			release = undefined;
		}
	};

	// Serialize every read-modify-write against vouchers.json inside this process.
	const serialize = (fn) => {
		inFlight++;
		const run = () => fn();
		const p = queue.then(run, run);
		queue = p.catch(() => {}).finally(() => {
			inFlight--;
			maybeRelease();
		});
		return p;
	};

	function schedulePoll(ms = pollMs) {
		if (stopped || pollTimer || !watching.size) return;
		pollTimer = setTimeout(() => {
			pollTimer = undefined;
			void runPoll();
		}, ms);
		pollTimer.unref?.();
	}

	async function runPoll() {
		if (stopped || pollActive || !watching.size) return;
		pollActive = true;
		try {
			const now = Date.now();
			for (const [orderId, deadline] of [...watching.entries()]) {
				if (stopped) break;
				if (now >= deadline) {
					watching.delete(orderId);
					continue;
				}
				try {
					const { total, states } = await serialize(() => vouchers.collect(ctx(), { only: orderId }));
					if (total > 0) {
						watching.delete(orderId);
						notify(`Payment arrived: ${dollars(total)} in blind vouchers. They go into your account after a random wait (5 to 60 minutes).`, "info");
						await depositWhenDue();
						continue;
					}
					const st = states[0]?.status;
					if (!st || st.status === "expired") watching.delete(orderId);
				} catch (e) {
					notify(`Funding: ${e.message}`, "error");
				}
			}
		} finally {
			pollActive = false;
			if (!stopped && watching.size) schedulePoll();
			else maybeRelease();
		}
	}

	/** Opens an order and returns lines to show (addresses, amounts, QR codes). */
	async function buy(amount, method) {
		if (!own()) throw busy();
		const order = await serialize(async () => {
			if (!own()) throw busy();
			const res = await vouchers.buy(ctx(), { method, amount });
			watching.set(res.order_id, Date.now() + 120 * 60_000);
			return res;
		});
		const lines = [`Order ${order.order_id}: pay ${amount ? `$${amount}` : "any amount"} with ${method.toUpperCase()}. No account is attached to it.`];
		for (const [coin, address] of Object.entries(order.addresses ?? {})) {
			const howMuch = order.amounts?.[coin];
			// A code fence keeps the QR's columns in chat front ends; the link opens a wallet app on
			// the same device (a phone can't scan its own screen).
			lines.push("", `${coin}: ${howMuch ? `${howMuch} to ` : ""}\`${address}\``, `[Open in a wallet app](${uri(coin, address, howMuch)})`, "```", await qr(uri(coin, address, howMuch)), "```");
		}
		lines.push("Waiting for the payment here; /fund status shows where it is. You can quit: the next start picks it up.");
		if (!pollActive && !pollTimer) schedulePoll();
		return lines.join("\n");
	}

	/** Deposits every voucher whose wait is over, then sleeps until the next one is due. */
	async function depositWhenDue() {
		clearTimeout(timer);
		timer = undefined;
		if (stopped) {
			maybeRelease();
			return;
		}
		const key = await apiKey();
		const s = vouchers.summary(ctx());
		if (!s.held_cents) {
			maybeRelease();
			return;
		}
		if (!key) {
			notify(`${dollars(s.held_cents)} in vouchers is waiting for an account: /login with your API key, then /fund redeem.`, "warning");
			maybeRelease();
			return;
		}
		if (s.ready_cents) {
			const r = await serialize(() => vouchers.redeem(ctx(), key));
			if (r.credited_usd) {
				onFunded?.();
				notify(`Deposited $${r.credited_usd.toFixed(2)} into your account.${r.balance != null ? ` Balance: $${Number(r.balance).toFixed(2)}.` : ""}`, "info");
			}
		}
		const next = vouchers.summary(ctx()).next_ready_at;
		if (next && !stopped) {
			timer = setTimeout(() => {
				timer = undefined;
				depositWhenDue().catch((e) => notify(`Funding: ${e.message}`, "error"));
			}, Math.max(1000, next - Date.now()));
			timer.unref?.();
		}
		maybeRelease();
	}

	/** On start: resume watching open orders and deposit anything due (unless another process is). */
	async function resume() {
		const s = vouchers.summary(ctx());
		if (!s.open_orders.length && !s.held_cents) return;
		if (!own()) return;
		for (const o of s.open_orders) if (o.status !== "expired") watching.set(o.order_id, Date.now() + 120 * 60_000);
		if (watching.size && !pollActive && !pollTimer) void runPoll();
		if (s.held_cents) await depositWhenDue();
		maybeRelease();
	}

	function status() {
		const s = vouchers.summary(ctx());
		const lines = [`Vouchers held: ${dollars(s.held_cents)} (${dollars(s.ready_cents)} ready to deposit)`];
		if (s.next_ready_at) lines.push(`Next deposit: ${new Date(s.next_ready_at).toLocaleTimeString()}`);
		for (const o of s.open_orders) lines.push(`Order ${o.order_id}: ${o.method}, ${o.status ?? "waiting for payment"}${o.funded_cents ? `, ${dollars(o.funded_cents)} received` : ""}`);
		if (s.waiting_batches) lines.push(`${s.waiting_batches} paid batch(es) waiting to be signed`);
		lines.push(`Wallet: ${s.path}`);
		return lines.join("\n");
	}

	async function redeemNow() {
		if (!own()) throw busy();
		const key = await apiKey();
		if (!key) {
			maybeRelease();
			throw new Error("No API key: /login first.");
		}
		const r = await serialize(() => vouchers.redeem(ctx(), key, { now: true }));
		if (r.credited_usd) onFunded?.();
		clearTimeout(timer);
		timer = undefined;
		maybeRelease();
		return `Deposited $${r.credited_usd.toFixed(2)} (${r.redeemed} vouchers). Doing it now skips the random wait, so the deposit time can be matched to the payment.`;
	}

	const stop = () => {
		stopped = true;
		clearTimeout(pollTimer);
		pollTimer = undefined;
		clearTimeout(timer);
		timer = undefined;
		watching.clear();
		maybeRelease();
	};
	process.once("exit", () => release?.());
	return {
		buy,
		status,
		resume,
		redeemNow,
		stop,
		heldDollars: () => {
			try {
				return vouchers.summary(ctx()).held_cents / 100;
			} catch {
				return 0;
			}
		},
	};
}
