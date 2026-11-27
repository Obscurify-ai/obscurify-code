// /fund: pay for Obscurify from inside the agent without tying the payment to the account.
//
// It is @obscurify/cli's blind-voucher flow, run here: open an order with no account attached,
// show where to pay (with a QR code), make fresh vouchers on this machine once the payment
// confirms and have them signed blind, then deposit them into the account after a random
// 5 to 60 minute wait, so the payment and the credit can't be matched by time. The unlinkable
// proxy then draws on that balance for its own session vouchers. Vouchers wait in the same
// wallet file the CLI uses (~/.local/share/obscurify/<site>/vouchers.json), so either tool can
// finish what the other started. Card payments need Stripe's form: obscurify.ai/account.

import { closeSync, openSync, readFileSync, rmSync, statSync, writeSync } from "node:fs";
import { createRequire } from "node:module";
import * as vouchers from "@obscurify/cli/lib/vouchers.mjs";
import { walletPath } from "@obscurify/cli/lib/wallet.mjs";

const qrcode = createRequire(import.meta.url)("qrcode-terminal");
export const METHODS = ["xmr", "btc", "lightning", "usdc", "usdt", "eth"];
const dollars = (c) => `$${(c / 100).toFixed(2)}`;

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
function lock(path) {
	const file = `${path}.lock`;
	for (let attempt = 0; attempt < 2; attempt++) {
		try {
			const fd = openSync(file, "wx", 0o600);
			writeSync(fd, String(process.pid));
			closeSync(fd);
			return () => rmSync(file, { force: true });
		} catch (e) {
			if (e.code !== "EEXIST") throw e;
			// A lock whose process is gone (or older than three hours) is stale.
			let stale = false;
			try {
				const pid = Number(readFileSync(file, "utf8"));
				stale = Date.now() - statSync(file).mtimeMs > 3 * 3600_000;
				if (!stale) process.kill(pid, 0);
			} catch {
				stale = true;
			}
			if (!stale) return undefined;
			rmSync(file, { force: true });
		}
	}
	return undefined;
}

export function createFunding({ origin, apiKey, notify, onFunded }) {
	const ctx = () => vouchers.context(origin(), undefined);
	const running = new Map(); // order id -> promise
	let release; // held while this process is the one working the wallet
	const own = () => (release ??= lock(walletPath(origin())));
	const busy = () => new Error("Another obscurify-code (or a /fund in another session) is working the voucher wallet right now; try again when it's done.");

	/** Opens an order and returns lines to show (addresses, amounts, QR codes). */
	async function buy(amount, method) {
		if (!own()) throw busy();
		const order = await vouchers.buy(ctx(), { method, amount });
		const lines = [`Order ${order.order_id}: pay ${amount ? `$${amount}` : "any amount"} with ${method.toUpperCase()}. No account is attached to it.`];
		for (const [coin, address] of Object.entries(order.addresses ?? {})) {
			const howMuch = order.amounts?.[coin];
			// A code fence keeps the QR's columns in chat front ends; the link opens a wallet app on
			// the same device (a phone can't scan its own screen).
			lines.push("", `${coin}: ${howMuch ? `${howMuch} to ` : ""}\`${address}\``, `[Open in a wallet app](${uri(coin, address, howMuch)})`, "```", await qr(uri(coin, address, howMuch)), "```");
		}
		lines.push("Waiting for the payment here; /fund status shows where it is. You can quit: the next start picks it up.");
		watch(order.order_id);
		return lines.join("\n");
	}

	/** Waits for an order's payment, collects its vouchers, then deposits them when due. */
	function watch(orderId) {
		if (running.has(orderId)) return;
		const job = vouchers
			.waitAndCollect(ctx(), orderId, { minutes: 120 })
			.then((cents) => {
				if (cents > 0) notify(`Payment arrived: ${dollars(cents)} in blind vouchers. They go into your account after a random wait (5 to 60 minutes).`, "info");
				return depositWhenDue();
			})
			.catch((e) => notify(`Funding: ${e.message}`, "error"))
			.finally(() => running.delete(orderId));
		running.set(orderId, job);
	}

	let timer;
	/** Deposits every voucher whose wait is over, then sleeps until the next one is due. */
	async function depositWhenDue() {
		clearTimeout(timer);
		const key = await apiKey();
		const s = vouchers.summary(ctx());
		if (!s.held_cents) return;
		if (!key) {
			notify(`${dollars(s.held_cents)} in vouchers is waiting for an account: /login with your API key, then /fund redeem.`, "warning");
			return;
		}
		if (s.ready_cents) {
			const r = await vouchers.redeem(ctx(), key);
			if (r.credited_usd) {
				onFunded?.();
				notify(`Deposited $${r.credited_usd.toFixed(2)} into your account.${r.balance != null ? ` Balance: $${Number(r.balance).toFixed(2)}.` : ""}`, "info");
			}
		}
		const next = vouchers.summary(ctx()).next_ready_at;
		if (next) {
			timer = setTimeout(() => depositWhenDue().catch((e) => notify(`Funding: ${e.message}`, "error")), Math.max(1000, next - Date.now()));
			timer.unref?.();
		}
	}

	/** On start: resume watching open orders and deposit anything due (unless another process is). */
	async function resume() {
		const s = vouchers.summary(ctx());
		if (!s.open_orders.length && !s.held_cents) return;
		if (!own()) return;
		for (const o of s.open_orders) if (o.status !== "expired") watch(o.order_id);
		if (s.held_cents) await depositWhenDue();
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
		if (!key) throw new Error("No API key: /login first.");
		const r = await vouchers.redeem(ctx(), key, { now: true });
		if (r.credited_usd) onFunded?.();
		return `Deposited $${r.credited_usd.toFixed(2)} (${r.redeemed} vouchers). Doing it now skips the random wait, so the deposit time can be matched to the payment.`;
	}

	const stop = () => {
		clearTimeout(timer);
		if (!running.size) {
			release?.();
			release = undefined;
		}
	};
	process.once("exit", () => release?.());
	return { buy, status, resume, redeemNow, stop, heldDollars: () => vouchers.summary(ctx()).held_cents / 100 };
}
