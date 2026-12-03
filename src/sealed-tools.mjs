// Sealed tools: web_search, fetch_url, market_search, market_inspect, and market_call, run in
// Obscurify's own confidential VM (Intel TDX, Phala Cloud) instead of on this machine or on
// Obscurify's server.
//
// For every call this module
//   1. checks the VM's attestation, bound to a fresh nonce (tee-verify: nonce binding, Intel DCAP,
//      measured compose hash, and pinned guest OS boot registers MRTD + RTMR0..2): any other VM,
//      even a genuine one, gets nothing;
//   2. pads {lease, name, arguments, request_id?} to a fixed byte bucket and encrypts it to the
//      key the attestation names, with no Authorization header;
//   3. authorizes with an Ed25519 tool lease signed by Obscurify on the unlinkable proxy's helper
//      session (verified in enclave RAM with zero callbacks for free tools, and aggregated batch
//      settlement for paid marketplace calls);
//   4. decrypts the padded result, after outbound HTTPS + DoH left the enclave over userspace
//      WireGuard egress.
//
// A web tool sends its arguments to the internet, so they keep the privacy screen's placeholders:
// the tool_call hook doesn't put real values back for these tools (SEALED_TOOLS). This module
// screens them again as a second layer, refuses a call that holds a known secret, and refuses
// every call while the screen is on but can't start.

import { appendFileSync, readFileSync } from "node:fs";
import { Text } from "@earendil-works/pi-tui";
import { Type } from "typebox";
import init, { E2eeSession, newNonce, verifyAttestation } from "../vendor/tee-verify/tee_verify.js";

const SERVICE = "obscurify-sealed-tools";
/** The tools this module adds. pi's privacy screen must not put real values back into their input. */
export const SEALED_TOOLS = new Set(["web_search", "fetch_url", "market_search", "market_inspect", "market_call"]);
const REATTEST_MS = 10 * 60_000;
const PAD_BUCKETS = [4096, 16384, 65536, 262144];

function padJson(obj) {
	const raw = JSON.stringify(obj);
	const len = Buffer.byteLength(raw, "utf8");
	const bucket = PAD_BUCKETS.find((b) => b >= len + 16);
	if (!bucket) return raw;
	return JSON.stringify({ ...obj, _p: "0".repeat(Math.max(0, bucket - len - 10)) });
}

let wasm;
const ready = () => (wasm ??= init({ module_or_path: readFileSync(new URL("../vendor/tee-verify/tee_verify_bg.wasm", import.meta.url)) }));

export function createSealedTools({ url, compose, boot, base, pccs, session, secrets, screen, auditFile, onChange }) {
	const stats = { attested: 0, calls: 0, ok: 0, failed: 0, compose: undefined, boot: undefined, tcb: undefined, release: undefined };
	let att; // { key, at }
	let cachedLease; // { secret, ticket, until }
	const audit = (entry) => {
		if (!auditFile) return;
		try {
			appendFileSync(auditFile, `${JSON.stringify({ at: new Date().toISOString(), kind: "sealed-tools", ...entry })}\n`, { mode: 0o600 });
		} catch {}
	};

	async function getLease(secret, signal, { force = false, leaseUsd = 0.25, strict = false } = {}) {
		if (secret.startsWith("tkt2_")) return secret;
		if (!force && cachedLease && cachedLease.secret === secret && cachedLease.until > Date.now() && (!strict || cachedLease.credit >= leaseUsd)) return cachedLease.ticket;
		const apiBase = (typeof base === "function" ? base() : base || "https://obscurify.ai").replace(/\/+$/, "");
		const payload = leaseUsd > 0 ? { lease_usd: leaseUsd, ...(strict ? { strict: true } : {}) } : {};
		const r = await fetch(`${apiBase}/web/tools/ticket`, {
			method: "POST",
			headers: { authorization: `Bearer ${secret}`, "content-type": "application/json" },
			body: JSON.stringify(payload),
			signal: signal ?? AbortSignal.timeout(30_000),
		});
		const data = await r.json().catch(() => ({}));
		if (!r.ok || !data.ticket) throw new Error(data.error?.message ?? data.error ?? `could not obtain a tool lease (HTTP ${r.status})`);
		cachedLease = { secret, ticket: data.ticket, credit: Number(data.credit_usd || 0), until: Date.now() + Math.max(60, (data.expires_in ?? 3600) - 300) * 1000 };
		return data.ticket;
	}

	async function attest(signal) {
		if (att && Date.now() - att.at < REATTEST_MS) return att;
		await ready();
		const nonce = newNonce();
		const r = await fetch(`${url}/aci/attestation?nonce=${nonce}`, { signal: signal ?? AbortSignal.timeout(90_000) });
		const text = await r.text();
		if (!r.ok) throw new Error(`the tool VM's attestation: HTTP ${r.status}`);
		// No release check (empty RPC URL): the VM has no app contract on Base, and the compose and boot
		// pins below are stricter.
		const report = await verifyAttestation(text, nonce, pccs, "", boot || undefined);
		const failed = report.checks.filter((c) => c.status !== "pass" && c.id !== "approved_release");
		const keyset = JSON.parse(text)?.attestation?.workload_keyset;
		const key = keyset?.e2ee_public_keys?.find((k) => k.algo === "secp256k1-aes-256-gcm-hkdf-sha256")?.public_key?.toLowerCase();
		if (failed.length || !key) {
			audit({ step: "attestation", ok: false, failed: failed.map((c) => c.id) });
			throw new Error(`the tool VM didn't verify: ${failed.map((c) => `${c.label ?? c.id}: ${c.detail ?? c.status}`).join("; ") || "no encryption key"}`);
		}
		if (!compose || report.compose_hash !== compose.toLowerCase()) {
			audit({ step: "attestation", ok: false, compose: report.compose_hash, pinned: compose ?? null });
			throw new Error(`the tool VM runs compose ${report.compose_hash}, not the pinned ${compose ?? "(none set)"}; nothing was sent`);
		}
		if (boot && report.boot_digest !== boot.toLowerCase()) {
			audit({ step: "attestation", ok: false, boot: report.boot_digest, pinnedBoot: boot });
			throw new Error(`the tool VM runs guest OS ${report.boot_digest}, not the pinned ${boot}; nothing was sent`);
		}
		if (keyset?.service !== SERVICE) throw new Error("the attested key isn't the tool runner's; nothing was sent");
		const status = Object.fromEntries(report.checks.map((c) => [c.id, c.status]));
		stats.attested++;
		stats.compose = report.compose_hash;
		stats.boot = report.boot_digest;
		stats.tcb = report.tcb_status;
		stats.release = status.approved_release;
		audit({ step: "attestation", ok: true, checks: status, tcb: report.tcb_status, compose: report.compose_hash, boot: report.boot_digest });
		att = { key, at: Date.now() };
		onChange?.();
		return att;
	}

	const screened = (v, ctx) => {
		if (typeof v === "string") return screen ? screen(v, ctx) : v;
		if (Array.isArray(v)) return v.map((x) => screened(x, ctx));
		if (v && typeof v === "object") return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, screened(x, ctx)]));
		return v;
	};

	async function call(name, rawArgs, signal, ctx) {
		const flat = JSON.stringify(rawArgs);
		let known;
		try {
			known = secrets?.(ctx) ?? [];
		} catch (e) {
			throw new Error(`${name} was not run: the privacy screen isn't working (${e.message}), so nothing goes out.`);
		}
		if (known.some((s) => s && flat.includes(s))) {
			throw new Error(`${name} was not run: its arguments contain one of this project's secrets, and a web tool would send them to the internet.`);
		}
		let args;
		try {
			args = screened(rawArgs, ctx);
		} catch (e) {
			throw new Error(`${name} was not run: the privacy screen isn't working (${e.message}), so nothing goes out.`);
		}
		const secret = await session();
		let leaseOpts = {};
		for (let attempt = 0; attempt < 3; attempt++) {
			const { key } = await attest(signal);
			const lease = await getLease(secret, signal, leaseOpts);
			leaseOpts = {};
			const keys = new E2eeSession();
			const { body } = keys.encryptRequest(key, JSON.stringify({ messages: [{ role: "user", content: padJson({ lease, name, arguments: args }) }] }));
			const r = await fetch(`${url}/v1/tools/call`, {
				method: "POST",
				headers: { "content-type": "application/json", "x-client-pub-key": keys.publicKey(), "x-model-pub-key": key, "x-signing-algo": "ecdsa" },
				body,
				signal: signal ?? AbortSignal.timeout(120_000),
			});
			if (r.status === 409 && attempt < 2) {
				att = undefined;
				continue;
			}
			if (r.status === 401 && attempt < 2) {
				cachedLease = undefined;
				leaseOpts = { force: true };
				continue;
			}
			const reply = await r.json().catch(() => ({}));
			if (r.status === 402 && reply.code === "lease_needed" && name === "market_call" && attempt < 2) {
				leaseOpts = { force: true, strict: true, leaseUsd: Math.max(0.25, Number(args?.max_cost_usd) || 0.5) };
				continue;
			}
			stats.calls++;
			if (!r.ok) {
				stats.failed++;
				audit({ step: "call", tool: name, ok: false, status: r.status });
				onChange?.();
				throw new Error(`${name}: ${reply.error ?? `HTTP ${r.status}`}`);
			}
			const sealed = reply.choices?.[0]?.message?.content;
			if (typeof sealed !== "string" || !/^[0-9a-f]{186,}$/.test(sealed)) throw new Error(`${name}: the tool VM's answer wasn't encrypted; ignored`);
			const result = JSON.parse(JSON.parse(keys.decryptCompletion(JSON.stringify(reply))).choices[0].message.content);
			const costUsd = result.cost_usd ?? "0";
			result.ok ? stats.ok++ : stats.failed++;
			audit({ step: "call", tool: name, ok: !!result.ok, cost_usd: costUsd, sealed_request_bytes: body.length, sealed_reply_bytes: sealed.length });
			onChange?.();
			if (!result.ok) throw new Error(`${name}: ${result.error}`);
			return { output: result.output, cost: costUsd, compose: stats.compose };
		}
	}

	// Nothing before the first attestation passes, like the model's TEE line.
	const line = () => (stats.attested ? `web tools TEE verified · ${stats.ok}/${stats.calls}` : "");
	return { call, attest, stats, line };
}

const asText = (v) => (typeof v === "string" ? v : JSON.stringify(v, null, 1));
const short = (h) => (h ? `${h.slice(0, 12)}…` : "?");

/** Registers web_search and fetch_url on `pi`, both run through `tools` (createSealedTools). */
export function registerSealedTools(pi, tools) {
	const result = (name, r) => ({
		content: [{ type: "text", text: asText(r.output) }],
		details: { sealed: true, tool: name, cost_usd: r.cost, compose: r.compose },
	});
	const renderResult = (res, { expanded, isPartial } = {}, theme) => {
		if (isPartial) return new Text(theme.fg("muted", "attesting the tool VM, then sending the call encrypted…"), 0, 0);
		const text = (res?.content ?? []).filter((c) => c.type === "text").map((c) => c.text).join("\n");
		const d = res?.details;
		if (!d?.sealed) return new Text(theme.fg("error", text || "failed"), 0, 0);
		const head = theme.fg("success", `ran in the TEE verified tool VM (compose ${short(d.compose)}) · encrypted · $${d.cost_usd}`);
		const lines = text.split("\n");
		const shown = expanded ? lines : lines.slice(0, 4);
		const more = lines.length > shown.length ? `\n${theme.fg("dim", `… ${lines.length - shown.length} more lines`)}` : "";
		return new Text(`${head}\n${theme.fg("toolOutput", shown.join("\n"))}${more}`, 0, 0);
	};

	pi.registerTool({
		name: "web_search",
		label: "Web search (TEE)",
		description: "Search the web. Runs in Obscurify's TEE verified tool VM: the query is encrypted on this machine to that VM, so Obscurify can't read it, and the search provider sees the VM, not you. Returns an answer and the top results (title, url, content).",
		promptSnippet: "Search the web (encrypted, run in a TEE verified VM)",
		promptGuidelines: ["Use web_search for current facts or anything you don't know; then fetch_url on a result for the full page."],
		parameters: Type.Object({
			query: Type.String({ description: "Search words, 1 to 400 characters" }),
			max_results: Type.Optional(Type.Integer({ minimum: 1, maximum: 10 })),
		}),
		async execute(_id, params, signal, _onUpdate, ctx) {
			return result("web_search", await tools.call("web_search", params, signal, ctx));
		},
		renderResult,
	});

	pi.registerTool({
		name: "fetch_url",
		label: "Fetch page (TEE)",
		description: "Fetch a web page or file over https and return its text. Runs in Obscurify's TEE verified tool VM: the URL is encrypted on this machine to that VM, and the website sees the VM's address, not yours. Public addresses only; up to 40,000 characters.",
		promptSnippet: "Fetch a web page's text (encrypted, run in a TEE verified VM)",
		parameters: Type.Object({ url: Type.String({ description: "An https URL" }) }),
		async execute(_id, params, signal, _onUpdate, ctx) {
			return result("fetch_url", await tools.call("fetch_url", params, signal, ctx));
		},
		renderResult,
	});

	pi.registerTool({
		name: "market_search",
		label: "Search paid tools (TEE)",
		description: "Search Obscurify's paid third-party data and API catalog inside the TEE verified tool VM (free). Returns matching tool ids, descriptions, and prices.",
		promptSnippet: "Search paid third-party APIs (encrypted, run in a TEE verified VM)",
		parameters: Type.Object({
			query: Type.String({ description: "What data or action you need, 1 to 200 characters" }),
			limit: Type.Optional(Type.Integer({ minimum: 1, maximum: 20 })),
		}),
		async execute(_id, params, signal, _onUpdate, ctx) {
			return result("market_search", await tools.call("market_search", params, signal, ctx));
		},
		renderResult,
	});

	pi.registerTool({
		name: "market_inspect",
		label: "Inspect paid tool (TEE)",
		description: "Inspect a paid tool's input parameters and price inside the TEE verified tool VM (free) before calling market_call.",
		promptSnippet: "Inspect a paid tool's schema and price (encrypted, run in a TEE verified VM)",
		parameters: Type.Object({ id: Type.String({ description: "Tool id from market_search (e.g. m:... or t:...)" }) }),
		async execute(_id, params, signal, _onUpdate, ctx) {
			return result("market_inspect", await tools.call("market_inspect", params, signal, ctx));
		},
		renderResult,
	});

	pi.registerTool({
		name: "market_call",
		label: "Run paid tool (TEE)",
		description: "Run a paid third-party API inside Obscurify's TEE verified tool VM, billed from an Ed25519 enclave credit lease.",
		promptSnippet: "Call a paid third-party tool (encrypted, run in a TEE verified VM)",
		parameters: Type.Object({
			id: Type.String({ description: "Tool id from market_search" }),
			input: Type.Optional(Type.Any({ description: "Input object matching market_inspect parameters" })),
			max_cost_usd: Type.Optional(Type.Number({ description: "Optional ceiling in USD for this call" })),
		}),
		async execute(_id, params, signal, _onUpdate, ctx) {
			return result("market_call", await tools.call("market_call", params, signal, ctx));
		},
		renderResult,
	});
}

const DEFAULT_SEALED_TOOLS_URL = "https://2f8529d5f8deaa823b88262719630eddad540043-8095.dstack-pha1-prod9.phala.network";
const DEFAULT_SEALED_TOOLS_COMPOSE = "633b4353cf739f0744ae3618308c9cbe1c517d9da0bde1f1c2140c1446906a01";
const DEFAULT_SEALED_TOOLS_BOOT = "5116a21bf8d014d61cfbbfa57ed567336731447d45139cde3102515ec9d38905";

/**
 * The sealed tools, pinned by default on obscurify.ai (or overridden via OBSCURIFY_SEALED_TOOLS_URL,
 * OBSCURIFY_SEALED_TOOLS_COMPOSE, OBSCURIFY_SEALED_TOOLS_BOOT; set OBSCURIFY_SEALED_TOOLS_URL="" to disable):
 * registered on `pi`, paid by the unlinkable proxy's helper session (or OBSCURIFY_SEALED_SESSION).
 */
export function sealedToolsFromEnv(pi, { origin, proxyUrl, secrets, screen, auditFile, onChange }) {
	const resolvedOrigin = (typeof origin === "function" ? origin() : origin || "").replace(/\/+$/, "");
	const useDefault = process.env.OBSCURIFY_SEALED_TOOLS_URL === undefined && resolvedOrigin === "https://obscurify.ai";
	const url = (useDefault ? DEFAULT_SEALED_TOOLS_URL : process.env.OBSCURIFY_SEALED_TOOLS_URL)?.replace(/\/+$/, "");
	if (!url) return undefined;
	const tools = createSealedTools({
		url,
		compose: process.env.OBSCURIFY_SEALED_TOOLS_COMPOSE ?? (useDefault ? DEFAULT_SEALED_TOOLS_COMPOSE : undefined),
		boot: process.env.OBSCURIFY_SEALED_TOOLS_BOOT ?? (useDefault ? DEFAULT_SEALED_TOOLS_BOOT : undefined),
		base: origin,
		pccs: `${typeof origin === "function" ? origin() : origin}/tee/pccs`,
		secrets,
		screen,
		auditFile,
		onChange,
		session: async () => {
			if (process.env.OBSCURIFY_SEALED_SESSION) return process.env.OBSCURIFY_SEALED_SESSION;
			const r = await fetch(`${proxyUrl}/_unlinkable/key`, { signal: AbortSignal.timeout(60_000) }).catch(() => undefined);
			const secret = r?.ok ? (await r.text()).trim() : "";
			if (!secret.startsWith("sk-unl")) throw new Error("web tools need a private session: start the unlinkable proxy (unlinkable-inference) and fund it");
			return secret;
		},
	});
	registerSealedTools(pi, tools);
	return tools;
}
