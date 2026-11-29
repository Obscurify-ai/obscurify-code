// Sealed tools: web_search and fetch_url, run in Obscurify's own confidential VM (Intel TDX,
// Phala Cloud) instead of on this machine or on Obscurify's server.
//
// For every call this module
//   1. checks the VM's attestation, bound to a fresh nonce (tee-verify, the same checks as for an
//      encrypted model: nonce binding, Intel DCAP, the measured compose), and that the measured
//      compose is the one pinned here (OBSCURIFY_SEALED_TOOLS_COMPOSE): any other VM, even a
//      genuine one, gets nothing;
//   2. encrypts the call (tool name and arguments) to the key the attestation names;
//   3. pays with a private session's secret (the unlinkable proxy's helper session), so the
//      VM bills a session, never an account;
//   4. decrypts the result, which the VM encrypted to this call's own key.
// Obscurify's server learns only that a session used a tool, and which tool. The query, the URL
// and the page never leave the VM unencrypted; the search provider or the website sees the
// request, from the VM's address, not this machine's.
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
export const SEALED_TOOLS = new Set(["web_search", "fetch_url"]);
const REATTEST_MS = 10 * 60_000;

let wasm;
const ready = () => (wasm ??= init({ module_or_path: readFileSync(new URL("../vendor/tee-verify/tee_verify_bg.wasm", import.meta.url)) }));

/**
 * @param o.url      the VM's tool runner, e.g. https://<app>-8095.<node>.phala.network
 * @param o.compose  the measured compose hash (hex) this client trusts
 * @param o.pccs     Intel collateral mirror (Obscurify's /tee/pccs)
 * @param o.session  async () => private session secret
 * @param o.secrets  (ctx) => string[] the privacy screen's known secrets
 * @param o.screen   (text, ctx) => text the privacy screen's redaction; throws if the screen is
 *                   on but couldn't start, and then the call is refused
 * @param o.auditFile where each check is written, without content
 */
export function createSealedTools({ url, compose, pccs, session, secrets, screen, auditFile, onChange }) {
	const stats = { attested: 0, calls: 0, ok: 0, failed: 0, compose: undefined, tcb: undefined, release: undefined };
	let att; // { key, at }
	const audit = (entry) => {
		if (!auditFile) return;
		try {
			appendFileSync(auditFile, `${JSON.stringify({ at: new Date().toISOString(), kind: "sealed-tools", ...entry })}\n`, { mode: 0o600 });
		} catch {}
	};

	async function attest(signal) {
		if (att && Date.now() - att.at < REATTEST_MS) return att;
		await ready();
		const nonce = newNonce();
		const r = await fetch(`${url}/aci/attestation?nonce=${nonce}`, { signal: signal ?? AbortSignal.timeout(90_000) });
		const text = await r.text();
		if (!r.ok) throw new Error(`the tool VM's attestation: HTTP ${r.status}`);
		const report = await verifyAttestation(text, nonce, pccs, undefined);
		// The release check reads an app contract on Base, which a VM on Phala's own KMS doesn't
		// have. The pin below is stricter than that allowlist (this exact compose, no other
		// release), so the release check may fail here, and only here.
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
		if (keyset?.service !== SERVICE) throw new Error("the attested key isn't the tool runner's; nothing was sent");
		const status = Object.fromEntries(report.checks.map((c) => [c.id, c.status]));
		stats.attested++;
		stats.compose = report.compose_hash;
		stats.tcb = report.tcb_status;
		stats.release = status.approved_release;
		audit({ step: "attestation", ok: true, checks: status, tcb: report.tcb_status, compose: report.compose_hash });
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
		for (let attempt = 0; attempt < 2; attempt++) {
			const { key } = await attest(signal);
			const keys = new E2eeSession();
			const { body } = keys.encryptRequest(key, JSON.stringify({ messages: [{ role: "user", content: JSON.stringify({ name, arguments: args }) }] }));
			const r = await fetch(`${url}/v1/tools/call`, {
				method: "POST",
				headers: { authorization: `Bearer ${secret}`, "content-type": "application/json", "x-client-pub-key": keys.publicKey(), "x-model-pub-key": key, "x-signing-algo": "ecdsa" },
				body,
				signal: signal ?? AbortSignal.timeout(120_000),
			});
			if (r.status === 409 && attempt === 0) {
				att = undefined; // the VM restarted with a new key: attest again
				continue;
			}
			const reply = await r.json().catch(() => ({}));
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
			result.ok ? stats.ok++ : stats.failed++;
			audit({ step: "call", tool: name, ok: !!result.ok, cost_usd: reply.cost_usd, sealed_request_bytes: body.length, sealed_reply_bytes: sealed.length });
			onChange?.();
			if (!result.ok) throw new Error(`${name}: ${result.error}`);
			return { output: result.output, cost: reply.cost_usd, compose: stats.compose };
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
		description: "Fetch a web page or file over http(s) and return its text. Runs in Obscurify's TEE verified tool VM: the URL is encrypted on this machine to that VM, and the website sees the VM's address, not yours. Public addresses only; up to 40,000 characters.",
		promptSnippet: "Fetch a web page's text (encrypted, run in a TEE verified VM)",
		parameters: Type.Object({ url: Type.String({ description: "An http or https URL" }) }),
		async execute(_id, params, signal, _onUpdate, ctx) {
			return result("fetch_url", await tools.call("fetch_url", params, signal, ctx));
		},
		renderResult,
	});
}

/**
 * The sealed tools, when OBSCURIFY_SEALED_TOOLS_URL and OBSCURIFY_SEALED_TOOLS_COMPOSE are set:
 * registered on `pi`, paid by the unlinkable proxy's helper session (or OBSCURIFY_SEALED_SESSION).
 */
export function sealedToolsFromEnv(pi, { origin, proxyUrl, secrets, screen, auditFile, onChange }) {
	const url = process.env.OBSCURIFY_SEALED_TOOLS_URL?.replace(/\/+$/, "");
	if (!url) return undefined;
	const tools = createSealedTools({
		url,
		compose: process.env.OBSCURIFY_SEALED_TOOLS_COMPOSE,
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
