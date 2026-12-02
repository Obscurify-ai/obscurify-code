// The Obscurify provider: `obscurify`, either straight to obscurify.ai with your API key, or (the
// unlinkable route) through the local unlinkable-inference proxy, paid from a
// wallet of blind vouchers with a fresh session secret per conversation, so the server can't tell
// which account a chat came from or link it to your other chats).

import { spawn, spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { TEE_BASE } from "./tee.mjs";
import { ONION_ORIGIN, TOR_PROXY_PORT } from "./tor.mjs";

export const BASE_URL = (process.env.OBSCURIFY_BASE_URL ?? "https://obscurify.ai/v1").replace(/\/+$/, "");
export const PROXY_URL = (process.env.UNLINKABLE_URL ?? "http://127.0.0.1:8899").replace(/\/+$/, "");
export const TOR_PROXY_URL = `http://127.0.0.1:${TOR_PROXY_PORT}`;
export const ORIGIN = new URL(BASE_URL).origin;
export const DEFAULT_MODEL = "deepseek/deepseek-v4.1-flash";

const LOCAL_HOSTS = new Set(["127.0.0.1", "localhost", "::1", "[::1]"]);
const normPort = (u) => u.port || (u.protocol === "https:" ? "443" : u.protocol === "http:" ? "80" : "");

export function sameOrigin(url, originUrl) {
	try {
		return new URL(String(url)).origin === new URL(String(originUrl)).origin;
	} catch {
		return false;
	}
}

export function sameProxyOrigin(url, proxyUrl) {
	try {
		const a = new URL(String(url));
		const b = new URL(String(proxyUrl));
		if (a.protocol !== b.protocol || normPort(a) !== normPort(b)) return false;
		const ha = a.hostname.toLowerCase();
		const hb = b.hostname.toLowerCase();
		return ha === hb || (LOCAL_HOSTS.has(ha) && LOCAL_HOSTS.has(hb));
	} catch {
		return false;
	}
}

// Request fields checked against the live API: `reasoning_effort` and `max_tokens`, no `store`
// field, no developer role.
const COMPAT = {
	supportsStore: false,
	supportsDeveloperRole: false,
	supportsReasoningEffort: true,
	thinkingFormat: "openai",
	maxTokensField: "max_tokens",
};

// Reasoning levels and image input that /v1/models does not report, probed with live calls.
// Also the offline list (prices from @obscurify/pi, 2026-10-29; DeepSeek V4.1 Flash probed
// 2026-11-25); the live catalogue replaces it at startup.
const KNOWN = {
	"deepseek/deepseek-v4.1-flash": { name: "DeepSeek V4.1 Flash", effort: ["low", "high", "max"], context: 1048576, price: [0.06591, 0.26364], categories: ["Zero retention"] },
	"deepseek/deepseek-v4-flash": { name: "DeepSeek V4 Flash", effort: ["low", "high", "max"], context: 1048576, price: [0.1183, 0.2366], categories: ["Zero retention"] },
	"deepseek/deepseek-v4-pro-0813": { name: "DeepSeek V4 Pro", effort: ["low", "high", "max"], context: 1048576, price: [0.7293, 2.1879] },
	"z-ai/glm-5.3": { name: "GLM 5.3", effort: ["low", "high", "max"], context: 1048576, price: [0.663, 1.2155] },
	"minimax/minimax-m3.1-flash": { name: "MiniMax M3.1 Flash", effort: ["low", "medium", "high", "xhigh", "max"], context: 1048576, price: [0.16575, 0.663] },
	"qwen/qwen3.8-27b": { name: "Qwen3.8 27B", effort: ["none", "low", "medium", "xhigh"], context: 262144, price: [0.16575, 0.7735] },
	"anthropic/claude-sonnet-5.5": { name: "Claude Sonnet 5.5", effort: ["low", "medium", "high", "xhigh", "max"], images: true, context: 1000000, price: [2.21, 11.05] },
	"anthropic/claude-haiku-5.5": { name: "Claude Haiku 5.5", effort: ["low", "medium", "high", "xhigh", "max"], images: true, context: 1000000, price: [0.1105, 0.5525] },
	"openai/gpt-5.5": { name: "GPT-5.5", effort: ["none", "low", "medium", "high", "xhigh"], images: true, context: 1050000, price: [5.525, 33.15] },
	"openai/gpt-6-luna": { name: "GPT-6 Luna", effort: ["none", "low", "medium", "high", "xhigh", "max"], images: true, context: 1050000, price: [0.1105, 0.5525] },
	"google/gemini-3.8-flash": { name: "Gemini 3.8 Flash", effort: ["low", "medium", "high"], images: true, context: 1048576, price: [0.82875, 4.14375] },
	"x-ai/grok-4.7": { name: "Grok 4.7", effort: ["low", "medium", "high", "xhigh"], images: true, context: 500000, price: [2.21, 6.63] },
};

/** id -> { categories, e2ee } from the live catalogue, for the privacy line in the footer. */
export const catalogue = new Map(Object.entries(KNOWN).map(([id, k]) => [id, { categories: k.categories ?? [], e2ee: !!k.e2ee }]));

/**
 * Loads the live catalogue (ZDR, TEE) for the footer. Needed even when models.json defines the
 * provider and pi never asks us for models.
 */
export const loadCatalogue = (signal, baseUrl = BASE_URL) => fetchCatalogue(signal, baseUrl);

const liveByBase = new Map(); // normalized baseUrl -> promise shared across callers
async function fetchCatalogue(signal, baseUrl = BASE_URL) {
	const base = String(baseUrl).replace(/\/+$/, "");
	let p = liveByBase.get(base);
	if (!p) {
		p = fetch(`${base}/models`, { signal }).then(async (r) => {
			if (!r.ok) throw new Error(`${base}/models returned HTTP ${r.status}`);
			const { data } = await r.json();
			for (const m of data) catalogue.set(m.id, { categories: m.categories ?? [], e2ee: !!m.e2ee });
			return data.filter((m) => m.available !== false);
		});
		liveByBase.set(base, p);
	}
	try {
		return await p;
	} catch (e) {
		liveByBase.delete(base);
		throw e;
	}
}

// Encrypted models are listed next to the plain ones, under the same provider, as `<name>:encrypted`
// (the server's `tee/<name>` without its prefix, so "tee" doesn't read as a provider) with the TEE
// layer's marker URL as their baseUrl. unencrypted() gives the server's id back; the older
// `tee/<name>:encrypted` form still works.
export const ENCRYPTED = ":encrypted";
export const unencrypted = (id) => {
	const base = String(id).endsWith(ENCRYPTED) ? String(id).slice(0, -ENCRYPTED.length) : String(id);
	return String(id).endsWith(ENCRYPTED) && !base.includes("/") ? `tee/${base}` : base;
};
const encryptedId = (id) => `${id.replace(/^tee\//, "")}${ENCRYPTED}`;
const encryptedModel = (m) => ({
	...fromApi({ ...m, images: false }),
	id: encryptedId(m.id),
	name: `${(m.name?.replace(/^[^:]+: /, "") ?? m.id).replace(/ TEE\b/, "")} (encrypted)`,
	baseUrl: TEE_BASE,
	reasoning: false, // tools travel as text there (tooltext.mjs); no reasoning levels
	thinkingLevelMap: undefined,
});
// A coding agent needs tool calls for read, edit, write and bash; encrypted ones get tools as text.
const fetchModels = async (signal, baseUrl = BASE_URL) => {
	const all = await fetchCatalogue(signal, baseUrl);
	return [...all.filter((m) => m.tools).map(fromApi), ...all.filter((m) => m.e2ee).map(encryptedModel)];
};

/**
 * Plain requests go to obscurify.ai with your key, or through the local unlinkable proxy (a fresh
 * session secret per conversation). Decided once per run, and written into the provider's baseUrl,
 * so what the footer and the status file say is where requests really go.
 *   OBSCURIFY_ROUTE=direct|unlinkable, else unlinkable when `unlinkable-inference` is installed.
 */
export function chooseRoute() {
	const want = String(process.env.OBSCURIFY_ROUTE ?? "").toLowerCase();
	if (want === "direct" || want === "unlinkable") return want;
	return spawnSync(process.env.UNLINKABLE_BIN ?? "unlinkable-inference", ["--version"], { stdio: "ignore" }).status === 0 ? "unlinkable" : "direct";
}

/**
 * Registers one provider, `obscurify`: plain models on the chosen route, encrypted models beside
 * them. A models.json that already defines `obscurify` wins outright (pi would replace its list with
 * ours): its owner adds encrypted entries there (id `<name>:encrypted` for the server's `tee/<name>`, baseUrl the TEE marker
 * URL; see README) and the TEE layer serves them all the same.
 */
export function registerProviders(pi, agentDir) {
	let existing = {};
	try {
		existing = JSON.parse(readFileSync(join(agentDir, "models.json"), "utf8")).providers ?? {};
	} catch {}
	if (existing.obscurify) return;
	const route = chooseRoute();
	const offline = Object.entries(KNOWN).map(([id, k]) => toModel(id, k, k.context, k.price));
	const tee = { id: "tee/glm-5.3-flash", name: "TEE: GLM 5.3 Flash", context_length: 1048576, tools: true, e2ee: true, pricing: { prompt: 1.95e-7, completion: 5e-7 } };
	pi.registerProvider("obscurify", {
		name: route === "unlinkable" ? "Obscurify (unlinkable)" : "Obscurify",
		baseUrl: route === "unlinkable" ? `${PROXY_URL}/v1` : BASE_URL,
		api: "openai-completions",
		apiKey: "$OBSCURIFY_API_KEY",
		models: [...offline, encryptedModel(tee)],
		refreshModels: (context) => fetchModels(context.signal, route === "unlinkable" ? `${PROXY_URL}/v1` : BASE_URL),
	});
}

const proxyStatus = (url) => fetch(`${url}/_unlinkable/status`, { signal: AbortSignal.timeout(1500) }).then((r) => (r.ok ? r.json() : undefined), () => undefined);

/**
 * Starts `unlinkable-inference serve` if it isn't running. It keeps running after we exit, so
 * sessions close on their own when quiet instead of all at once when you quit (which would tie
 * them together in time). With Tor, a second instance on its own port talks to the onion address
 * through Tor and keeps its own wallet (never the direct one's: two processes, one file).
 */
export async function ensureProxy(apiKey, { tor, socks, walletDir } = {}) {
	const url = tor ? TOR_PROXY_URL : PROXY_URL;
	// Something already listening is used only if it talks to the right server: on the Tor port,
	// a proxy pointed at obscurify.ai directly would carry "Tor" traffic in the clear.
	const want = tor ? ONION_ORIGIN : ORIGIN;
	const running = await proxyStatus(url);
	if (running) return running.server?.replace(/\/+$/, "") === want ? "running" : "wrong-server";
	const bin = process.env.UNLINKABLE_BIN ?? "unlinkable-inference";
	const env = { ...process.env, ...(apiKey && { OBSCURIFY_API_KEY: apiKey }) };
	const args = ["serve"];
	if (tor) {
		const proxy = socks.replace(/^socks5:/, "socks5h:");
		Object.assign(env, { ALL_PROXY: proxy, HTTPS_PROXY: proxy, HTTP_PROXY: proxy, NO_PROXY: "" });
		args.push("--listen", `127.0.0.1:${TOR_PROXY_PORT}`, "--server", ONION_ORIGIN, "--wallet", join(walletDir, "tor-wallet.json"));
		// Pin the onion to the keyset the direct proxy already trusts (read locally, no network).
		const known = await fetch(`${PROXY_URL}/_unlinkable/status`, { signal: AbortSignal.timeout(1500) }).then((r) => (r.ok ? r.json() : undefined), () => undefined);
		if (/^ks1-[0-9a-f]+$/.test(known?.keyset ?? "")) args.push("--pin", known.keyset);
	} else {
		const u = new URL(PROXY_URL);
		args.push("--listen", `${u.hostname}:${normPort(u)}`, "--server", ORIGIN);
		if (process.env.UNLINKABLE_WALLET) args.push("--wallet", process.env.UNLINKABLE_WALLET);
	}
	const ok = await new Promise((resolve) => {
		const child = spawn(bin, args, { detached: true, stdio: "ignore", env });
		child.on("error", () => resolve(false));
		child.on("spawn", () => resolve(true));
		child.unref();
	});
	if (!ok) return "missing";
	const delays = [15, 25, 40, 80, 150];
	for (let i = 0; i < 20; i++) {
		await new Promise((r) => setTimeout(r, delays[i] ?? 250));
		const st = await proxyStatus(url);
		if (st) return st.server?.replace(/\/+$/, "") === want ? "started" : "wrong-server";
	}
	return "unreachable";
}

function fromApi(m) {
	const known = KNOWN[m.id];
	const context = Math.min(m.context_length ?? 128000, known?.context ?? Infinity);
	// /v1/models prices are USD per token; pi wants USD per million.
	const price = [(m.pricing?.prompt ?? 0) * 1e6, (m.pricing?.completion ?? 0) * 1e6];
	return toModel(m.id, known ?? { name: m.name?.replace(/^[^:]+: /, "") ?? m.id, images: !!m.images }, context, price, m.pricing?.input_cache_read);
}

function toModel(id, known, contextWindow, [input, output], cacheRead) {
	return {
		id,
		name: known.name,
		reasoning: known.effort !== undefined,
		thinkingLevelMap: known.effort && thinkingLevels(known.effort),
		input: known.images ? ["text", "image"] : ["text"],
		cost: { input, output, cacheRead: cacheRead ? cacheRead * 1e6 : 0, cacheWrite: 0 },
		contextWindow,
		maxTokens: 32768,
		compat: COMPAT,
	};
}

// pi clamps a level mapped to null to the nearest one the model has.
function thinkingLevels(effort) {
	const level = (l) => (effort.includes(l) ? l : null);
	return {
		...(effort.includes("none") && { off: "none" }),
		minimal: null,
		low: level("low"),
		medium: level("medium"),
		high: level("high"),
		xhigh: level("xhigh"),
		max: level("max"),
	};
}

/** The privacy line for a model: how the request travels and what the model's route promises. */
export function privacyLabel(model) {
	if (!model) return "no model";
	// By where requests go, not the provider's name: a user's own "obscurify" may point at the proxy.
	const url = String(model.baseUrl ?? "");
	const route = url.startsWith(TEE_BASE)
		? "encrypted (account key)"
		: sameProxyOrigin(url, PROXY_URL) || sameProxyOrigin(url, TOR_PROXY_URL)
			? "unlinkable"
			: sameOrigin(url, ORIGIN) || sameOrigin(url, ONION_ORIGIN)
				? "account key"
				: `${model.provider} (not Obscurify)`;
	const info = catalogue.get(unencrypted(model.id));
	const bits = [route];
	// The TEE layer's own line (attestation and receipts) is added by the extension. Otherwise only
	// a ZDR route is worth a word.
	if (!url.startsWith(TEE_BASE) && info?.categories.includes("Zero retention")) bits.push("ZDR");
	return bits.join(" · ");
}
