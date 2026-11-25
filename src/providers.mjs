// The Obscurify providers: `obscurify` (your API key, straight to obscurify.ai) and
// `obscurify-private` (the same models through the local unlinkable-inference proxy, paid from a
// wallet of blind vouchers with a fresh session secret per conversation, so the server can't tell
// which account a chat came from or link it to your other chats).

import { spawn } from "node:child_process";

export const BASE_URL = (process.env.OBSCURIFY_BASE_URL ?? "https://obscurify.ai/v1").replace(/\/+$/, "");
export const PROXY_URL = (process.env.UNLINKABLE_URL ?? "http://127.0.0.1:8899").replace(/\/+$/, "");
export const DEFAULT_MODEL = "deepseek/deepseek-v4.1-flash";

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
// Also the offline list (prices 2026-11-25); the live catalogue replaces it at startup.
const KNOWN = {
	"deepseek/deepseek-v4.1-flash": { name: "DeepSeek V4.1 Flash", effort: ["low", "high", "max"], context: 1048576, price: [0.066, 0.13], categories: ["Zero retention"] },
	"deepseek/deepseek-v4-flash": { name: "DeepSeek V4 Flash", effort: ["low", "high", "max"], context: 1048576, price: [0.1183, 0.2366], categories: ["Zero retention"] },
	"deepseek/deepseek-v4-pro-0813": { name: "DeepSeek V4 Pro", effort: ["low", "high", "max"], context: 1048576, price: [0.7293, 2.1879] },
	"z-ai/glm-5.3": { name: "GLM 5.3", effort: ["low", "high", "max"], context: 1048576, price: [0.663, 1.2155] },
	"z-ai/glm-5.3-flash": { name: "GLM 5.3 Flash", effort: ["low", "high", "max"], context: 1048576, price: [0.111, 0.2] },
	"tee/glm-5.3": { name: "GLM 5.3 (TEE)", effort: ["low", "high", "max"], context: 1048576, price: [1.82, 3.5], categories: ["Zero retention", "TEE"], e2ee: true },
	"minimax/minimax-m3.1-flash": { name: "MiniMax M3.1 Flash", effort: ["low", "medium", "high", "xhigh", "max"], context: 1048576, price: [0.16575, 0.663] },
	"qwen/qwen3-coder-next": { name: "Qwen3 Coder Next", context: 262144, price: [0.133, 0.5], categories: ["Zero retention"] },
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

let live; // one /v1/models fetch shared by both providers
async function fetchModels(signal) {
	live ??= fetch(`${BASE_URL}/models`, { signal }).then(async (r) => {
		if (!r.ok) throw new Error(`${BASE_URL}/models returned HTTP ${r.status}`);
		const { data } = await r.json();
		for (const m of data) catalogue.set(m.id, { categories: m.categories ?? [], e2ee: !!m.e2ee });
		// A coding agent needs tool calls for read, edit, write and bash.
		return data.filter((m) => m.tools && m.available !== false).map(fromApi);
	});
	try {
		return await live;
	} catch (e) {
		live = undefined;
		throw e;
	}
}

function provider(name, baseUrl, label) {
	return {
		name: label,
		baseUrl,
		api: "openai-completions",
		apiKey: "$OBSCURIFY_API_KEY",
		models: Object.entries(KNOWN).map(([id, k]) => toModel(id, k, k.context, k.price)),
		refreshModels: (context) => fetchModels(context.signal),
	};
}

export function registerProviders(pi) {
	pi.registerProvider("obscurify", provider("obscurify", BASE_URL, "Obscurify.ai"));
	pi.registerProvider("obscurify-private", provider("obscurify-private", `${PROXY_URL}/v1`, "Obscurify (unlinkable)"));
}

const proxyUp = () => fetch(`${PROXY_URL}/_unlinkable/status`, { signal: AbortSignal.timeout(1500) }).then((r) => r.ok, () => false);

/**
 * Starts `unlinkable-inference serve` if it isn't running. It keeps running after we exit, so
 * sessions close on their own when quiet instead of all at once when you quit (which would tie
 * them together in time).
 */
export async function ensureProxy(apiKey) {
	if (await proxyUp()) return "running";
	const bin = process.env.UNLINKABLE_BIN ?? "unlinkable-inference";
	const env = { ...process.env, ...(apiKey && { OBSCURIFY_API_KEY: apiKey }) };
	const ok = await new Promise((resolve) => {
		const child = spawn(bin, ["serve"], { detached: true, stdio: "ignore", env });
		child.on("error", () => resolve(false));
		child.on("spawn", () => resolve(true));
		child.unref();
	});
	if (!ok) return "missing";
	for (let i = 0; i < 20; i++) {
		if (await proxyUp()) return "started";
		await new Promise((r) => setTimeout(r, 250));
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
	const route = model.provider === "obscurify-private" ? "unlinkable" : model.provider === "obscurify" ? "account key" : `${model.provider} (not Obscurify)`;
	const info = catalogue.get(model.id);
	const bits = [route];
	if (info?.e2ee) bits.push("TEE host (not verified here)");
	else if (info?.categories.includes("Zero retention")) bits.push("zero retention");
	else if (model.provider.startsWith("obscurify")) bits.push("provider's own retention");
	if (/uncensored|abliterat|heretic/.test(model.id)) bits.push("uncensored");
	return bits.join(" · ");
}
