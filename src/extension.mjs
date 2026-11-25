// The Obscurify layer over pi, loaded as one inline extension after every other extension, so the
// firewall and the wire log see the request exactly as it leaves. The providers live in the same
// extension: if the firewall can't load, neither can the Obscurify models.

import { execFileSync } from "node:child_process";
import { createHmac, randomBytes } from "node:crypto";
import { chmodSync, existsSync, mkdirSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { homedir, hostname, userInfo } from "node:os";
import { basename, join } from "node:path";
import { edge, installEdge } from "./edge.mjs";
import { Firewall, knownSecrets } from "./firewall.mjs";
import { DEFAULT_MODEL, ensureProxy, privacyLabel, registerProviders } from "./providers.mjs";

const AGENT_DIR = process.env.PI_CODING_AGENT_DIR ?? join(homedir(), ".obscurify-code", "agent");
const FIREWALL_ON = !/^(0|off|false|no)$/i.test(process.env.OBSCURIFY_CODE_FIREWALL ?? "");
const WIRE_KEEP = 20;

// Headers that describe the machine or the client rather than the request. The OpenAI SDK's
// x-stainless-* set alone sends OS, architecture and runtime version.
const DROP_HEADER = /^(x-stainless-|x-title$|x-[a-z]+-title$|http-referer$|referer$|x-session-id$|session_id$|x-client-|originator$|x-request-source$|x-device|x-machine|x-pi-)/i;

function installKey() {
	const dir = join(AGENT_DIR, "obscurify-code");
	const file = join(dir, "firewall.key");
	if (!existsSync(file)) {
		mkdirSync(dir, { recursive: true, mode: 0o700 });
		writeFileSync(file, randomBytes(32).toString("hex"), { mode: 0o600 });
		chmodSync(file, 0o600);
	}
	return readFileSync(file, "utf8").trim();
}

const git = (cwd, ...args) => {
	try {
		return execFileSync("git", args, { cwd, encoding: "utf8", stdio: ["ignore", "pipe", "ignore"], timeout: 3000 }).trim();
	} catch {
		return "";
	}
};

function envFiles(cwd) {
	try {
		return readdirSync(cwd)
			.filter((f) => /^\.env(\.|$)/.test(f) || /\.env$/.test(f))
			.map((f) => {
				try {
					return readFileSync(join(cwd, f), "utf8").slice(0, 200_000);
				} catch {
					return "";
				}
			});
	} catch {
		return [];
	}
}

function userName() {
	try {
		return userInfo().username;
	} catch {
		return process.env.USER ?? process.env.LOGNAME ?? ""; // no passwd entry (containers)
	}
}

function buildFirewall(cwd, sessionId) {
	const remotes = [...new Set(git(cwd, "remote", "-v").split("\n").map((l) => l.split(/\s+/)[1]).filter(Boolean))];
	return new Firewall({
		key: createHmac("sha256", installKey()).update(`session:${sessionId}`).digest("hex"),
		cwd,
		home: homedir(),
		user: userName(),
		host: hostname().split(".")[0],
		git: { name: git(cwd, "config", "user.name"), email: git(cwd, "config", "user.email") },
		remotes,
		secrets: knownSecrets(process.env, envFiles(cwd)),
	});
}

export default function obscurify(pi) {
	edge.required = FIREWALL_ON;
	registerProviders(pi);

	let fw;
	let fwSession;
	/** last requests as sent: { at, provider, model, headers, payload } */
	const wire = [];

	const firewall = (ctx) => {
		installEdge(); // no-op unless something replaced the global fetch since startup
		const id = ctx.sessionManager?.getSessionId?.() ?? "ephemeral";
		if (!fw || fwSession !== `${id}:${ctx.cwd}`) {
			edge.redact = undefined; // until the new session's firewall exists, nothing goes out
			fw = buildFirewall(ctx.cwd, id);
			fwSession = `${id}:${ctx.cwd}`;
		}
		const f = fw;
		if (FIREWALL_ON) edge.redact = (body) => f.redactPayload(body);
		return fw;
	};

	const status = (ctx) => {
		if (!ctx.hasUI) return;
		const hidden = fw ? [...fw.hidden.values()].reduce((a, b) => a + b, 0) : 0;
		const shield = FIREWALL_ON ? `firewall on${hidden ? ` (${hidden} hidden)` : ""}` : "FIREWALL OFF";
		ctx.ui.setStatus("obscurify", `${privacyLabel(ctx.model)} · ${shield}`);
	};

	const startProxy = async (ctx) => {
		if (ctx.model?.provider !== "obscurify-private") return;
		const key = await ctx.modelRegistry.getApiKeyForProvider("obscurify-private").catch(() => undefined);
		const state = await ensureProxy(key);
		if (state === "missing" && ctx.hasUI) {
			ctx.ui.notify("Unlinkable sessions need the local proxy: cargo install unlinkable-inference-cli (or pick the plain `obscurify` provider with /model).", "warning");
		} else if (state === "unreachable" && ctx.hasUI) {
			ctx.ui.notify("unlinkable-inference started but isn't answering on its port yet.", "warning");
		}
	};

	pi.on("session_start", async (_event, ctx) => {
		try {
			firewall(ctx);
		} catch (e) {
			ctx.ui.notify(`obscurify-code: the firewall failed to start, so model requests are blocked: ${e.message}`, "error");
		}
		if (ctx.hasUI) ctx.ui.setTitle?.("obscurify-code");
		status(ctx);
		await startProxy(ctx);
		if (ctx.hasUI && ctx.model?.provider?.startsWith("obscurify")) {
			const key = await ctx.modelRegistry.getApiKeyForProvider(ctx.model.provider).catch(() => undefined);
			if (!key) ctx.ui.notify("No Obscurify API key yet. Make an account with `npx -y @obscurify/cli signup` (no email), then /login or set OBSCURIFY_API_KEY.", "warning");
		}
	});

	pi.on("model_select", async (_event, ctx) => {
		status(ctx);
		await startProxy(ctx);
	});

	// pi's own headers: drop the ones that describe this machine or client. Headers a provider SDK
	// adds later are stripped at the process edge (edge.mjs), which also reports what really went.
	pi.on("before_provider_headers", (event) => {
		for (const name of Object.keys(event.headers)) {
			if (DROP_HEADER.test(name)) event.headers[name] = null;
		}
	});

	// /wire: each model request exactly as it left the process (after both redaction passes).
	edge.listener = ({ url, headers, body }) => {
		const shown = Object.fromEntries(Object.entries(headers).map(([k, v]) => [k, /^(authorization|x-api-key)$/i.test(k) ? `${v.slice(0, 14)}… (cut here, sent in full)` : v]));
		wire.push({ at: new Date().toISOString(), url, headers: shown, body });
		if (wire.length > WIRE_KEEP) wire.shift();
	};

	// Redaction pass 1, pi's payload hook (runs after every other extension's). Pass 2 is the
	// process edge, for model calls pi doesn't route through this hook (compaction summaries).
	pi.on("before_provider_request", (event, ctx) => {
		if (!FIREWALL_ON) return event.payload;
		const f = firewall(ctx); // throws if it can't be built: pi then fails the request
		status(ctx);
		return f.redactPayload(event.payload);
	});

	pi.on("session_before_compact", (_event, ctx) => {
		firewall(ctx); // compaction calls skip the payload hook; make sure the edge has this session's firewall
	});

	// The way back: placeholders and stand-in paths in tool calls become real before they run.
	pi.on("tool_call", (event, ctx) => {
		if (FIREWALL_ON) firewall(ctx).rehydrateInput(event.input);
	});

	// A .env file read mid-session: remember its values so they're hidden everywhere they reappear.
	pi.on("tool_result", (event, ctx) => {
		if (!FIREWALL_ON || event.toolName !== "read") return;
		const path = String(event.input?.path ?? "");
		if (!/^\.env(\.|$)|\.env$/.test(basename(path))) return;
		const text = (event.content ?? []).filter((c) => c.type === "text").map((c) => c.text).join("\n");
		const f = firewall(ctx);
		for (const s of knownSecrets({}, [text.replace(/^\s*\d+[│|:\t]\s?/gm, "")])) {
			if (!f.known.includes(s)) {
				f.known.push(s);
				f.known.sort((a, b) => b.length - a.length);
				f.placeholder(s);
			}
		}
	});

	pi.registerCommand("wire", {
		description: "Show exactly what the last request sent (headers and body, after the firewall)",
		handler: async (args, ctx) => {
			const n = Math.max(1, Math.min(WIRE_KEEP, Number.parseInt(args, 10) || 1));
			const entries = wire.slice(-n);
			if (!entries.length) return ctx.ui.notify("Nothing sent yet in this session.", "info");
			const text = entries.map((e) => JSON.stringify(e, null, 2)).join("\n\n");
			if (args.trim().startsWith("save")) {
				const file = join(AGENT_DIR, "obscurify-code", `wire-${Date.now()}.json`);
				writeFileSync(file, text, { mode: 0o600 });
				return ctx.ui.notify(`Saved to ${file}`, "info");
			}
			if (ctx.mode === "tui") await ctx.ui.editor("Last request as sent (read only: edits are discarded)", text);
			else ctx.ui.notify(text, "info");
		},
	});

	pi.registerCommand("privacy", {
		description: "What the provider sees: route, retention, and what the firewall is hiding",
		handler: async (_args, ctx) => {
			const f = firewall(ctx);
			const hidden = [...f.hidden.entries()].map(([k, v]) => `  ${k}: ${v}`).join("\n") || "  nothing yet";
			// Text pi puts in every system prompt. The firewall hides paths and secrets in it, not
			// what it says, so a personal AGENTS.md or skill describes you to the provider.
			let context = "";
			try {
				const o = ctx.getSystemPromptOptions?.() ?? {};
				const files = (o.contextFiles ?? []).map((c) => c.path ?? c);
				const skills = (o.skills ?? []).map((s) => s.filePath ?? s.path ?? s.name);
				context = [`Sent with every request (paths shown real here):`, ...files.map((p) => `  context: ${p}`), ...skills.map((p) => `  skill: ${p}`)].join("\n");
				if (!files.length && !skills.length) context = "No context files or skills are sent.";
			} catch {
				context = "Couldn't list the context files and skills sent with each request; check /wire.";
			}
			if (!context) context = "Couldn't list the context files and skills sent with each request; check /wire.";
			ctx.ui.notify(
				[
					`Route: ${privacyLabel(ctx.model)}`,
					`Firewall: ${FIREWALL_ON ? "on" : "OFF (OBSCURIFY_CODE_FIREWALL)"}`,
					`The provider sees this project as /obscured/project, your home as /obscured/home.`,
					`Known secret values: ${f.known.length} (from the environment and .env files)`,
					`Hidden so far:\n${hidden}`,
					context,
					`/wire shows the last request exactly as sent.`,
				].join("\n"),
				"info",
			);
		},
	});
}

export { DEFAULT_MODEL };
