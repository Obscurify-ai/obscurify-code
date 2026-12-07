// obscurify-code as a pi extension: install it into any pi (`pi install git:github.com/Obscurify-ai/obscurify-code`)
// or run the `obscurify-code` launcher, which is pi with this extension built in and its own config.
//
//   provider   obscurify: plain models (direct, or unlinkable through the local proxy) and
//              <name>:encrypted models (encrypted to an attested TEE, tools as text)
//   privacy screen   paths, identity and secrets replaced before anything leaves; tool calls translated back
//   edge       every fetch: fingerprint headers stripped, second redaction pass, Tor, pi's phone-home blocked
//   context    skills and AGENTS.md files that describe you, not the project, stay home
//   sandbox    the model's shell in a bubblewrap jail, file tools fenced to the project
//   /tor /fund /sandbox /privacy /wire

import { execFileSync } from "node:child_process";
import { createCipheriv, createDecipheriv, createHmac, randomBytes } from "node:crypto";
import { chmodSync, existsSync, mkdirSync, readdirSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { homedir, hostname, userInfo } from "node:os";
import { basename, join } from "node:path";
import { createBashToolDefinition, getPackageDir } from "@earendil-works/pi-coding-agent";
import { edge, installEdge } from "./edge.mjs";
import { Firewall, knownSecrets } from "./firewall.mjs";
import { createFunding, METHODS } from "./fund.mjs";
import { BASE_URL, catalogue, ensureProxy, loadCatalogue, ORIGIN, PROXY_URL, privacyLabel, registerProviders, sameOrigin, sameProxyOrigin, TOR_PROXY_URL } from "./providers.mjs";
import { fence, inside, jail, jailEnv, resolveReal, sandboxAvailable } from "./sandbox.mjs";
import { agentDir, load, ownDir, save } from "./settings.mjs";
import { createTeeRoute, plaintextTest, TEE_BASE } from "./tee.mjs";
import { SEALED_TOOLS, sealedToolsFromEnv } from "./sealed-tools.mjs";
import { ONION_ORIGIN, torCheck, torDispatcher, torListening } from "./tor.mjs";

const WIRE_KEEP = 20;

// Headers that describe the machine or the client rather than the request.
const DROP_HEADER = /^(x-stainless-|x-title$|x-[a-z]+-title$|http-referer$|referer$|x-session-id$|session_id$|x-client-|originator$|x-request-source$|x-device|x-machine|x-pi-)/i;

function installKey() {
	const file = join(ownDir(), "firewall.key");
	if (!existsSync(file)) {
		mkdirSync(ownDir(), { recursive: true, mode: 0o700 });
		// Exclusive create: agents starting at once must all end up with the same key.
		try {
			writeFileSync(file, randomBytes(32).toString("hex"), { mode: 0o600, flag: "wx" });
			chmodSync(file, 0o600);
		} catch (e) {
			if (e.code !== "EEXIST") throw e;
		}
	}
	for (let i = 0; i < 20; i++) {
		const k = readFileSync(file, "utf8").trim();
		if (k.length === 64) return k;
		execFileSync("sleep", ["0.05"]); // another process is between create and write
	}
	throw new Error(`${file} is not a 64-hex key`);
}

/** A host name that is also a command or a skill (e.g. a machine named after a tool or distro): not swapped. */
function hostIsAWord(host) {
	if (!host) return true;
	const dirs = (process.env.PATH ?? "").split(":").filter(Boolean);
	for (const d of dirs) {
		try {
			if (readdirSync(d).some((f) => f === host || f.startsWith(`${host}-`))) return true;
		} catch {}
	}
	return [join(homedir(), ".agents", "skills", host), join(agentDir(), "skills", host)].some((p) => existsSync(p));
}

const git = (cwd, ...args) => {
	try {
		return execFileSync("git", args, { cwd, encoding: "utf8", stdio: ["ignore", "pipe", "ignore"], timeout: 3000 }).trim();
	} catch {
		return "";
	}
};

const ENV_SKIP_DIRS = new Set([".git", "node_modules", "target", "dist", "build", ".venv", "__pycache__", ".next"]);

function envFiles(cwd) {
	const out = [];
	const walk = (dir, depth) => {
		if (out.length >= 50 || depth > 3) return;
		let entries;
		try {
			entries = readdirSync(dir, { withFileTypes: true });
		} catch {
			return;
		}
		for (const e of entries) {
			if (out.length >= 50) return;
			if (e.isDirectory()) {
				if (!ENV_SKIP_DIRS.has(e.name)) walk(join(dir, e.name), depth + 1);
				continue;
			}
			if (e.isFile() && (/^\.env(\.|$)/.test(e.name) || /\.env$/.test(e.name))) {
				try {
					out.push(readFileSync(join(dir, e.name), "utf8").slice(0, 200_000));
				} catch {}
			}
		}
	};
	walk(cwd, 0);
	return out;
}

function loadVault(file, key) {
	if (!existsSync(file)) return [];
	try {
		const { iv, tag, data } = JSON.parse(readFileSync(file, "utf8"));
		const decipher = createDecipheriv("aes-256-gcm", key, Buffer.from(iv, "hex"));
		decipher.setAuthTag(Buffer.from(tag, "hex"));
		const plain = Buffer.concat([decipher.update(Buffer.from(data, "hex")), decipher.final()]).toString("utf8");
		const entries = JSON.parse(plain);
		return Array.isArray(entries) ? entries.filter((e) => Array.isArray(e) && e.length === 2 && typeof e[0] === "string" && typeof e[1] === "string") : [];
	} catch {
		return [];
	}
}

function saveVault(file, key, entries) {
	try {
		const dir = join(file, "..");
		mkdirSync(dir, { recursive: true, mode: 0o700 });
		const iv = randomBytes(12);
		const cipher = createCipheriv("aes-256-gcm", key, iv);
		const enc = Buffer.concat([cipher.update(JSON.stringify(entries), "utf8"), cipher.final()]);
		const tag = cipher.getAuthTag();
		const tmp = `${file}.tmp.${process.pid}`;
		writeFileSync(tmp, JSON.stringify({ iv: iv.toString("hex"), tag: tag.toString("hex"), data: enc.toString("hex") }), { mode: 0o600 });
		renameSync(tmp, file);
	} catch {}
}

function userName() {
	try {
		return userInfo().username;
	} catch {
		return process.env.USER ?? process.env.LOGNAME ?? ""; // no passwd entry (containers)
	}
}

function buildFirewall(cwd, sessionId, persist) {
	const remotes = [...new Set(git(cwd, "remote", "-v").split("\n").map((l) => l.split(/\s+/)[1]).filter(Boolean))];
	const master = installKey();
	const fwKey = createHmac("sha256", master).update(`session:${sessionId}`).digest("hex");
	const vaultKey = createHmac("sha256", master).update(`vault:${sessionId}`).digest();
	const safeId = String(sessionId).replace(/[^A-Za-z0-9._-]/g, "_") || "ephemeral";
	const vaultFile = join(ownDir(), "sessions", `${safeId}.vault`);
	const initialBack = persist ? loadVault(vaultFile, vaultKey) : [];
	const dynamic = new Map(initialBack);
	return new Firewall({
		key: fwKey,
		cwd,
		home: homedir(),
		user: userName(),
		host: hostIsAWord(hostname().split(".")[0]) ? "" : hostname().split(".")[0],
		git: { name: git(cwd, "config", "user.name"), email: git(cwd, "config", "user.email") },
		remotes,
		secrets: knownSecrets(process.env, envFiles(cwd)),
		initialBack,
		onBack: persist
			? (fake, real) => {
					dynamic.set(fake, real);
					saveVault(vaultFile, vaultKey, [...dynamic.entries()]);
				}
			: undefined,
	});
}

/** A skill or context file that describes the user, not the project. */
function personal(path, projectRoot) {
	if (!path || inside(projectRoot, path)) return false;
	const dir = agentDir();
	// Skills that come with installed pi packages are the package's, not yours.
	if (inside(join(dir, "npm"), path) || inside(join(dir, "git"), path)) return false;
	return true;
}

export default function obscurify(pi) {
	// One copy per process: the launcher's built-in copy and an installed package would both
	// register the providers, the bash tool and the hooks.
	const me = import.meta.url;
	if (globalThis.__obscurifyOwner && globalThis.__obscurifyOwner !== me) {
		pi.on("session_start", (_e, ctx) => ctx.hasUI && ctx.ui.notify(`obscurify-code is loaded twice; this copy stays off (${me}).`, "warning"));
		return;
	}
	globalThis.__obscurifyOwner = me;

	const S = load();
	// Flags are only readable from session_start, but Tor must be decided before the first request.
	if (process.argv.includes("--tor") || process.argv.includes("--tor=true")) S.tor = true;
	if (process.argv.includes("--tor=false")) S.tor = false;
	if (process.argv.includes("--no-sandbox")) S.sandbox = false;
	pi.registerFlag("tor", { description: "obscurify-code: send everything through Tor (127.0.0.1:9050) this run", type: "boolean", default: false });
	pi.registerFlag("no-sandbox", { description: "obscurify-code: run the model's shell commands without the sandbox this run", type: "boolean", default: false });

	edge.required = S.firewall;
	installEdge();

	const rewriteToTorProxy = (url) => {
		if (!sameProxyOrigin(url, PROXY_URL)) return url;
		try {
			const u = new URL(url);
			if (!u.pathname.startsWith("/v1")) return url;
			return `${TOR_PROXY_URL}${u.pathname}${u.search}`;
		} catch {
			return url;
		}
	};
	const applyTor = () => {
		edge.tor = S.tor ? { dispatcher: torDispatcher(S.torProxy), rewrite: rewriteToTorProxy } : undefined;
	};
	applyTor();

	registerProviders(pi, agentDir());

	let uiCtx; // the latest context with a UI, for reports that arrive between events
	let latestCtx; // latest context in any mode (for reading API keys in RPC/print mode)
	const notify = (msg, level = "info") => uiCtx?.hasUI && uiCtx.ui.notify(msg, level);
	const tee = createTeeRoute({
		origin: () => ORIGIN,
		catalogue,
		auditFile: join(ownDir(), "tee-audit.jsonl"),
		onReport: (r) => {
			if (r.kind === "receipt" && r.ok === null) notify(`Couldn't fetch the receipt for ${r.id} (${r.detail}), so that reply is unchecked. Encrypted mode goes on; the next receipts are checked as usual.`, "warning");
			if (r.kind === "receipt" && r.ok === false) notify(`Encrypted mode stopped: the receipt for ${r.id} did not verify (${r.detail}). Nothing more is sent encrypted this run.`, "error");
			if (uiCtx) status(uiCtx);
		},
	});
	// With Tor on, the unlinkable route needs its own proxy behind Tor. If that one can't run,
	// say so at once (a 400, which pi doesn't retry) instead of letting requests time out.
	let torProxyProblem;
	const torProxyGate = {
		name: "tor-proxy-gate",
		match: (url) => !!(S.tor && torProxyProblem && sameProxyOrigin(url, PROXY_URL)),
		handle: () => new Response(JSON.stringify({ error: { message: torProxyProblem } }), { status: 400, headers: { "content-type": "application/json" } }),
	};
	edge.routes = edge.routes.filter((r) => r.prefix !== TEE_BASE && r.name !== "tor-proxy-gate").concat(tee, torProxyGate);

	let lowBalanceUsd = null;
	let lastLowWarnAt = 0;
	const funding = createFunding({
		origin: () => ORIGIN,
		apiKey: async () => (uiCtx ?? latestCtx)?.modelRegistry.getApiKeyForProvider("obscurify").catch(() => undefined),
		notify,
		onFunded: () => {
			if (lowBalanceUsd !== null) {
				lowBalanceUsd = null;
				if (uiCtx) status(uiCtx);
			}
		},
	});
	edge.onResponse = ({ url, status: code, headers }) => {
		const u = String(url ?? "");
		const onOrigin = sameOrigin(u, ORIGIN) || (S.tor && sameOrigin(u, ONION_ORIGIN));
		if (!onOrigin) return;
		const low = headers?.get?.("x-obscurify-balance-low");
		if (low != null) {
			const amt = Number(low);
			if (!Number.isFinite(amt)) return;
			if (funding.heldDollars() >= 2) {
				if (lowBalanceUsd !== null) {
					lowBalanceUsd = null;
					if (uiCtx) status(uiCtx);
				}
				return;
			}
			lowBalanceUsd = amt;
			if (uiCtx) status(uiCtx);
			const now = Date.now();
			if (now - lastLowWarnAt >= 10 * 60_000) {
				lastLowWarnAt = now;
				notify(`Low Obscurify balance ($${amt.toFixed(2)} left). Run /fund to add blind vouchers.`, "warning");
			}
		} else if (code === 200 && (/\/get_user_balance\b/.test(u) || /\/v1\/(chat\/completions|responses|messages)\b/.test(u))) {
			if (lowBalanceUsd !== null) {
				lowBalanceUsd = null;
				if (uiCtx) status(uiCtx);
			}
		}
	};

	let fw;
	let fwSession;
	let statusFile;
	let shutdownDone = false;
	const wire = [];

	const removeStatusFile = () => {
		if (!statusFile) return;
		try {
			rmSync(statusFile, { force: true });
		} catch {}
		statusFile = undefined;
	};
	process.once("exit", removeStatusFile);

	const firewall = (ctx) => {
		installEdge(); // no-op unless something replaced the global fetch since startup
		const sessionId = ctx.sessionManager?.getSessionId?.();
		const id = sessionId ?? "ephemeral";
		if (!fw || fwSession !== `${id}:${ctx.cwd}`) {
			edge.redact = undefined; // until the new session's firewall exists, nothing goes out
			fw = buildFirewall(ctx.cwd, id, Boolean(sessionId));
			fwSession = `${id}:${ctx.cwd}`;
		}
		const f = fw;
		if (S.firewall) edge.redact = (body) => f.redactPayload(body);
		return fw;
	};

	const sandboxState = () => {
		if (!S.sandbox) return "sandbox off";
		if (!sandboxAvailable()) return S.sandboxExplicit ? "sandbox unavailable: bash refused" : "NO SANDBOX (needs bubblewrap)";
		return `sandbox${S.sandboxNetwork && !S.tor ? " (network on)" : ""}`;
	};

	const teeLine = () => {
		const s = tee.stats;
		if (plaintextTest) return "TEST MODE: NOT ENCRYPTED";
		if (tee.stopped()) return "ENCRYPTED MODE STOPPED (receipt failed)";
		if (!s.attested) return "";
		return `TEE verified${s.lastRelease === "pass" ? "" : " (release NOT checked)"} · receipts ${s.receiptsOk}/${s.receipts}${s.unchecked ? ` (${s.unchecked} not fetched)` : ""}${s.pending ? ` +${s.pending} checking` : ""}`;
	};

	// The footer line, and the same state as a file per session for front ends that can't show a
	// footer (ACP clients and UIs can read it: pi-acp drops extension status lines).
	const status = (ctx) => {
		if (shutdownDone) return;
		latestCtx = ctx;
		uiCtx = ctx.hasUI ? ctx : uiCtx;
		const hidden = fw ? [...fw.hidden.values()].reduce((a, b) => a + b, 0) : 0;
		const shield = S.firewall ? `privacy screen${hidden ? ` (${hidden} hidden)` : ""}` : "PRIVACY SCREEN OFF";
		const isTee = String(ctx.model?.baseUrl ?? "").startsWith(TEE_BASE);
		const bits = [privacyLabel(ctx.model)];
		if (isTee && teeLine()) bits.push(teeLine());
		bits.push(shield, sandboxState());
		if (sealed?.line()) bits.push(sealed.line());
		if (S.tor) bits.push("Tor");
		if (lowBalanceUsd !== null) bits.push(`LOW BALANCE ($${lowBalanceUsd.toFixed(2)} — /fund)`);
		const line = bits.join(" · ");
		if (ctx.hasUI) ctx.ui.setStatus("obscurify", line);
		const id = ctx.sessionManager?.getSessionId?.();
		if (id && basename(id) === id) {
			try {
				const dir = join(ownDir(), "status");
				mkdirSync(dir, { recursive: true, mode: 0o700 });
				const t = tee.stats;
				const nextFile = join(dir, `${id}.json`);
				if (statusFile && statusFile !== nextFile) removeStatusFile();
				writeFileSync(
					nextFile,
					JSON.stringify({
						line,
						// Front ends show this only while this pi process lives (a stopped chat, or one whose
						// extension was removed, must not keep a green line), and map paths with its cwd.
						pid: process.pid,
						cwd: ctx.cwd,
						route: privacyLabel(ctx.model).split(" · ")[0],
						model: ctx.model ? `${ctx.model.provider}/${ctx.model.id}` : null,
						firewall: S.firewall,
						hidden,
						sandbox: sandboxState(),
						sandbox_on: !!(S.sandbox && sandboxAvailable()),
						sandbox_network: !!S.sandboxNetwork,
						tor: !!S.tor,
						share_context: !!S.shareContext,
						tee: isTee ? { line: teeLine() || null, attested: t.attested, receipts: t.receipts, receipts_ok: t.receiptsOk, unchecked: t.unchecked, stopped: tee.stopped() ?? null } : null,
						at: new Date().toISOString(),
					}),
					{ mode: 0o600 },
				);
				statusFile = nextFile;
			} catch {}
		}
	};

	const catalogueBaseFor = (model) => {
		const url = String(model?.baseUrl ?? "");
		if (!url) return null;
		if (sameProxyOrigin(url, PROXY_URL)) return `${PROXY_URL}/v1`;
		if (sameProxyOrigin(url, TOR_PROXY_URL)) return `${TOR_PROXY_URL}/v1`;
		if (url.startsWith(TEE_BASE) || sameOrigin(url, ORIGIN) || sameOrigin(url, ONION_ORIGIN)) return BASE_URL;
		return null;
	};

	const refreshCatalogue = (ctx) => {
		const catBase = catalogueBaseFor(ctx.model);
		if (catBase) loadCatalogue(AbortSignal.timeout(20_000), catBase).then(() => status(uiCtx ?? latestCtx ?? ctx), () => {});
	};

	const startProxy = async (ctx) => {
		// By where requests go: any provider whose model is on the local unlinkable proxy.
		if (!sameProxyOrigin(ctx.model?.baseUrl ?? "", PROXY_URL)) return;
		const key = await ctx.modelRegistry.getApiKeyForProvider(ctx.model.provider).catch(() => undefined);
		const state = await ensureProxy(key, { tor: S.tor, socks: S.torProxy, walletDir: ownDir() });
		const reason = { missing: "isn't installed", unreachable: "didn't start (it needs a build with SOCKS support to reach Tor)", "wrong-server": `can't start: another proxy already listens on ${TOR_PROXY_URL} and it doesn't go to the onion address (set OBSCURIFY_TOR_PROXY_PORT to use another port)` }[state];
		torProxyProblem = S.tor && reason ? `Unlinkable sessions over Tor need the unlinkable-inference proxy running behind Tor, and it ${reason}. Use /tor off, or the plain obscurify provider over Tor.` : undefined;
		if (torProxyProblem) return notify(torProxyProblem, "error");
		if (state === "wrong-server") notify(`The proxy on ${PROXY_URL} talks to another server, not ${ORIGIN}; unlinkable requests would go there.`, "warning");
		if (state === "missing") notify("Unlinkable sessions need the local proxy: cargo install unlinkable-inference-cli (or pick the plain `obscurify` provider with /model).", "warning");
		else if (state === "unreachable") notify("unlinkable-inference started but isn't answering on its port yet.", "warning");
	};

	const gitRootCache = new Map();
	let proxyReady = Promise.resolve();
	const kickProxy = (ctx) => {
		const p = startProxy(ctx).then(() => refreshCatalogue(ctx), () => refreshCatalogue(ctx));
		proxyReady = p;
		return p;
	};
	pi.on("session_start", async (_event, ctx) => {
		shutdownDone = false;
		latestCtx = ctx;
		uiCtx = ctx.hasUI ? ctx : uiCtx;
		if (pi.getFlag("tor") && !S.tor) {
			S.tor = true;
			applyTor();
		}
		if (pi.getFlag("no-sandbox")) S.sandbox = false;
		if (S.firewall) {
			try {
				firewall(ctx);
			} catch (e) {
				notify(`obscurify-code: the privacy screen failed to start, so model requests are blocked: ${e.message}`, "error");
			}
		}
		// A settings file that exists but can't be read: the strict defaults apply (jailed, offline,
		// personal context kept home), which can surprise a setup that relies on that file. Say so.
		if (S.unreadable) notify(`obscurify-code couldn't read its settings, so the strict defaults apply (sandbox on, no network, personal context kept home): ${S.unreadable}`, "warning");
		if (ctx.hasUI) ctx.ui.setTitle?.("obscurify-code");
		status(ctx);
		if (S.tor && !(await torListening(S.torProxy))) notify(`Tor is on but nothing answers at ${S.torProxy}, so nothing will go out until it does. Start Tor, or /tor off.`, "warning");
		if (S.sandbox && !sandboxAvailable()) {
			// Only when it blocks something; otherwise the footer (and the app's privacy line) says so.
			if (S.sandboxExplicit) notify("The sandbox needs bubblewrap (bwrap), which isn't here, so the model's shell commands are refused. Install it, or /sandbox off.", "warning");
		}
		kickProxy(ctx);
		if (ctx.hasUI && ctx.model?.provider?.startsWith("obscurify")) {
			const key = await ctx.modelRegistry.getApiKeyForProvider(ctx.model.provider).catch(() => undefined);
			if (!key) notify("No Obscurify API key yet. Make an account with `npx -y @obscurify/cli signup` (no email), then /login or set OBSCURIFY_API_KEY. Or pay privately first: /fund.", "warning");
		}
		funding.resume().catch((e) => notify(`Funding: ${e.message}`, "error"));
	});

	pi.on("session_shutdown", async () => {
		shutdownDone = true;
		funding.stop();
		removeStatusFile();
		await tee.drain(); // receipts for the last replies are still being checked
	});

	pi.on("model_select", async (_event, ctx) => {
		latestCtx = ctx;
		status(ctx);
		kickProxy(ctx);
	});

	// Personal context stays home: drop skills and context files that live outside the project
	// (except those that come with installed pi packages) from the system prompt.
	pi.on("before_agent_start", async (event, ctx) => {
		if (!S.shareContext) {
			const o = event.systemPromptOptions;
			if (o) {
				let root = gitRootCache.get(ctx.cwd);
				if (root === undefined) {
					root = git(ctx.cwd, "rev-parse", "--show-toplevel") || ctx.cwd;
					if (gitRootCache.size >= 64) gitRootCache.clear();
					gitRootCache.set(ctx.cwd, root);
				}
				if (Array.isArray(o.skills)) {
					const keep = o.skills.filter((s) => !personal(s.filePath, root));
					o.skills.splice(0, o.skills.length, ...keep);
				}
				if (Array.isArray(o.contextFiles)) {
					const keep = o.contextFiles.filter((c) => !personal(c.path, root));
					o.contextFiles.splice(0, o.contextFiles.length, ...keep);
				}
			}
		}
		if (sameProxyOrigin(ctx.model?.baseUrl ?? "", PROXY_URL)) await proxyReady;
	});

	pi.on("before_provider_headers", (event) => {
		for (const name of Object.keys(event.headers)) {
			if (DROP_HEADER.test(name)) event.headers[name] = null;
		}
	});

	// /wire: each model request exactly as it left the process (after both redaction passes;
	// for encrypted models, the sealed request).
	edge.listener = ({ url, headers, body }) => {
		const shown = Object.fromEntries(Object.entries(headers).map(([k, v]) => [k, /^(authorization|x-api-key)$/i.test(k) ? `${v.slice(0, 14)}… (cut here, sent in full)` : v]));
		wire.push({ at: new Date().toISOString(), url, headers: shown, body });
		if (wire.length > WIRE_KEEP) wire.shift();
	};

	pi.on("before_provider_request", (event, ctx) => {
		if (!S.firewall) return event.payload;
		const f = firewall(ctx); // throws if it can't be built: pi then fails the request
		const out = f.redactPayload(event.payload);
		status(ctx);
		return out;
	});

	pi.on("session_before_compact", (_event, ctx) => {
		firewall(ctx); // compaction calls skip the payload hook; make sure the edge has this session's firewall
	});

	// The way back, then the fence: placeholders and stand-in paths in tool calls become real,
	// and with the sandbox on, file tools may only touch the project.
	pi.on("tool_call", (event, ctx) => {
		// Web tools send their input to the internet: it keeps the screen's placeholders.
		// After /privacy off, placeholders already in the conversation still come back real.
		if ((S.firewall || fw) && !SEALED_TOOLS.has(event.toolName)) firewall(ctx).rehydrateInput(event.input);
		if (S.sandbox && sandboxAvailable()) {
			const realCwd = resolveReal(ctx.cwd);
			const realHome = resolveReal(homedir());
			if ((!realCwd || !realHome || inside(realCwd, realHome)) && ["read", "write", "edit", "ls", "grep", "find"].includes(event.toolName)) {
				return { block: true, reason: `Blocked by the obscurify-code sandbox: the project is ${ctx.cwd}, which holds your whole home, so it can't be fenced. Open a project folder instead, or the user can turn the sandbox off with /sandbox off.` };
			}
			const why = fence(event.toolName, event.input, { cwd: ctx.cwd, readRoots: [getPackageDir(), join(agentDir(), "npm"), join(agentDir(), "git")] });
			if (why) return { block: true, reason: why };
		}
	});

	// The model's finished reply, with real paths again (secrets stay placeholders): what's saved,
	// shown and handed to other extensions. Only if nothing would change on the next request.
	pi.on("message_end", (event, ctx) => {
		if (!S.firewall || event.message?.role !== "assistant" || !Array.isArray(event.message.content)) return;
		const f = firewall(ctx);
		let changed = false;
		const content = event.message.content.map((part) => {
			const key = part.type === "text" ? "text" : part.type === "thinking" && !part.thinkingSignature && !part.signature ? "thinking" : null;
			if (!key || typeof part[key] !== "string") return part;
			const shown = f.reveal(part[key]);
			if (shown === part[key] || f.redact(shown, { count: false }) !== part[key]) return part; // not a clean round trip: leave it
			changed = true;
			return { ...part, [key]: shown };
		});
		if (changed) return { message: { ...event.message, content } };
	});

	pi.on("tool_result", (event, ctx) => {
		if (!S.firewall || event.toolName !== "read") return;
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

	// The model's shell, in the jail. pi's own bash tool with a spawn hook, so output, limits,
	// aborts and rendering stay pi's.
	const spawnHook = (c) => {
		if (!S.sandbox) return c;
		if (!sandboxAvailable()) {
			if (S.sandboxExplicit) throw new Error("The sandbox is on but bubblewrap (bwrap) isn't installed, so this command was not run. Install bubblewrap, or the user can turn the sandbox off with /sandbox off.");
			return c;
		}
		// With the project at (or above) your home, the jail would hand the whole home back.
		const realCwd = resolveReal(c.cwd);
		const realHome = resolveReal(homedir());
		if (!realCwd || !realHome || inside(realCwd, realHome)) throw new Error(`The sandbox can't protect your home when the project is ${c.cwd}: open a project folder instead, or the user can turn the sandbox off with /sandbox off.`);
		const network = S.sandboxNetwork && !S.tor; // the model's shell doesn't go through Tor
		return { command: jail(c.command, { cwd: c.cwd, network, cacheDir: join(ownDir(), "sandbox-cache") }), cwd: c.cwd, env: jailEnv(c.env) };
	};
	const sealed = sealedToolsFromEnv(pi, { origin: ORIGIN, proxyUrl: PROXY_URL, secrets: (ctx) => (S.firewall ? firewall(ctx).known : []), screen: (t, ctx) => (S.firewall ? firewall(ctx).redact(t) : t), auditFile: join(ownDir(), "tee-audit.jsonl"), onChange: () => uiCtx && status(uiCtx) });
	const bash = createBashToolDefinition(process.cwd(), { spawnHook });
	pi.registerTool({ ...bash, execute: (id, params, signal, onUpdate, ctx) => createBashToolDefinition(ctx.cwd, { spawnHook }).execute(id, params, signal, onUpdate, ctx) });

	pi.registerCommand("wire", {
		description: "Show exactly what the last request sent (headers and body, after the privacy screen)",
		handler: async (args, ctx) => {
			const n = Math.max(1, Math.min(WIRE_KEEP, Number.parseInt(args, 10) || 1));
			const entries = wire.slice(-n);
			if (!entries.length) return ctx.ui.notify("Nothing sent yet in this session.", "info");
			const text = entries.map((e) => JSON.stringify(e, null, 2)).join("\n\n");
			if (args.trim().startsWith("save")) {
				const file = join(ownDir(), `wire-${Date.now()}.json`);
				mkdirSync(ownDir(), { recursive: true, mode: 0o700 });
				writeFileSync(file, text, { mode: 0o600 });
				return ctx.ui.notify(`Saved to ${file}`, "info");
			}
			if (ctx.mode === "tui") await ctx.ui.editor("Last request as sent (read only: edits are discarded)", text);
			else ctx.ui.notify(text, "info");
		},
	});

	// Toggles change this session only; add "default" to make it the setting for new sessions too.
	// (Many agents can share one pi config: one chat flipping Tor or the sandbox must not flip them all.)
	const toggle = (args) => {
		const words = args.trim().split(/\s+/).filter(Boolean);
		const keep = words.includes("default");
		return { a: words.filter((w) => w !== "default").join(" "), keep, scope: keep ? "this session and new ones" : "this session (add \"default\" for new sessions too)" };
	};

	pi.registerCommand("tor", {
		description: "Tor: on | off | check, for this session (add \"default\" for new sessions too)",
		getArgumentCompletions: (p) => ["on", "off", "check", "on default", "off default"].filter((x) => x.startsWith(p)).map((x) => ({ value: x, label: x })),
		handler: async (args, ctx) => {
			const { a, keep, scope } = toggle(args);
			if (a === "on" || a === "off") {
				S.tor = a === "on";
				if (keep) save({ tor: S.tor });
				applyTor();
				status(ctx);
				await startProxy(ctx);
				if (!S.tor) return ctx.ui.notify(`Tor off for ${scope}: requests go out directly again.`, "info");
				const up = await torListening(S.torProxy);
				return ctx.ui.notify(
					[
						`Tor on for ${scope}: every request now goes through Tor, and Obscurify over its onion address.`,
						up ? `Tor answers at ${S.torProxy}.` : `Nothing answers at ${S.torProxy} yet, so nothing goes out until Tor runs.`,
						S.sandbox && sandboxAvailable() ? "The model's shell commands don't go through Tor, so the sandbox runs them without network while Tor is on." : "The model's shell commands don't go through Tor (turn the sandbox on to run them without network).",
						"Unlinkable sessions use a separate proxy behind Tor, with its own wallet.",
					].join("\n"),
					up ? "info" : "warning",
				);
			}
			if (a === "check") {
				ctx.ui.notify("Asking check.torproject.org…", "info");
				const r = await torCheck();
				return ctx.ui.notify(r.IsTor ? `Requests leave through Tor (exit ${r.IP}).` : `Requests do NOT leave through Tor${r.error ? `: ${r.error}` : ` (seen as ${r.IP})`}.`, r.IsTor ? "info" : "warning");
			}
			ctx.ui.notify(`Tor is ${S.tor ? "on" : "off"} (${S.torProxy}). /tor on, /tor off, /tor check.`, "info");
		},
	});

	pi.registerCommand("sandbox", {
		description: "Sandbox for the model's shell and file tools: on | off | net on | net off, for this session (add \"default\" for new sessions too)",
		getArgumentCompletions: (p) => ["on", "off", "net on", "net off", "on default", "off default"].filter((x) => x.startsWith(p)).map((x) => ({ value: x, label: x })),
		handler: async (args, ctx) => {
			const { a, keep, scope } = toggle(args);
			if (a === "on" || a === "off") {
				S.sandbox = a === "on";
				S.sandboxExplicit = S.sandbox;
				if (keep) save({ sandbox: S.sandbox });
			} else if (a === "net on" || a === "net off") {
				S.sandboxNetwork = a === "net on";
				if (keep) save({ sandboxNetwork: S.sandboxNetwork });
				if (S.sandboxNetwork) ctx.ui.notify("Network on in the sandbox. It shares this machine's loopback, so local services (the unlinkable proxy, a browser's debugging port, dev servers) are reachable from the model's shell.", "warning");
			}
			status(ctx);
			ctx.ui.notify(
				[
					`Sandbox: ${sandboxState()}${a ? `, for ${scope}` : ""}.`,
					"In it, the model's shell sees the system read-only, this project read-write, and none of your home except toolchains and package caches; no SSH or GPG agent, no Docker socket, no secret environment variables.",
					"File tools may read and write only inside the project. Your own ! commands are not sandboxed.",
				].join("\n"),
				"info",
			);
		},
	});

	pi.registerCommand("fund", {
		description: `Pay privately with blind vouchers: /fund <dollars> <${METHODS.join("|")}> | status | redeem`,
		getArgumentCompletions: (p) => ["status", "redeem", ...METHODS.map((m) => `20 ${m}`)].filter((x) => x.startsWith(p)).map((x) => ({ value: x, label: x })),
		handler: async (args, ctx) => {
			latestCtx = ctx;
			uiCtx = ctx.hasUI ? ctx : uiCtx;
			const parts = args.trim().split(/\s+/).filter(Boolean);
			try {
				if (!parts.length || parts[0] === "status") return ctx.ui.notify(funding.status(), "info");
				if (parts[0] === "redeem") return ctx.ui.notify(await funding.redeemNow(), "info");
				const amount = Number(parts[0]);
				const method = (parts[1] ?? "").toLowerCase();
				if (!Number.isFinite(amount) || !(amount > 0) || !METHODS.includes(method)) {
					return ctx.ui.notify(`Usage: /fund <dollars> <${METHODS.join("|")}>, e.g. /fund 20 xmr. Card payments: ${ORIGIN}/account.`, "warning");
				}
				const text = await funding.buy(amount, method);
				if (ctx.mode === "tui") await ctx.ui.editor("Pay here (read only)", text);
				else ctx.ui.notify(text, "info");
			} catch (e) {
				ctx.ui.notify(`Funding: ${e.message}`, "error");
			}
		},
	});

	pi.registerCommand("privacy", {
		description: "What the provider sees (route, encryption, privacy screen, sandbox, Tor); on | off toggles the privacy screen (add \"default\" for new sessions too)",
		getArgumentCompletions: (p) => ["on", "off", "on default", "off default", "share-context on", "share-context off", "share-context on default", "share-context off default"].filter((x) => x.startsWith(p)).map((x) => ({ value: x, label: x })),
		handler: async (args, ctx) => {
			const { a, keep, scope } = toggle(args);
			if (a === "on" || a === "off") {
				S.firewall = a === "on";
				edge.required = S.firewall;
				if (!S.firewall) edge.redact = undefined;
				if (keep) save({ privacyScreen: S.firewall });
				if (S.firewall) firewall(ctx);
				status(ctx);
				ctx.ui.notify(`Privacy screen ${S.firewall ? "on" : "OFF: secrets, paths and identity go to the provider as they are"} for ${scope}.`, S.firewall ? "info" : "warning");
				return;
			}
			if (a === "share-context on" || a === "share-context off") {
				S.shareContext = a.endsWith("on");
				if (keep) save({ shareContext: S.shareContext });
			}
			const f = firewall(ctx);
			const hidden = [...f.hidden.entries()].map(([k, v]) => `  ${k}: ${v}`).join("\n") || "  nothing yet";
			let context;
			try {
				const o = ctx.getSystemPromptOptions();
				const root = git(ctx.cwd, "rev-parse", "--show-toplevel") || ctx.cwd;
				const files = (o.contextFiles ?? []).map((c) => c.path);
				const skills = (o.skills ?? []).map((s) => s.filePath);
				const mark = (p) => (!S.shareContext && personal(p, root) ? `${p} (kept home)` : p);
				context = files.length || skills.length ? ["Loaded context (paths shown real here):", ...files.map((p) => `  context: ${mark(p)}`), ...skills.map((p) => `  skill: ${mark(p)}`)].join("\n") : "No context files or skills are loaded.";
			} catch {
				context = "Couldn't list the context files and skills; /wire shows what was sent.";
			}
			ctx.ui.notify(
				[
					`Route: ${privacyLabel(ctx.model)}${String(ctx.model?.baseUrl ?? "").startsWith(TEE_BASE) && teeLine() ? ` · ${teeLine()}` : ""}`,
					`Privacy screen: ${S.firewall ? "on (/privacy off to send secrets as they are)" : "OFF (/privacy on to turn it back on)"}. The provider sees this project and your home folder under stand-in names (obscured/project, obscured/home).`,
					`Known secret values: ${f.known.length} (from the environment and .env files)`,
					`Hidden so far:\n${hidden}`,
					`Tor: ${S.tor ? `on (${S.torProxy})` : "off"} · ${sandboxState()}`,
					`Personal context: ${S.shareContext ? "sent (/privacy share-context off to keep it home)" : "kept home (/privacy share-context on to send it)"}`,
					context,
					"/wire shows the last request exactly as sent.",
				].join("\n"),
				"info",
			);
		},
	});
}
