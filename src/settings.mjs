// obscurify-code's own switches, kept next to pi's settings (in the agent directory) so they
// survive restarts: /tor, /sandbox and /privacy change them. Environment variables win for one run.

import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { getAgentDir } from "@earendil-works/pi-coding-agent";

/** pi's agent directory: ~/.obscurify-code/agent under the launcher, ~/.pi/agent as a pi package. */
export const agentDir = () => getAgentDir();
export const ownDir = () => join(agentDir(), "obscurify-code");

const DEFAULTS = {
	tor: false,
	torProxy: "socks5://127.0.0.1:9050",
	sandbox: true,
	// Off: with network the jail shares this machine's loopback, so local services (the unlinkable
	// proxy, a browser's debugging port, dev servers) would be reachable from the model's shell.
	sandboxNetwork: false,
	// Skills and context files that describe you rather than the project (~/.agents/skills, your
	// pi skills and AGENTS.md, AGENTS.md files above the project) stay home unless this is on.
	shareContext: false,
	// Secrets, paths and identity swapped for stand-ins before a request leaves (/privacy on|off).
	privacyScreen: true,
};

const file = () => join(ownDir(), "settings.json");
const bool = (v) => (v === undefined || v === "" ? undefined : !/^(0|off|false|no)$/i.test(v));

export function load() {
	let saved = {};
	let unreadable;
	try {
		const parsed = JSON.parse(readFileSync(file(), "utf8"));
		if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) saved = parsed;
		else unreadable = `${file()}: expected a JSON object`;
	} catch (e) {
		if (e.code !== "ENOENT") unreadable = `${file()}: ${e.message}`;
	}
	const s = { ...DEFAULTS, ...saved, unreadable };
	const env = process.env;
	s.tor = bool(env.OBSCURIFY_TOR) ?? s.tor;
	s.torProxy = env.OBSCURIFY_TOR_PROXY ?? s.torProxy;
	// Asked for in so many words (env or saved): then no bwrap means no bash, not an open shell.
	s.sandboxExplicit = bool(env.OBSCURIFY_SANDBOX) === true || saved.sandbox === true;
	s.sandbox = bool(env.OBSCURIFY_SANDBOX) ?? s.sandbox;
	s.sandboxNetwork = bool(env.OBSCURIFY_SANDBOX_NETWORK) ?? s.sandboxNetwork;
	s.shareContext = bool(env.OBSCURIFY_SHARE_CONTEXT) ?? s.shareContext;
	s.firewall = bool(env.OBSCURIFY_CODE_PRIVACY_SCREEN) ?? bool(env.OBSCURIFY_CODE_FIREWALL) ?? s.privacyScreen !== false; // the privacy screen (old name: firewall)
	return s;
}

/** Saves the given keys (only those; env overrides are never written back). */
export function save(patch) {
	let saved = {};
	try {
		saved = JSON.parse(readFileSync(file(), "utf8"));
	} catch {}
	if (!existsSync(ownDir())) mkdirSync(ownDir(), { recursive: true, mode: 0o700 });
	writeFileSync(file(), `${JSON.stringify({ ...saved, ...patch }, null, 2)}\n`, { mode: 0o600 });
}
