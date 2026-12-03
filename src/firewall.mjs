// The privacy screen: what the model provider sees instead of your machine.
//
// Every outgoing request is rewritten at the last moment (the final payload, after every other
// extension has run): the project directory becomes /obscured/project, your home /obscured/home,
// your user name, host name, git name and email obscured-*, and secrets become OBSC_SECRET_<id>
// placeholders. Tool calls coming back are rewritten the other way before they run, so an edit
// that quotes a placeholder writes the real secret to disk and `cd /obscured/project` lands in
// the real directory. Every stand-in is text that doesn't occur in ordinary code (a plain
// /workspace would, in any Dockerfile), so the way back never rewrites something that was
// really there, and every swap is reversible, so a file the model writes gets your real git
// author, not the stand-in.
//
// Nothing on disk changes: sessions keep the real text, and the same text always maps to the same
// placeholder within a session, so earlier context is never rewritten differently (that would
// break the provider's prompt cache). Placeholders are keyed per session, so one secret looks
// different in two sessions and can't be used to link them.

import { createHmac } from "node:crypto";

export const WORKSPACE = "/obscured/project";
export const FAKE_HOME = "/obscured/home";
const FAKE = { user: "obscured-user", host: "obscured-host", name: "Obscured User", email: "obscured-user@example.invalid" };
// User names and host names that say nothing about anyone; swapping them would rewrite ordinary words in code.
const GENERIC_USERS = new Set(["root", "user", "node", "runner", "admin", "ubuntu", "app", "dev", "build", "ci", "vagrant", "docker", "nobody", "pi", "main", "test", "max", "mark", "code", "git", "web", "ops", "mac", "bin", "sys", "www", "guest", "default", "owner", "local", "home", "work", "server", "client"]);
const GENERIC_HOSTS = new Set(["localhost", "host", "server", "desktop", "laptop", "workstation", "work", "home", "main", "dev", "box", "node", "linux", "arch", "ubuntu", "debian", "fedora", "mac", "macbook", "darwin", "client", "app", "api", "web", "db", "test", "prod", "stage", "staging", "local", "default", "machine", "computer", "pc"]);
const PREFIX = "OBSC_SECRET_";
const PLACEHOLDER = /OBSC_SECRET_[0-9a-f]{12}/g;

// Values whose key names say they are secret (.env files, env vars, config assignments).
const SECRET_NAME = /(secret|token|passw(or)?d|passwd|api_?key|apikey|private_?key|access_?key|auth|credential|seed|mnemonic|cookie|session_?key|dsn|database_url|webhook)/i;

// Formats that are secret wherever they appear.
const TOKEN_PATTERNS = [
	/-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g,
	/\bsk-(?:ant-|proj-|obs1_)?[A-Za-z0-9_-]{20,}/g,
	/\b(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{16,}/g,
	/\bwhsec_[A-Za-z0-9]{20,}/g,
	/\bgh[pousr]_[A-Za-z0-9]{30,}/g,
	/\bgithub_pat_[A-Za-z0-9_]{40,}/g,
	/\bglpat-[A-Za-z0-9_-]{20,}/g,
	/\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
	/\bxox[abprs]-[A-Za-z0-9-]{10,}/g,
	/\bAIza[0-9A-Za-z_-]{35}\b/g,
	/\bnpm_[A-Za-z0-9]{36}\b/g,
	/\bhf_[A-Za-z0-9]{30,}\b/g,
	/\bobv1\.[A-Za-z0-9._-]{20,}/g, // Obscurify blind vouchers are bearer money
	/\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/g, // JWT
	/(?<=:\/\/[^\s:/@]{1,64}:)[^\s@/]{6,}(?=@)/g, // password in a URL
];
const BEARER_HEADER = /(?<=\bAuthorization\s*:\s*Bearer\s+)[A-Za-z0-9._~+/=-]{16,}/gi;

// A secret-looking name given a literal value: either quoted (`password: "..."`, `"api_key":
// "..."`) or a whole `NAME=value` / `name: value` line as in .env and YAML files. Expressions
// (`token = getAccessToken(code)`) are code, not values, and are left alone.
const SECRET_WORD = "(?:secret|token|passw(?:or)?d|passwd|api_?key|apikey|private_?key|access_?key|auth(?:orization)?|cookie|session_?key|dsn|database_?url|webhook|credential|mnemonic|seed_?phrase)";
const HAS_SECRET_WORD = new RegExp(SECRET_WORD, "i");
const QUOTED = new RegExp(`(?<![A-Za-z0-9_.-])[A-Za-z0-9_.-]{0,96}${SECRET_WORD}[A-Za-z0-9_.-]{0,96}["']?\\s*[:=]\\s*(["'\`])([^"'\`\\s]{8,})\\1`, "gi");
const MNEMONIC = new RegExp(`(?<![A-Za-z0-9_.-])[A-Za-z0-9_.-]{0,96}(?:mnemonic|seed_?phrase)[A-Za-z0-9_.-]{0,96}["']?\\s*[:=]\\s*(["'\`])([a-z]{2,}(?:\\s+[a-z]{2,}){5,})\\1`, "gi");
const LINE = new RegExp(`^(\\s*(?:export\\s+)?[A-Za-z0-9_.-]{0,96}${SECRET_WORD}[A-Za-z0-9_.-]{0,96}\\s*[:=]\\s*)([^\\s"'\`]{8,})(?:[ \\t]+#.*)?[ \\t]*$`, "gim");

// Payload fields that are opaque to us: ids, signatures, encrypted reasoning, base64 data.
// Rewriting them corrupts the request.
const OPAQUE_KEYS = new Set([
	"id", "tool_call_id", "call_id", "tool_use_id", "signature", "thinkingSignature", "thought_signature",
	"thoughtSignature", "encrypted_content", "redacted_thinking", "data", "model", "role", "type",
	"prompt_cache_key", "previous_response_id", "cache_control",
]);

const deep = (v, fn) =>
	typeof v === "string" ? fn(v) : Array.isArray(v) ? v.map((x) => deep(x, fn)) : v && typeof v === "object" ? Object.fromEntries(Object.entries(v).map(([k, x]) => [k, deep(x, fn)])) : v;

const escapeRegex = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

/** Looks random enough to be a credential rather than a word or a setting. */
export function looksSecret(value, named) {
	if (value.length < 8 || /OBSC_SECRET_[0-9a-f]{12}/.test(value)) return false;
	if (/^(true|false|null|none|yes|no|on|off|localhost|production|development|staging|test)$/i.test(value)) return false;
	if (/^\d+$/.test(value) && value.length < 12) return false; // ports, ids, timeouts
	if (/^[./~$]/.test(value)) return false; // a path or a $VAR reference
	if (/[(){}[\]<>]/.test(value)) return false; // code or a template
	// Identifiers, not credentials: snake_case with an underscore, camelCase, CONSTANT_NAMES,
	// plain lowercase words. (A password made of only lowercase letters is missed by the name
	// rule; known values from .env and the environment still catch it when it is in one.)
	if (/^[a-z][a-z0-9]*(?:_[a-z0-9]+)+$/.test(value) || /^[a-z]{2,}(?:[A-Z][a-z]{2,}\d*)+$/.test(value) || /^[A-Z][A-Z_]*$/.test(value) || /^[a-z]+$/.test(value)) return false;
	if (/^https?:\/\/[^@\s]*$/.test(value)) return false; // a URL with no credentials in it
	const classes = [/[a-z]/, /[A-Z]/, /[0-9]/, /[^A-Za-z0-9]/].filter((r) => r.test(value)).length;
	return named ? classes >= 1 : value.length >= 16 && classes >= 3;
}

export class Firewall {
	/**
	 * @param {object} o
	 * @param {string} o.key per-session secret for placeholder ids
	 * @param {string} o.cwd @param {string} o.home @param {string} o.user @param {string} o.host
	 * @param {{name?: string, email?: string}} [o.git] @param {string[]} [o.remotes]
	 * @param {string[]} [o.secrets] known secret values (env vars, .env files)
	 */
	constructor({ key, cwd, home, user, host, git = {}, remotes = [], secrets = [], initialBack = [], onBack } = {}) {
		this.key = key;
		this.cwd = cwd.length > 1 ? cwd.replace(/\/+$/, "") : "";
		this.home = home.length > 1 ? home.replace(/\/+$/, "") : "";
		/** placeholder -> real, for rehydrating tool calls */
		this.back = new Map(initialBack);
		/** what was hidden, by kind, for /privacy (counts only, never values) */
		this.hidden = new Map();
		this.seen = new Map();
		this.known = [...new Set(secrets)].filter((s) => s.length >= 8).sort((a, b) => b.length - a.length);
		for (const s of this.known) this.placeholder(s);
		// Identity swaps, all reversible (see rehydrate).
		this.remoteSwaps = [];
		for (const r of remotes) if (r && r.length > 6) this.remoteSwaps.push([r, this.placeholder(r), "git remote"]);
		this.swaps = [];
		if (git.email && git.email.includes("@")) this.swaps.push([git.email, FAKE.email, "git email"]);
		if (git.name && git.name.length >= 3) this.swaps.push([git.name, FAKE.name, "git name"]);
		this.wordSwaps = [];
		if (host && host.length >= 3 && !GENERIC_HOSTS.has(host.toLowerCase())) this.wordSwaps.push([host, FAKE.host, "host name"]);
		if (user && user.length >= 3 && !GENERIC_USERS.has(user.toLowerCase())) this.wordSwaps.push([user, FAKE.user, "user name"]);
		/** stand-in -> real, longest first */
		this.reverse = [...this.swaps, ...this.wordSwaps].map(([r, f]) => [f, r]).sort((a, b) => b[0].length - a[0].length);
		this.wordSwaps = this.wordSwaps.map(([r, f, k]) => [new RegExp(`(?<![A-Za-z0-9_])${escapeRegex(r)}(?![A-Za-z0-9_])`, "g"), f, k]);
		// Only persist placeholders discovered dynamically during redaction (secrets.json, code tokens, etc.).
		this.onBack = onBack;
		this.redactCache = new Map();
		this.redactCacheChars = 0;
	}

	_cachePut(k, v) {
		if (k.length > 200_000 || this.redactCache.has(k)) return;
		this.redactCache.set(k, v);
		this.redactCacheChars += k.length;
		while (this.redactCache.size > 8192 || this.redactCacheChars > 16_000_000) {
			const oldest = this.redactCache.keys().next().value;
			if (oldest === undefined) break;
			this.redactCache.delete(oldest);
			this.redactCacheChars -= oldest.length;
		}
	}

	placeholder(secret) {
		const id = createHmac("sha256", this.key).update(secret).digest("hex").slice(0, 12);
		const fake = PREFIX + id;
		if (!this.back.has(fake)) {
			this.back.set(fake, secret);
			this.onBack?.(fake, secret);
		}
		return fake;
	}

	count(kind, item, enabled = true) {
		if (!enabled) return;
		let set = this.seen.get(kind);
		if (!set) {
			set = new Set();
			this.seen.set(kind, set);
		}
		set.add(item);
		this.hidden.set(kind, set.size);
	}

	/** Rewrites one string as the provider should see it. */
	redact(text, { count = true } = {}) {
		if (typeof text !== "string" || text.length < 3) return text;
		if (count) {
			const hit = this.redactCache.get(text);
			if (hit !== undefined) return hit;
		}
		let out = text;
		// Replace git remotes before token patterns so a remote with an embedded token doesn't leak the repo URL.
		for (const [real, fake, kind] of this.remoteSwaps) {
			if (out.includes(real)) {
				out = out.split(real).join(fake);
				this.count(kind, real, count);
			}
		}
		for (const s of this.known) {
			if (out.includes(s)) {
				out = out.split(s).join(this.placeholder(s));
				this.count("secret", s, count);
			}
		}
		for (const pattern of TOKEN_PATTERNS) {
			out = out.replace(pattern, (m) => {
				if (m.includes(PREFIX)) return m; // already a placeholder (a second pass)
				this.count("secret", m, count);
				return this.placeholder(m);
			});
		}
		out = out.replace(BEARER_HEADER, (m) => {
			if (m.includes(PREFIX)) return m;
			const classes = [/[a-z]/, /[A-Z]/, /[0-9]/, /[^A-Za-z0-9]/].filter((r) => r.test(m)).length;
			if (!looksSecret(m, true) && classes < 3) return m;
			this.count("secret", m, count);
			return this.placeholder(m);
		});
		if (HAS_SECRET_WORD.test(out)) {
			out = out.replace(QUOTED, (m, quote, value) => {
				if (!looksSecret(value, true)) return m;
				this.count("secret", value, count);
				return m.slice(0, m.length - value.length - 1) + this.placeholder(value) + quote;
			});
			out = out.replace(MNEMONIC, (m, quote, value) => {
				if (value.includes(PREFIX)) return m;
				this.count("secret", value, count);
				return m.slice(0, m.length - value.length - 1) + this.placeholder(value) + quote;
			});
			out = out.replace(LINE, (m, head, value) => {
				if (!looksSecret(value, true)) return m;
				this.count("secret", value, count);
				return head + this.placeholder(value) + m.slice(head.length + value.length);
			});
		}
		for (const [real, fake, kind] of this.swaps) {
			if (out.includes(real)) {
				out = out.split(real).join(fake);
				this.count(kind, real, count);
			}
		}
		if (this.cwd && out.includes(this.cwd)) {
			out = out.split(this.cwd).join(WORKSPACE);
			this.count("project path", this.cwd, count);
		}
		if (this.home && out.includes(this.home)) {
			out = out.split(this.home).join(FAKE_HOME);
			this.count("home path", this.home, count);
		}
		for (const [re, fake, kind] of this.wordSwaps) {
			out = out.replace(re, (m) => {
				this.count(kind, m, count);
				return fake;
			});
		}
		if (count) {
			this._cachePut(text, out);
			if (out !== text) this._cachePut(out, out);
		}
		return out;
	}

	/** Rewrites a provider payload (any provider's shape): every string except opaque fields. */
	redactPayload(value) {
		return this.walk(value, (s, key) => this.redactString(s, key));
	}

	redactString(s, key) {
		if (s.startsWith("data:")) return s; // inline images
		// OpenAI-style tool-call arguments are JSON text: rewrite the values, keep it valid JSON.
		// Any other text (a JSON file the model read, say) is redacted as text, so key names
		// still count and the layout the model sees is the file's own.
		if (key === "arguments" && s.startsWith("{")) {
			try {
				const parsed = JSON.parse(s);
				const redacted = deep(parsed, (v) => this.redact(v)); // every value: tool args have no opaque fields
				const out = JSON.stringify(redacted);
				return out === JSON.stringify(parsed) ? s : out;
			} catch {}
		}
		return this.redact(s);
	}

	/** The way back: placeholders and fake paths in a tool call become real again. */
	rehydrate(text) {
		if (typeof text !== "string") return text;
		let out = text.replace(PLACEHOLDER, (m) => this.back.get(m) ?? m);
		if (this.cwd) out = out.split(WORKSPACE).join(this.cwd);
		if (this.home) out = out.split(FAKE_HOME).join(this.home);
		for (const [fake, real] of this.reverse) out = out.split(fake).join(real);
		return out;
	}

	/**
	 * For the user, not for tools: stand-in paths and identity back to the real ones, secrets left as
	 * placeholders. Used on the model's finished replies, so the session file, front ends and other
	 * extensions (memory, search) see real paths. redact(reveal(x)) === x for model text, so the
	 * next request carries exactly what the model wrote (the prompt cache holds).
	 */
	reveal(text) {
		if (typeof text !== "string" || !/obscured/i.test(text)) return text;
		let out = text;
		if (this.cwd) out = out.split(WORKSPACE).join(this.cwd);
		if (this.home) out = out.split(FAKE_HOME).join(this.home);
		for (const [fake, real] of this.reverse) {
			// Whole words only, as redact() matches them: "obscured-users" stays as it is.
			out = out.replace(new RegExp(`(?<![A-Za-z0-9_])${escapeRegex(fake)}(?![A-Za-z0-9_])`, "g"), real);
		}
		return out;
	}

	/** Rehydrates a tool call's input object in place (pi runs the mutated input). */
	rehydrateInput(input) {
		for (const k of Object.keys(input ?? {})) {
			const v = input[k];
			if (typeof v === "string") input[k] = this.rehydrate(v);
			else if (v && typeof v === "object") this.rehydrateInput(v);
		}
		return input;
	}

	walk(value, fn, key, inToolInput = false) {
		if (typeof value === "string") return !inToolInput && key !== undefined && OPAQUE_KEYS.has(key) ? value : fn(value, key);
		if (Array.isArray(value)) {
			let changed = false;
			const out = value.map((v) => {
				const next = this.walk(v, fn, inToolInput ? key : undefined, inToolInput);
				if (next !== v) changed = true;
				return next;
			});
			return changed ? out : value;
		}
		if (value && typeof value === "object") {
			let changed = false;
			const out = {};
			const isAnthropicToolUse = value.type === "tool_use";
			const isGeminiFnCall = key === "functionCall";
			for (const [k, v] of Object.entries(value)) {
				const nextInTool = inToolInput || (isAnthropicToolUse && k === "input") || (isGeminiFnCall && k === "args");
				const next = !nextInTool && OPAQUE_KEYS.has(k) && typeof v === "string" ? v : this.walk(v, fn, k, nextInTool);
				if (next !== v) changed = true;
				out[k] = next;
			}
			return changed ? out : value;
		}
		return value;
	}
}

/** Secret values from the environment and from .env files in the project. */
export function knownSecrets(env, envFiles) {
	const out = [];
	for (const [name, value] of Object.entries(env)) {
		if (value && SECRET_NAME.test(name) && looksSecret(value, true)) out.push(value);
	}
	for (const text of envFiles) {
		for (const line of text.split(/\r?\n/)) {
			const m = line.match(/^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_.]*)\s*=\s*(.*)$/);
			if (!m) continue;
			const rawVal = m[2].trim();
			const quoted = rawVal.match(/^(["'])((?:\\.|(?!\1).)*)\1(?:\s+#.*)?$/);
			const value = quoted ? quoted[2] : rawVal.replace(/\s+#.*$/, "").trim();
			if (looksSecret(value, SECRET_NAME.test(m[1]))) out.push(value);
		}
	}
	return out;
}
