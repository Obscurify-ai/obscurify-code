// The repo firewall: what the model provider sees instead of your machine.
//
// Every outgoing request is rewritten at the last moment (the final payload, after every other
// extension has run): the project directory becomes /workspace, your home /home/user, your user
// name, host name, git name and email generic, and secrets become OBSC_SECRET_<id> placeholders.
// Tool calls coming back are rewritten the other way before they run, so an edit that quotes a
// placeholder writes the real secret to disk and `cd /workspace` lands in the real directory.
//
// Nothing on disk changes: sessions keep the real text, and the same text always maps to the same
// placeholder within a session, so earlier context is never rewritten differently (that would
// break the provider's prompt cache). Placeholders are keyed per session, so one secret looks
// different in two sessions and can't be used to link them.

import { createHmac } from "node:crypto";

export const WORKSPACE = "/workspace";
export const FAKE_HOME = "/home/user";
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

// NAME=value, NAME: value, "name": "value" where NAME looks secret. Group 2 is the value.
const ASSIGNMENT = /\b([A-Za-z0-9_.-]*(?:secret|token|passw(?:or)?d|passwd|api_?key|apikey|private_?key|access_?key|credential|mnemonic|seed_?phrase)[A-Za-z0-9_.-]*)["']?\s*[:=]\s*["']?([^\s"'`,;#}]{8,})/gi;

// Payload fields that are opaque to us: ids, signatures, encrypted reasoning, base64 data.
// Rewriting them corrupts the request.
const OPAQUE_KEYS = new Set([
	"id", "tool_call_id", "call_id", "tool_use_id", "signature", "thinkingSignature", "thought_signature",
	"thoughtSignature", "encrypted_content", "redacted_thinking", "data", "model", "role", "type",
	"prompt_cache_key", "previous_response_id", "cache_control",
]);

const escapeRegex = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

/** Looks random enough to be a credential rather than a word or a setting. */
export function looksSecret(value, named) {
	if (value.length < 8 || /OBSC_SECRET_[0-9a-f]{12}/.test(value)) return false;
	if (/^(true|false|null|none|yes|no|on|off|localhost|production|development|staging|test)$/i.test(value)) return false;
	if (/^\d+$/.test(value) && value.length < 12) return false; // ports, ids, timeouts
	if (/^[./~]/.test(value)) return false; // a path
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
	constructor({ key, cwd, home, user, host, git = {}, remotes = [], secrets = [] }) {
		this.key = key;
		this.cwd = cwd.length > 1 ? cwd.replace(/\/+$/, "") : "";
		this.home = home.length > 1 ? home.replace(/\/+$/, "") : "";
		/** placeholder -> real, for rehydrating tool calls */
		this.back = new Map();
		/** what was hidden, by kind, for /privacy (counts only, never values) */
		this.hidden = new Map();
		this.known = [...new Set(secrets)].filter((s) => s.length >= 8).sort((a, b) => b.length - a.length);
		for (const s of this.known) this.placeholder(s);
		// One-way swaps: identity that tools never need back.
		this.swaps = [];
		for (const r of remotes) if (r && r.length > 6) this.swaps.push([r, this.placeholder(r), "git remote"]);
		if (git.email && git.email.includes("@")) this.swaps.push([git.email, "user@example.invalid", "git email"]);
		if (git.name && git.name.length >= 3) this.swaps.push([git.name, "User", "git name"]);
		this.wordSwaps = [];
		if (host && host.length >= 3 && host !== "localhost") this.wordSwaps.push([host, "host", "host name"]);
		if (user && user.length >= 3 && user !== "user") this.wordSwaps.push([user, "user", "user name"]);
		this.wordSwaps = this.wordSwaps.map(([r, f, k]) => [new RegExp(`(?<![A-Za-z0-9_])${escapeRegex(r)}(?![A-Za-z0-9_])`, "g"), f, k]);
	}

	placeholder(secret) {
		const id = createHmac("sha256", this.key).update(secret).digest("hex").slice(0, 12);
		const fake = PREFIX + id;
		this.back.set(fake, secret);
		return fake;
	}

	count(kind) {
		this.hidden.set(kind, (this.hidden.get(kind) ?? 0) + 1);
	}

	/** Rewrites one string as the provider should see it. */
	redact(text) {
		if (typeof text !== "string" || text.length < 3) return text;
		let out = text;
		for (const s of this.known) {
			if (out.includes(s)) {
				out = out.split(s).join(this.placeholder(s));
				this.count("secret");
			}
		}
		for (const pattern of TOKEN_PATTERNS) {
			out = out.replace(pattern, (m) => {
				this.count("secret");
				return this.placeholder(m);
			});
		}
		out = out.replace(ASSIGNMENT, (m, name, value) => {
			if (!looksSecret(value, true)) return m;
			this.count("secret");
			return m.slice(0, m.length - value.length) + this.placeholder(value);
		});
		for (const [real, fake, kind] of this.swaps) {
			if (out.includes(real)) {
				out = out.split(real).join(fake);
				this.count(kind);
			}
		}
		if (this.cwd && out.includes(this.cwd)) {
			out = out.split(this.cwd).join(WORKSPACE);
			this.count("project path");
		}
		if (this.home && out.includes(this.home)) {
			out = out.split(this.home).join(FAKE_HOME);
			this.count("home path");
		}
		for (const [re, fake, kind] of this.wordSwaps) {
			out = out.replace(re, () => {
				this.count(kind);
				return fake;
			});
		}
		return out;
	}

	/** Rewrites a provider payload (any provider's shape): every string except opaque fields. */
	redactPayload(value) {
		return this.walk(value, (s) => this.redactString(s));
	}

	redactString(s) {
		if (s.startsWith("data:")) return s; // inline images
		// Tool-call arguments travel as JSON text; rewrite the values, not the escaping.
		if ((s.startsWith("{") || s.startsWith("[")) && s.length > 1) {
			try {
				const parsed = JSON.parse(s);
				const redacted = this.redactPayload(parsed);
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
		const boundary = "(?=$|[/\\s\"'`:;,)\\]}])";
		if (this.cwd) out = out.replace(new RegExp(escapeRegex(WORKSPACE) + boundary, "g"), this.cwd);
		if (this.home) out = out.replace(new RegExp(escapeRegex(FAKE_HOME) + boundary, "g"), this.home);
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

	walk(value, fn, key) {
		if (typeof value === "string") return key !== undefined && OPAQUE_KEYS.has(key) ? value : fn(value);
		if (Array.isArray(value)) return value.map((v) => this.walk(v, fn));
		if (value && typeof value === "object") {
			const out = {};
			for (const [k, v] of Object.entries(value)) out[k] = OPAQUE_KEYS.has(k) && typeof v === "string" ? v : this.walk(v, fn, k);
			return out;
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
			const value = m[2].trim().replace(/^(['"])(.*)\1$/, "$2");
			if (looksSecret(value, SECRET_NAME.test(m[1]))) out.push(value);
		}
	}
	return out;
}
