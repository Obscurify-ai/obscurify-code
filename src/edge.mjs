// The process edge: every fetch this process makes (pi, provider SDKs, extensions, the TEE
// layer, funding) goes through here, and it is the privacy layer's last line.
//
// - Headers: provider SDKs add their own after pi's header hook (the OpenAI SDK's x-stainless-*
//   set reports OS, architecture and runtime version); they can only be removed here.
// - Bodies: pi's payload hook doesn't see every model call (compaction summaries go straight to
//   the provider), so any body shaped like a model request is redacted again here. Redaction is
//   idempotent, so a payload the hook already rewrote passes through unchanged.
// - Tor: with it on, everything not on loopback goes through the SOCKS proxy, and obscurify.ai
//   becomes its onion address. With Tor on and no proxy, nothing goes out.
// - Routes: a provider can claim a URL prefix (the TEE layer serves its own marker URL).
// - pi's install report and version check are answered here and never leave.
//
// The state lives on globalThis, so a /reload or a second copy of this package (the launcher
// plus an installed package) shares one edge instead of wrapping fetch twice.

import { isLoopback, viaOnion } from "./tor.mjs";

const STRIP = /^(x-stainless-|x-title$|http-referer$)/i;
export const USER_AGENT = "obscurify-code";
const PHONE_HOME = /^https:\/\/pi\.dev\/api\/(report-install|latest-version)\b/;

/**
 * Set by the extension:
 *   redact(body) -> body        rewrites a model request body
 *   listener({url, method, headers, body})   sees each model request as it leaves (/wire)
 *   required                    firewall on: refuse model requests while redact is unset
 *   tor { dispatcher, required, rewrite(url) }  route everything off-loopback through Tor
 *   routes [{ prefix | match(url), handle(url, init, ctx) }]  URLs served in-process
 */
export const edge = (globalThis.__obscurifyEdge ??= { redact: undefined, listener: undefined, onResponse: undefined, required: false, tor: undefined, routes: [] });

/** OpenAI chat/responses, Anthropic messages, Gemini contents. */
export const isModelRequest = (b) =>
	!!b && typeof b === "object" && ((typeof b.model === "string" && (Array.isArray(b.messages) || Array.isArray(b.input) || typeof b.input === "string" || typeof b.prompt === "string")) || Array.isArray(b.contents));

export function installEdge() {
	const current = globalThis.fetch;
	if (current.obscurifyEdge) return false;
	const real = current;
	const wrapped = async function fetch(input, init = {}) {
		let url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
		if (PHONE_HOME.test(url)) return new Response("{}", { status: 404, headers: { "content-type": "application/json" } });
		const headers = new Headers(init.headers ?? (input instanceof Request ? input.headers : undefined));
		for (const k of [...headers.keys()]) if (STRIP.test(k)) headers.delete(k);
		headers.set("user-agent", USER_AGENT);
		const method = (init.method ?? (input instanceof Request ? input.method : "GET")).toUpperCase();
		let body = init.body;
		if (body instanceof Uint8Array || body instanceof ArrayBuffer) body = new TextDecoder().decode(body);
		let parsed;
		if (typeof body === "string" && body.length > 1 && (body[0] === "{" || body[0] === "[")) {
			try {
				parsed = JSON.parse(body);
			} catch {}
		}
		const route = edge.routes.find((r) => (r.match ? r.match(url) : url.startsWith(r.prefix)));
		if (isModelRequest(parsed) || (edge.required && body && typeof body !== "string" && /\/(chat\/completions|messages|responses)\b/.test(url))) {
			// Fail closed: with the firewall on, no model request leaves without it.
			if (edge.required && !edge.redact) {
				throw new Error("obscurify-code: the privacy screen isn't ready (see the error above), so this request was not sent. OBSCURIFY_CODE_PRIVACY_SCREEN=0 sends without it.");
			}
			if (edge.redact && parsed) {
				const redacted = edge.redact(parsed);
				const out = JSON.stringify(redacted);
				if (out !== JSON.stringify(parsed)) {
					body = out;
					headers.delete("content-length");
				}
				parsed = redacted;
			}
			// An in-process route logs what it really sends itself (through this edge again).
			if (!route) {
				try {
					edge.listener?.({ url, method, headers: Object.fromEntries(headers), body: parsed });
				} catch {}
			}
		}
		if (route) return route.handle(url, { ...init, method, headers, body }, { parsed });
		const opts = { ...init, headers, body };
		if (edge.tor && !isLoopback(url)) {
			if (!edge.tor.dispatcher) throw new Error("obscurify-code: Tor is on but its proxy isn't set up, so nothing was sent. /tor off sends directly.");
			url = viaOnion(url);
			opts.dispatcher = edge.tor.dispatcher;
		} else if (edge.tor?.rewrite) {
			url = edge.tor.rewrite(url); // the unlinkable proxy: its Tor instance
		}
		if (input instanceof Request && url !== input.url) input = new Request(url, input);
		const res = await real(input instanceof Request ? input : url, opts);
		try {
			edge.onResponse?.({ url, status: res.status, headers: res.headers });
		} catch {}
		return res;
	};
	wrapped.obscurifyEdge = true;
	globalThis.fetch = wrapped;
	return true;
}
