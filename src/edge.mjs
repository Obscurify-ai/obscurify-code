// The process edge: every fetch this process makes (pi, provider SDKs, extensions) goes through
// here, and it is the firewall's last line.
//
// - Headers: provider SDKs add their own after pi's header hook has run (the OpenAI SDK's
//   x-stainless-* set reports OS, architecture and runtime version); they can only go here.
// - Bodies: pi's payload hook doesn't see every model call (compaction summaries go straight to
//   the provider), so any request body shaped like a model request is redacted again here.
//   Redaction is idempotent, so a payload the hook already rewrote passes through unchanged.

const STRIP = /^(x-stainless-|x-title$|http-referer$)/i;
export const USER_AGENT = "obscurify-code";

/**
 * Set by the extension:
 *   redact(body) -> body      rewrites a model request body
 *   listener({url, method, headers, body})  sees each model request as it really leaves (/wire)
 */
export const edge = { redact: undefined, listener: undefined };

/** OpenAI chat/responses, Anthropic messages, Gemini contents. */
export const isModelRequest = (b) =>
	!!b && typeof b === "object" && ((typeof b.model === "string" && (Array.isArray(b.messages) || Array.isArray(b.input) || typeof b.input === "string" || typeof b.prompt === "string")) || Array.isArray(b.contents));

export function installEdge() {
	const real = globalThis.fetch;
	if (real.obscurifyEdge) return;
	const wrapped = function fetch(input, init = {}) {
		const headers = new Headers(init.headers ?? (input instanceof Request ? input.headers : undefined));
		for (const k of [...headers.keys()]) if (STRIP.test(k)) headers.delete(k);
		headers.set("user-agent", USER_AGENT);
		const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
		const method = (init.method ?? (input instanceof Request ? input.method : "GET")).toUpperCase();
		let body = init.body;
		let parsed;
		if (typeof body === "string" && body.length > 1 && (body[0] === "{" || body[0] === "[")) {
			try {
				parsed = JSON.parse(body);
			} catch {}
		}
		if (isModelRequest(parsed)) {
			if (edge.redact) {
				const redacted = edge.redact(parsed);
				const out = JSON.stringify(redacted);
				if (out !== JSON.stringify(parsed)) {
					body = out;
					headers.delete("content-length");
				}
				parsed = redacted;
			}
			try {
				edge.listener?.({ url, method, headers: Object.fromEntries(headers), body: parsed });
			} catch {}
		}
		return real(input, { ...init, headers, body });
	};
	wrapped.obscurifyEdge = true;
	globalThis.fetch = wrapped;
}
