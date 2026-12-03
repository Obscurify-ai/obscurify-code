// Encrypted (TEE) mode: the `<tee id>:encrypted` models of the `obscurify` provider. Requests are encrypted on this machine to a
// key that lives inside an Intel TDX enclave, after checking that enclave's attestation, so not
// even Obscurify's server can read the prompt or the reply. Every reply's signed receipt is
// checked afterwards.
//
// pi talks to this provider as to any OpenAI-compatible endpoint: the provider's base URL is a
// marker the process edge hands to this module, which then, for every request,
//   1. turns tools into text (tooltext.mjs: encrypted requests carry only role + content),
//   2. asks the enclave for a fresh attestation bound to a new nonce and verifies it
//      (tee-verify: nonce binding, Intel DCAP, measured gateway code, release approved on Base),
//   3. encrypts every message to the attested key (secp256k1 ECDH, HKDF-SHA256, AES-256-GCM),
//      and refuses to send anything that isn't fully encrypted,
//   4. decrypts the reply stream and hands pi ordinary OpenAI chunks, tool calls included,
//   5. fetches the reply's receipt and verifies it against the bytes sent and received.
// A receipt that fails stops the encrypted route for the rest of the run.
//
// What stays visible to Obscurify: the model name, sizes, timing, token counts and the account
// (encrypted requests need an account key, not an unlinkable session).

import { appendFileSync, readFileSync } from "node:fs";
import init, { E2eeSession, newNonce, verifyAttestation, verifyTeeReply } from "../vendor/tee-verify/tee_verify.js";
import { ALREADY_SEALED } from "./edge.mjs";
import { unencrypted } from "./providers.mjs";
import { ToolTextParser, toTextMessages } from "./tooltext.mjs";
import { isLoopback } from "./tor.mjs";

// Tests only: send the translated request in plain text to a scripted model on loopback, with no
// attestation, encryption or receipt, so the tool-text layer can be tested offline. Ignored for
// any address that isn't loopback; the footer says NOT ENCRYPTED while it is set.
const PLAINTEXT_TEST_URL = process.env.OBSCURIFY_TEE_PLAINTEXT_TEST_URL;
export const plaintextTest = !!PLAINTEXT_TEST_URL && isLoopback(PLAINTEXT_TEST_URL);

export const TEE_BASE = "https://tee.obscurify.invalid/v1";
const HEX = /^[0-9a-f]+$/;
const MIN_SEALED_HEX = 2 * (65 + 12 + 16); // sender key, IV, GCM tag
const ALLOWED_SEALED_KEYS = new Set(["model", "messages", "stream", "stream_options", "max_tokens", "reasoning_effort"]);
const allowUncheckedRelease = () => process.env.OBSCURIFY_TEE_ALLOW_UNCHECKED_RELEASE === "1";

let wasm;
const ready = () => (wasm ??= init({ module_or_path: readFileSync(new URL("../vendor/tee-verify/tee_verify_bg.wasm", import.meta.url)) }));

/** Refuses a request that isn't fully encrypted (no silent downgrade to a plain TEE request). */
export function assertSealed(bodyText) {
	if (bodyText.includes("\\")) throw new Error("TEE: the sealed request has an escaped character; refusing to send it.");
	const b = JSON.parse(bodyText);
	if (!b || typeof b !== "object" || Array.isArray(b)) throw new Error("TEE: the sealed request is not a JSON object.");
	for (const k of Object.keys(b)) {
		if (!ALLOWED_SEALED_KEYS.has(k)) throw new Error(`TEE: the sealed request has unexpected field "${k}"; refusing to send it.`);
	}
	if (!Array.isArray(b.messages) || !b.messages.length) throw new Error("TEE: no messages to send.");
	for (const m of b.messages) {
		const keys = Object.keys(m).sort().join(",");
		if (keys !== "content,role") throw new Error(`TEE: a sealed message has fields other than role and content (${keys}); refusing to send it.`);
		if (typeof m.content !== "string" || !HEX.test(m.content) || m.content.length < MIN_SEALED_HEX) {
			throw new Error("TEE: a message's content isn't encrypted; refusing to send it.");
		}
	}
	return b;
}

/** Finds the next SSE blank-line separator (\n\n or \r\n\r\n); returns { end, next } or null. */
function findEventEnd(buf, from = 0) {
	for (let i = from; i + 1 < buf.length; i++) {
		if (buf[i] === 10 && buf[i + 1] === 10) return { end: i + 2, next: i + 2 };
		if (i + 3 < buf.length && buf[i] === 13 && buf[i + 1] === 10 && buf[i + 2] === 13 && buf[i + 3] === 10) {
			return { end: i + 4, next: i + 4 };
		}
	}
	return null;
}

/**
 * @param o.origin () => "https://obscurify.ai"
 * @param o.catalogue Map of model id -> info (for :thinking twins)
 * @param o.onReport ({ kind: "attestation"|"receipt", ok, detail, model }) => void
 */
export function createTeeRoute({ origin, catalogue, onReport, auditFile, receiptBackoffMs = (i) => Math.min(2000 * i, 8000), verifier } = {}) {
	// The release check (approved_release) asks Base through Obscurify's relay, so no Base node sees
	// this machine; OBSCURIFY_TEE_BASE_RPC names a Base node of your own instead.
	const releaseRpc = () => process.env.OBSCURIFY_TEE_BASE_RPC || `${origin()}/tee/release`;
	let stopped; // set when a receipt fails: no more encrypted requests this run
	let callSeq = 0;
	const stats = { attested: 0, receipts: 0, receiptsOk: 0, unchecked: 0, pending: 0, lastRelease: undefined };
	const inflight = new Set();
	const genNonce = () => (verifier?.newNonce ? verifier.newNonce() : newNonce());
	const checkAttest = (text, nonce, pccs, rpc) => (verifier?.verifyAttestation ? verifier.verifyAttestation(text, nonce, pccs, rpc) : verifyAttestation(text, nonce, pccs, rpc));
	const checkReply = (raw, receipt, attText, nonce, pccs, rpc, plain) => (verifier?.verifyTeeReply ? verifier.verifyTeeReply(raw, receipt, attText, nonce, pccs, rpc, plain) : verifyTeeReply(raw, receipt, attText, nonce, pccs, rpc, plain));
	const newSession = () => (verifier?.newE2eeSession ? verifier.newE2eeSession() : new E2eeSession());
	// A local record of each check (no content): what was verified, when, for which receipt.
	const audit = (entry) => {
		if (!auditFile) return;
		try {
			appendFileSync(auditFile, `${JSON.stringify({ at: new Date().toISOString(), ...entry })}\n`, { mode: 0o600 });
		} catch {}
	};

	const isFailedCheck = (c) => c.status !== "pass" && !(c.id === "approved_release" && c.status === "unchecked" && allowUncheckedRelease());

	async function attest(model, auth) {
		const nonce = genNonce();
		const r = await fetch(`${origin()}/v1/tee/attestation?model=${encodeURIComponent(model)}&nonce=${nonce}`, { headers: { authorization: auth }, signal: AbortSignal.timeout(120_000) });
		const text = await r.text();
		if (!r.ok) throw new Error(`TEE attestation for ${model}: HTTP ${r.status} ${text.slice(0, 200)}`);
		const report = await checkAttest(text, nonce, `${origin()}/tee/pccs`, releaseRpc());
		const status = Object.fromEntries(report.checks.map((c) => [c.id, c.status]));
		const failed = report.checks.filter(isFailedCheck);
		if (!report.verified || failed.length || !report.e2ee_public_key) {
			const hint = failed.some((c) => c.id === "approved_release" && c.status === "unchecked") ? " (set OBSCURIFY_TEE_ALLOW_UNCHECKED_RELEASE=1 to allow when release RPC is unreachable)" : "";
			throw new Error(`TEE attestation for ${model} did not verify: ${failed.map((c) => `${c.label ?? c.id}: ${c.detail ?? c.status}`).join("; ") || "no encryption key"}${hint}`);
		}
		stats.attested++;
		stats.lastRelease = status.approved_release;
		audit({ kind: "attestation", model, ok: true, checks: status, tcb: report.tcb_status, compose_hash: report.compose_hash, source_commit: report.source_commit });
		onReport?.({ kind: "attestation", ok: true, model, release: status.approved_release, tcb: report.tcb_status });
		return { text, nonce, key: report.e2ee_public_key, release: status.approved_release };
	}

	async function checkReceipt({ receiptId, model, raw, plain, att, auth }) {
		stats.pending++;
		let pendingDone = false;
		const decPending = () => {
			if (!pendingDone) {
				pendingDone = true;
				stats.pending--;
			}
		};
		try {
			// Fetching can fail for reasons that say nothing about the reply (a Tor circuit, a
			// deploy): retry those, and if the receipt never arrives, count the reply as
			// unchecked. Only a receipt that arrives and fails verification stops encrypted mode.
			let receipt;
			let lastErr = "the receipt never appeared";
			for (let i = 0; i < 20 && !receipt; i++) {
				if (i) {
					const waitMs = receiptBackoffMs(i);
					if (waitMs > 0) await new Promise((ok) => setTimeout(ok, waitMs));
				}
				try {
					const r = await fetch(`${origin()}/v1/tee/receipts/${encodeURIComponent(receiptId)}?model=${encodeURIComponent(model)}`, { headers: { authorization: auth }, signal: AbortSignal.timeout(30_000) });
					if (r.ok) receipt = await r.text();
					else lastErr = `HTTP ${r.status}`;
				} catch (e) {
					lastErr = e.cause?.message ?? e.message;
				}
			}
			if (!receipt) {
				stats.unchecked++;
				audit({ kind: "receipt", model, id: receiptId, ok: null, detail: `not fetched: ${lastErr}` });
				decPending();
				onReport?.({ kind: "receipt", ok: null, model, id: receiptId, detail: lastErr });
				return;
			}
			const rep = await checkReply(raw, receipt, att.text, att.nonce, `${origin()}/tee/pccs`, releaseRpc(), plain);
			const bad = rep.checks.filter(isFailedCheck);
			stats.receipts++;
			if (!rep.verified || bad.length) throw new Error(bad.map((c) => `${c.label ?? c.id}: ${c.detail ?? c.status}`).join("; ") || "not verified");
			stats.receiptsOk++;
			const checks = Object.fromEntries(rep.checks.map((c) => [c.id, c.status]));
			audit({ kind: "receipt", model, id: receiptId, ok: true, checks, upstream_model: rep.upstream_model });
			decPending();
			onReport?.({ kind: "receipt", ok: true, model, id: receiptId, checks });
		} catch (e) {
			stopped = `the receipt for ${receiptId} did not verify (${e.message})`;
			audit({ kind: "receipt", model, id: receiptId, ok: false, detail: e.message });
			decPending();
			onReport?.({ kind: "receipt", ok: false, model, id: receiptId, detail: e.message });
		} finally {
			decPending();
		}
	}

	async function handle(url, init, { parsed }) {
		if (!url.startsWith(`${TEE_BASE}/chat/completions`)) return new Response('{"error":{"message":"not here"}}', { status: 404 });
		if (stopped) throw new Error(`Encrypted mode is stopped for this run: ${stopped}. Restart obscurify-code to try again.`);
		if (!verifier) await ready();
		const auth = init.headers.get("authorization");
		if (!auth || /Bearer\s*$/.test(auth)) throw new Error("Encrypted (TEE) models need your Obscurify API key: /login or set OBSCURIFY_API_KEY.");
		const body = parsed;
		const model = unencrypted(body.model); // listed as "<id>:encrypted" beside the plain one
		const wantStream = body.stream !== false;

		const plainRequest = {
			model,
			messages: toTextMessages(body),
			stream: true,
			stream_options: { include_usage: true },
			...(body.max_tokens || body.max_completion_tokens ? { max_tokens: body.max_tokens ?? body.max_completion_tokens } : {}),
			// The server forwards encrypted bodies untouched, so it can't add this default itself.
			...(body.reasoning_effort ? { reasoning_effort: body.reasoning_effort } : catalogue.has(`${model}:thinking`) ? { reasoning_effort: "none" } : {}),
		};

		let session;
		let att;
		let plain;
		let res;
		let receiptId;
		let handedOff = false;
		try {
			if (plaintextTest) {
				res = await fetch(`${PLAINTEXT_TEST_URL}/chat/completions`, { method: "POST", headers: { authorization: auth, "content-type": "application/json" }, body: JSON.stringify(plainRequest), signal: init.signal });
			} else {
				att = await attest(model, auth);
				session = newSession();
				const sealed = session.encryptRequest(att.key, JSON.stringify(plainRequest));
				const checked = assertSealed(sealed.body);
				audit({ kind: "request", model, sealed: true, messages: checked.messages.length, fields: Object.keys(checked).sort() });
				plain = new TextEncoder().encode(sealed.plain);
				res = await fetch(`${origin()}/v1/chat/completions`, {
					method: "POST",
					headers: { authorization: auth, "content-type": "application/json", "x-client-pub-key": session.publicKey(), "x-model-pub-key": att.key, "x-signing-algo": "ecdsa" },
					body: sealed.body,
					signal: init.signal,
					[ALREADY_SEALED]: true,
				});
			}
			if (!res.ok) {
				return new Response(await res.text(), { status: res.status, headers: { "content-type": res.headers.get("content-type") ?? "application/json" } });
			}
			if (!plaintextTest) {
				const route = res.headers.get("x-obscurify-tee-route");
				receiptId = res.headers.get("x-obscurify-tee-receipt");
				audit({ kind: "reply", model, route, receipt: receiptId });
				if (route !== "e2ee" || !receiptId) {
					throw new Error(`TEE: the reply wasn't end-to-end encrypted (route ${route ?? "none"}, receipt ${receiptId ?? "none"}); stopping.`);
				}
			}

			const decrypt = (bytes) => (session ? session.decryptEvent(bytes) : bytes);
			const parser = new ToolTextParser();
			const enc = new TextEncoder();
			const id = `chatcmpl-tee-${Date.now()}-${++callSeq}`;
			const created = Math.floor(Date.now() / 1000);
			const chunk = (delta, finishReason = null, extra = {}) => `data: ${JSON.stringify({ id, object: "chat.completion.chunk", created, model, choices: [{ index: 0, delta, finish_reason: finishReason }], ...extra })}\n\n`;
			const reader = res.body.getReader();
			const rawParts = [];
			let pending = new Uint8Array(0);
			let usage;
			let finish = "stop";
			let completed = false;

			const pump = async ({ onReasoning, onText }) => {
				const handleEvent = (bytes) => {
					const text = new TextDecoder().decode(bytes).trim();
					if (!text || text.startsWith(":")) return; // keepalive
					const dec = new TextDecoder().decode(decrypt(bytes));
					for (const line of dec.split(/\r?\n/)) {
						if (!line.startsWith("data:")) continue;
						const data = line.slice(5).trim();
						if (data === "[DONE]") continue;
						const ev = JSON.parse(data);
						if (ev.usage) usage = ev.usage;
						const c = ev.choices?.[0];
						if (!c) continue;
						const reasoning = c.delta?.reasoning_content ?? c.delta?.reasoning;
						if (reasoning) onReasoning(reasoning);
						if (c.delta?.content) {
							const shown = parser.push(c.delta.content);
							if (shown) onText(shown);
						}
						if (c.finish_reason) finish = c.finish_reason;
					}
				};

				for (;;) {
					const { value, done } = await reader.read();
					if (done) break;
					rawParts.push(value);
					const joined = new Uint8Array(pending.length + value.length);
					joined.set(pending);
					joined.set(value, pending.length);
					let start = 0;
					let sep;
					while ((sep = findEventEnd(joined, start))) {
						handleEvent(joined.slice(start, sep.end));
						start = sep.next;
					}
					pending = joined.slice(start);
				}
				if (pending.length) handleEvent(pending);
				const { text, calls } = parser.end();
				const formattedCalls = calls.map((c, i) => ({
					index: i,
					id: `call_tee_${Date.now()}_${++callSeq}_${i}`,
					type: "function",
					function: { name: c.name, arguments: JSON.stringify(c.arguments ?? {}) },
				}));
				const finalFinish = calls.length ? "tool_calls" : finish === "tool_calls" ? "stop" : finish;
				completed = true;
				return { text, formattedCalls, finalFinish };
			};

			const finishVerify = () => {
				session?.free();
				session = undefined;
				if (plaintextTest) return;
				if (!completed) {
					audit({ kind: "receipt", model, id: receiptId, ok: null, detail: "stream incomplete or aborted" });
					return;
				}
				const total = rawParts.reduce((n, p) => n + p.length, 0);
				const raw = new Uint8Array(total);
				let o = 0;
				for (const p of rawParts) {
					raw.set(p, o);
					o += p.length;
				}
				const job = checkReceipt({ receiptId, model, raw, plain, att, auth });
				inflight.add(job);
				job.finally(() => inflight.delete(job));
			};

			handedOff = true;
			if (!wantStream) {
				let content = "";
				let reasoning = "";
				try {
					const { text, formattedCalls, finalFinish } = await pump({
						onReasoning: (r) => {
							reasoning += r;
						},
						onText: (t) => {
							content += t;
						},
					});
					if (text) content += text;
					return new Response(
						JSON.stringify({
							id,
							object: "chat.completion",
							created,
							model,
							choices: [
								{
									index: 0,
									message: {
										role: "assistant",
										content: content || (formattedCalls.length ? null : ""),
										...(reasoning ? { reasoning_content: reasoning } : {}),
										...(formattedCalls.length ? { tool_calls: formattedCalls } : {}),
									},
									finish_reason: finalFinish,
								},
							],
							...(usage ? { usage } : {}),
						}),
						{ status: 200, headers: { "content-type": "application/json" } },
					);
				} finally {
					finishVerify();
				}
			}

			const stream = new ReadableStream({
				async start(controller) {
					const send = (s) => controller.enqueue(enc.encode(s));
					try {
						send(chunk({ role: "assistant", content: "" }));
						const { text, formattedCalls, finalFinish } = await pump({
							onReasoning: (r) => send(chunk({ reasoning_content: r })),
							onText: (t) => send(chunk({ content: t })),
						});
						if (text) send(chunk({ content: text }));
						for (const tc of formattedCalls) send(chunk({ tool_calls: [tc] }));
						send(chunk({}, finalFinish));
						if (usage) send(`data: ${JSON.stringify({ id, object: "chat.completion.chunk", created, model, choices: [], usage })}\n\n`);
						send("data: [DONE]\n\n");
						controller.close();
					} catch (e) {
						controller.error(e);
					} finally {
						finishVerify();
					}
				},
				cancel() {
					reader.cancel().catch(() => {});
				},
			});
			return new Response(stream, { status: 200, headers: { "content-type": "text/event-stream" } });
		} finally {
			if (!handedOff) session?.free();
		}
	}

	/** Waits (up to `ms`) for receipt checks still running, so a short run doesn't exit before them. */
	const drain = (ms = 40_000) => Promise.race([Promise.allSettled([...inflight]), new Promise((ok) => setTimeout(ok, ms).unref?.())]);
	return { prefix: TEE_BASE, handle, stats, stopped: () => stopped, drain };
}
