// Tor: with /tor on, every request this process makes goes out through the local Tor SOCKS
// proxy, and Obscurify is reached at its onion address (no exit node, no DNS lookup, no TLS
// certificate pointing at obscurify.ai). The unlinkable proxy gets its own instance behind Tor,
// with its own wallet. Loopback stays direct (the local proxy, the scripted test model).

import { createRequire } from "node:module";
import { connect } from "node:net";
import { join } from "node:path";
import { getPackageDir } from "@earendil-works/pi-coding-agent";

export const ONION = "obscurizgk4wr5bg5fatq5tedqszcjrbgkot6qw7tnip74bakp6oztid.onion";
export const ONION_ORIGIN = `http://${ONION}`;
// unlinkable-inference behind Tor (8899 stays the direct one). Whatever answers here is used only
// if its own status says it talks to the onion address (see ensureProxy).
export const TOR_PROXY_PORT = Number(process.env.OBSCURIFY_TOR_PROXY_PORT ?? 18898);

const LOOPBACK = /^(127\.\d+\.\d+\.\d+|localhost|\[::1\]|::1)$/;

export const isLoopback = (url) => {
	try {
		return LOOPBACK.test(new URL(url).hostname);
	} catch {
		return false;
	}
};

/** obscurify.ai -> the onion address; anything else unchanged. */
export function viaOnion(url) {
	const u = new URL(url);
	if (u.hostname !== "obscurify.ai" && u.hostname !== "www.obscurify.ai") return url;
	return `${ONION_ORIGIN}${u.pathname}${u.search}`;
}

let cached;
/** A SOCKS5 dispatcher from the same undici pi's fetch uses (so the two always agree). */
export function torDispatcher(proxyUrl) {
	if (cached?.url === proxyUrl) return cached.agent;
	const undici = createRequire(join(getPackageDir(), "package.json"))("undici");
	const emit = process.emitWarning;
	process.emitWarning = () => {}; // undici calls SOCKS5 support experimental on first use
	try {
		// Building a circuit to an onion service often takes longer than undici's 5 s default.
		cached = { url: proxyUrl, agent: new undici.Socks5ProxyAgent(proxyUrl.replace(/^socks5h:/, "socks5:"), { connectTimeout: 30_000 }) };
	} finally {
		process.emitWarning = emit;
	}
	return cached.agent;
}

/** Is something listening where the Tor SOCKS proxy should be? */
export function torListening(proxyUrl, ms = 1500) {
	const u = new URL(proxyUrl);
	return new Promise((resolve) => {
		const s = connect({ host: u.hostname, port: Number(u.port || 9050) });
		const done = (ok) => {
			s.destroy();
			resolve(ok);
		};
		s.setTimeout(ms, () => done(false));
		s.once("connect", () => done(true));
		s.once("error", () => done(false));
	});
}

/** Ask Tor's own check service whether requests really leave through Tor. */
export async function torCheck() {
	try {
		const r = await fetch("https://check.torproject.org/api/ip", { signal: AbortSignal.timeout(45000) });
		return await r.json(); // { IsTor, IP }
	} catch (e) {
		return { IsTor: false, error: e.cause?.message ?? e.message };
	}
}
