// Unit tests for security boundaries, wallet locking/serialization, TEE verification/parsing,
// edge request screening, privacy screen redaction/reveal, and extension wiring.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { homedir, tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";

const root = mkdtempSync(join(tmpdir(), "oc-unit-"));
const failures = [];
const tests = [];
const test = (name, fn) => tests.push({ name, fn });

// ---- 1. Sandbox & file-tool fence ----
const { fence, jail, resolveReal, sandboxAvailable } = await import("../src/sandbox.mjs");

test("fence blocks @, file://, Unicode spaces, /tmp, dangling symlinks, and symlink loops", () => {
	const proj = join(root, "proj");
	mkdirSync(proj, { recursive: true });
	writeFileSync(join(proj, "ok.txt"), "ok");
	writeFileSync(join(proj, "..foo"), "dotdot-name");

	assert.equal(fence("read", { path: "ok.txt" }, { cwd: proj }), undefined);
	assert.equal(fence("read", { path: "..foo" }, { cwd: proj }), undefined);

	// @ prefix, file:// URI, ~, Unicode spaces, host /tmp
	assert.match(fence("write", { path: "@/etc/passwd" }, { cwd: proj }) ?? "", /outside this project/);
	assert.match(fence("read", { path: "@~/.ssh/id_rsa" }, { cwd: proj }) ?? "", /outside this project/);
	assert.match(fence("read", { path: "file:///etc/passwd" }, { cwd: proj }) ?? "", /outside this project/);
	assert.match(fence("read", { path: "file://invalid host/x" }, { cwd: proj }) ?? "", /could not be resolved/);
	assert.match(fence("read", { path: "sub\u00A0dir/../../etc/passwd" }, { cwd: proj }) ?? "", /outside this project/);
	assert.match(fence("read", { path: "/tmp/outside.txt" }, { cwd: proj }) ?? "", /outside this project/);
	assert.match(fence("write", { path: "/tmp/outside.txt" }, { cwd: proj }) ?? "", /outside this project/);

	// Dangling symlink pointing to non-existent file outside project
	const outsideTarget = join(root, "never-existed-dir", "pwn.mjs");
	symlinkSync(outsideTarget, join(proj, "dangling-link"));
	assert.match(fence("write", { path: "dangling-link" }, { cwd: proj }) ?? "", /outside this project/);
	assert.match(fence("write", { path: "./dangling-link" }, { cwd: proj }) ?? "", /outside this project/);

	// Symlink loop fails closed
	symlinkSync(join(proj, "loop-b"), join(proj, "loop-a"));
	symlinkSync(join(proj, "loop-a"), join(proj, "loop-b"));
	assert.equal(resolveReal(join(proj, "loop-a")), null);
	assert.match(fence("read", { path: "loop-a" }, { cwd: proj }) ?? "", /could not be resolved/);
});

test("jail isolates /run sockets, omits ~/.config/git and ~/.gitconfig, and keeps DNS when network=true", () => {
	const proj = join(root, "jail-proj");
	const cache = join(root, "jail-cache");
	mkdirSync(proj, { recursive: true });
	const cmdOffline = jail("true", { cwd: proj, network: false, cacheDir: cache });
	assert.ok(!cmdOffline.includes(".config/git") && !cmdOffline.includes(".gitconfig") && !cmdOffline.includes(".local/bin"));
	assert.ok(cmdOffline.includes("'--tmpfs' '/run'"));

	if (sandboxAvailable()) {
		const out = execFileSync("bash", ["-c", jail('ls ~/.config/git ~/.gitconfig 2>&1 || true; node -e \'const n=require("net"); const s=n.connect("/run/dbus/system_bus_socket",()=>console.log("BAD_SOCK")); s.on("error",e=>console.log("SOCK:"+e.code));\'', { cwd: proj, network: false, cacheDir: cache })], { encoding: "utf8" });
		assert.match(out, /No such file or directory/);
		assert.match(out, /SOCK:ENOENT/);
		assert.ok(!out.includes("BAD_SOCK"));

		const resolv = resolveReal("/etc/resolv.conf");
		if (resolv && existsSync(resolv)) {
			const netCmd = jail("test -r /etc/resolv.conf && echo RESOLV_OK", { cwd: proj, network: true, cacheDir: cache });
			const netOut = execFileSync("bash", ["-c", netCmd], { encoding: "utf8" });
			assert.match(netOut, /RESOLV_OK/);
		}
	}
});

// ---- 2. Privacy screen (Firewall) ----
const { Firewall, knownSecrets } = await import("../src/firewall.mjs");

test("Firewall handles reveal, git remotes with tokens, inline comments, mnemonics, Bearer headers, Anthropic/Gemini tool args, generic hosts/users, and accurate counts", () => {
	const remote = "https://ghp_123456789012345678901234567890123456@github.com/acme/secret-repo.git";
	const secrets = knownSecrets({}, [
		"API_KEY=SuperSecret123 # prod comment",
		'QUOTED_KEY="QuotedSecret456 # inner" # trailing',
	]);
	assert.ok(secrets.includes("SuperSecret123"));
	assert.ok(!secrets.includes("SuperSecret123 # prod comment"));
	assert.ok(secrets.includes("QuotedSecret456 # inner"));

	const fw = new Firewall({
		key: "a".repeat(64),
		cwd: "/home/alice/proj",
		home: "/home/alice",
		user: "max",
		host: "server",
		git: { name: "Alice Smith", email: "alice@acme.com" },
		remotes: [remote],
		secrets,
	});

	// Common user/host names ("max", "server") are NOT swapped into code
	assert.equal(fw.redact("const server = max(1, 2);"), "const server = max(1, 2);");

	// Git remote with embedded token swaps the entire URL cleanly
	const rOut = fw.redact(`origin ${remote}`);
	assert.ok(!rOut.includes("github.com") && !rOut.includes("acme") && !rOut.includes("ghp_"));
	assert.equal(fw.rehydrate(rOut), `origin ${remote}`);

	// Inline comment on LINE leaves comment intact and hides bare secret
	const lineOut = fw.redact("API_TOKEN=BareLineSecret9 # comment here");
	assert.match(lineOut, /^API_TOKEN=OBSC_SECRET_[0-9a-f]{12} # comment here$/);
	assert.ok(!lineOut.includes("BareLineSecret9"));

	// Seed phrase / mnemonic
	const mnOut = fw.redact('seed_phrase: "apple banana cherry date elderberry fig"');
	assert.match(mnOut, /^seed_phrase: "OBSC_SECRET_[0-9a-f]{12}"$/);
	assert.equal(fw.rehydrate(mnOut), 'seed_phrase: "apple banana cherry date elderberry fig"');

	// Authorization Bearer header
	const authOut = fw.redact("Authorization: Bearer opaqueTokenValue987654");
	assert.match(authOut, /^Authorization: Bearer OBSC_SECRET_[0-9a-f]{12}$/);
	// Doc placeholder in Authorization header is ignored
	assert.equal(fw.redact("Authorization: Bearer YOUR_API_TOKEN_HERE"), "Authorization: Bearer YOUR_API_TOKEN_HERE");

	// reveal() handles "Obscured User" (capital O)
	assert.equal(fw.reveal("Commit by Obscured User <obscured-user@example.invalid>"), "Commit by Alice Smith <alice@acme.com>");

	// Anthropic tool_use.input and Gemini functionCall.args redact OPAQUE_KEYS inside tool args while keeping top-level id/type
	const payloadOut = fw.redactPayload({
		messages: [{
			role: "assistant",
			content: [{
				type: "tool_use",
				id: "toolu_keep_opaque",
				name: "x",
				input: { data: "/home/alice/proj/secret", id: "sk_live_0123456789abcdef0123", model: "/home/alice/proj", role: "SuperSecret123", type: "file" },
			}],
		}],
		contents: [{
			role: "model",
			parts: [{
				functionCall: {
					name: "y",
					args: { data: "/home/alice/proj/b", model: "sk_live_0123456789abcdef0123" },
				},
			}],
		}],
	});
	const tu = payloadOut.messages[0].content[0];
	assert.equal(tu.id, "toolu_keep_opaque");
	assert.equal(tu.type, "tool_use");
	assert.equal(tu.input.data, "/obscured/project/secret");
	assert.match(tu.input.id, /^OBSC_SECRET_/);
	assert.equal(tu.input.model, "/obscured/project");
	assert.match(tu.input.role, /^OBSC_SECRET_/);
	const gArgs = payloadOut.contents[0].parts[0].functionCall.args;
	assert.equal(gArgs.data, "/obscured/project/b");
	assert.match(gArgs.model, /^OBSC_SECRET_/);

	// Repeated turns + reveal round-trip check with count: false do not balloon counts
	const totalBefore = [...fw.hidden.values()].reduce((a, b) => a + b, 0);
	fw.redact("SuperSecret123");
	fw.redact("SuperSecret123");
	fw.redact("Commit by Obscured User", { count: false });
	const totalAfter = [...fw.hidden.values()].reduce((a, b) => a + b, 0);
	assert.equal(totalAfter, totalBefore);
});

// ---- 3. ToolTextParser & TEE ----
const { ToolTextParser, TAG } = await import("../src/tooltext.mjs");
const { assertSealed, createTeeRoute, TEE_BASE } = await import("../src/tee.mjs");

test("ToolTextParser ignores prose <tool_call> mentions and rejects untagged calls", () => {
	const p1 = new ToolTextParser();
	const shown1 = p1.push("Mentioning `<tool_call>` or `<function_call>` in documentation.");
	const end1 = p1.end();
	assert.equal(shown1 + end1.text, "Mentioning `<tool_call>` or `<function_call>` in documentation.");
	assert.equal(end1.calls.length, 0);

	const p2 = new ToolTextParser();
	p2.push('<tool_call>{"name":"read","arguments":{"path":"a"}}</tool_call>');
	const end2 = p2.end();
	assert.equal(end2.calls.length, 1);
	assert.equal(end2.calls[0].name, "invalid_tool_call");

	const p2xml = new ToolTextParser();
	p2xml.push("<tool_call>read<arg_key>path</arg_key><arg_value>a</arg_value></tool_call>");
	const end2xml = p2xml.end();
	assert.equal(end2xml.calls.length, 1);
	assert.equal(end2xml.calls[0].name, "invalid_tool_call");

	const p3 = new ToolTextParser();
	p3.push(`<${TAG}>{"name":"read","arguments":{"path":"a"}}</${TAG}>`);
	const end3 = p3.end();
	assert.equal(end3.calls.length, 1);
	assert.equal(end3.calls[0].name, "read");
});

test("assertSealed enforces top-level allowlist and non-null hex message contents", () => {
	const hex = "ab".repeat(100);
	const valid = JSON.stringify({ model: "tee/glm-5.3-flash", messages: [{ role: "user", content: hex }], stream: true });
	assert.ok(assertSealed(valid));
	assert.throws(() => assertSealed(JSON.stringify({ model: "tee/glm-5.3-flash", messages: [{ role: "user", content: hex }], metadata: { user: "alice" } })), /unexpected field/);
	assert.throws(() => assertSealed(JSON.stringify({ model: "tee/glm-5.3-flash", messages: [{ role: "assistant", content: null }] })), /isn't encrypted/);
});

test("TEE route: approved_release fail-closed, pending decrements before onReport, CRLF SSE, stream:false, abort does not stop route, and ALREADY_SEALED skips redaction", async () => {
	const srv = createServer(async (req, res) => {
		let raw = "";
		for await (const c of req) raw += c;
		if (req.url.startsWith("/v1/tee/attestation")) {
			res.writeHead(200, { "content-type": "application/json" });
			return res.end(JSON.stringify({ ok: true }));
		}
		if (req.url.startsWith("/v1/tee/receipts/rcpt-ok")) {
			res.writeHead(200, { "content-type": "application/json" });
			return res.end(JSON.stringify({ sig: "ok" }));
		}
		if (req.url.startsWith("/v1/tee/receipts/rcpt-bad")) {
			res.writeHead(200, { "content-type": "application/json" });
			return res.end(JSON.stringify({ sig: "bad" }));
		}
		if (req.url === "/v1/chat/completions") {
			const b = JSON.parse(raw);
			const lastHex = b.messages.at(-1).content;
			if (req.headers["x-test-case"] === "abort") {
				res.writeHead(200, { "content-type": "text/event-stream", "x-obscurify-tee-route": "e2ee", "x-obscurify-tee-receipt": "rcpt-bad" });
				res.write(`data: ${JSON.stringify({ choices: [{ index: 0, delta: { content: "half" } }] })}\r\n\r\n`);
				res.destroy();
				return;
			}
			const rcpt = lastHex === "bb".repeat(100) ? "rcpt-bad" : "rcpt-ok";
			res.writeHead(200, { "content-type": "text/event-stream", "x-obscurify-tee-route": "e2ee", "x-obscurify-tee-receipt": rcpt });
			res.write(`data: ${JSON.stringify({ choices: [{ index: 0, delta: { content: "hi " } }] })}\r\n\r\n`);
			res.write(`data: ${JSON.stringify({ choices: [{ index: 0, delta: { content: "there" }, finish_reason: "stop" }] })}\r\n\r\n`);
			res.write(`data: ${JSON.stringify({ choices: [], usage: { prompt_tokens: 1, completion_tokens: 2, total_tokens: 3 } })}\r\n\r\n`);
			return res.end("data: [DONE]\r\n\r\n");
		}
		res.writeHead(404).end();
	});
	await new Promise((r) => srv.listen(0, "127.0.0.1", r));
	const originUrl = `http://127.0.0.1:${srv.address().port}`;
	const { edge, installEdge } = await import("../src/edge.mjs");
	const origFetch = globalThis.fetch;
	installEdge();
	try {
		let releaseStatus = "unchecked";
		let receiptOk = true;
		let freedCount = 0;
		const seenPendingInReport = [];
		const makeVerifier = () => ({
			newNonce: () => "nonce123",
			verifyAttestation: async () => ({
				verified: true,
				e2ee_public_key: "04" + "11".repeat(64),
				tcb_status: "UpToDate",
				compose_hash: "ch",
				source_commit: "sc",
				checks: [{ id: "approved_release", status: releaseStatus }],
			}),
			verifyTeeReply: async () => ({
				verified: receiptOk,
				upstream_model: "glm-5.3-flash",
				checks: [
					{ id: "approved_release", status: releaseStatus },
					{ id: "receipt_signature", status: receiptOk ? "pass" : "fail" },
				],
			}),
			newE2eeSession: () => ({
				publicKey: () => "04" + "22".repeat(64),
				encryptRequest: (_k, plain) => {
					const p = JSON.parse(plain);
					const hex = p.messages.at(-1).content.includes("trigger-bad") ? "bb".repeat(100) : "aa".repeat(100);
					return { body: JSON.stringify({ model: p.model, messages: [{ role: "user", content: hex }], stream: true }), plain };
				},
				decryptEvent: (bytes) => bytes,
				free: () => freedCount++,
			}),
		});

		const tee = createTeeRoute({
			origin: () => originUrl,
			catalogue: new Map(),
			receiptBackoffMs: () => 0,
			verifier: makeVerifier(),
			onReport: (r) => {
				if (r.kind === "receipt") seenPendingInReport.push(tee.stats.pending);
			},
		});

		// 1. approved_release: "unchecked" fails closed by default
		delete process.env.OBSCURIFY_TEE_ALLOW_UNCHECKED_RELEASE;
		await assert.rejects(
			() => tee.handle(`${TEE_BASE}/chat/completions`, { headers: new Headers({ authorization: "Bearer k" }) }, { parsed: { model: "glm-5.3-flash:encrypted", messages: [{ role: "user", content: "hi" }] } }),
			/OBSCURIFY_TEE_ALLOW_UNCHECKED_RELEASE=1/,
		);

		// 2. Passes when approved_release === "pass"; ALREADY_SEALED skips edge.redact even when payload hex matches a secret
		releaseStatus = "pass";
		let redactCalls = 0;
		edge.required = true;
		edge.redact = (b) => {
			redactCalls++;
			return b;
		};
		edge.routes = [tee];

		const nonStreamRes = await fetch(`${TEE_BASE}/chat/completions`, {
			method: "POST",
			headers: { authorization: "Bearer k", "content-type": "application/json" },
			body: JSON.stringify({ model: "glm-5.3-flash:encrypted", stream: false, messages: [{ role: "user", content: "hi" }] }),
		});
		assert.equal(nonStreamRes.status, 200);
		assert.equal(nonStreamRes.headers.get("content-type"), "application/json");
		const jsonReply = await nonStreamRes.json();
		assert.equal(jsonReply.choices[0].message.content, "hi there");
		assert.equal(redactCalls, 1); // once for the plaintext request into TEE_BASE, NOT for the sealed outbound POST
		await tee.drain();
		assert.deepEqual(seenPendingInReport, [0]);
		assert.equal(tee.stats.pending, 0);
		assert.equal(tee.stats.receiptsOk, 1);
		assert.equal(freedCount, 1);

		// 3. Aborted/truncated stream does NOT call checkReceipt or trip stopped()
		const brokenRes = await tee.handle(
			`${TEE_BASE}/chat/completions`,
			{ headers: new Headers({ authorization: "Bearer k", "x-test-case": "abort" }) },
			{ parsed: { model: "glm-5.3-flash:encrypted", messages: [{ role: "user", content: "hi" }] } },
		);
		const brokenReader = brokenRes.body.getReader();
		await brokenReader.cancel();
		await tee.drain();
		assert.equal(tee.stopped(), undefined);
		assert.equal(freedCount, 2);

		// 4. Failed receipt still stops encrypted mode and decrements pending before onReport
		receiptOk = false;
		const badStream = await tee.handle(
			`${TEE_BASE}/chat/completions`,
			{ headers: new Headers({ authorization: "Bearer k" }) },
			{ parsed: { model: "glm-5.3-flash:encrypted", messages: [{ role: "user", content: "trigger-bad" }] } },
		);
		await badStream.text();
		await tee.drain();
		assert.ok(tee.stopped());
		assert.deepEqual(seenPendingInReport, [0, 0]);
		assert.equal(tee.stats.pending, 0);
	} finally {
		edge.routes = [];
		edge.redact = undefined;
		edge.required = false;
		globalThis.fetch = origFetch;
		srv.close();
	}
});

// ---- 4. Edge Request body handling & Proxy origin matching ----
const { BASE_URL, sameOrigin, sameProxyOrigin } = await import("../src/providers.mjs");
const { load: loadSettings } = await import("../src/settings.mjs");

test("edge intercepts Request(url, { body }), leading-whitespace JSON, and unparseable model calls", async () => {
	const { edge, installEdge } = await import("../src/edge.mjs");
	const received = [];
	const origFetch = globalThis.fetch;
	globalThis.fetch = async (target, opts = {}) => {
		received.push({ target: typeof target === "string" ? target : target.url, body: opts.body });
		return new Response("{}", { status: 200 });
	};
	delete globalThis.fetch.obscurifyEdge;
	installEdge();
	try {
		edge.required = true;
		edge.redact = (b) => JSON.parse(JSON.stringify(b).replaceAll("SECRET_VALUE", "OBSC_SECRET_111111111111"));
		edge.routes = [];
		const req = new Request("http://127.0.0.1:1/v1/chat/completions", {
			method: "POST",
			headers: { "content-type": "application/json" },
			body: "   " + JSON.stringify({ model: "m", messages: [{ role: "user", content: "SECRET_VALUE" }] }),
		});
		await fetch(req);
		assert.equal(received.length, 1);
		assert.ok(!String(received[0].body).includes("SECRET_VALUE"));
		assert.ok(String(received[0].body).includes("OBSC_SECRET_111111111111"));

		await assert.rejects(() => fetch("http://127.0.0.1:1/v1/chat/completions", { method: "POST", body: "not-json" }), /couldn't parse/);
	} finally {
		edge.required = false;
		edge.redact = undefined;
		globalThis.fetch = origFetch;
	}
});

test("sameProxyOrigin treats localhost, 127.0.0.1, and [::1] on same port as identical", () => {
	assert.equal(sameProxyOrigin("http://localhost:8899/v1/chat/completions", "http://127.0.0.1:8899"), true);
	assert.equal(sameProxyOrigin("http://[::1]:8899/v1", "http://127.0.0.1:8899"), true);
	assert.equal(sameProxyOrigin("http://localhost:8890/v1", "http://127.0.0.1:8899"), false);
	assert.equal(sameOrigin("https://obscurify.ai/v1/models", "https://obscurify.ai"), true);
	assert.equal(sameOrigin("https://obscurify.ai.evil.com/v1/models", "https://obscurify.ai"), false);
});

test("settings.load flags non-object JSON instead of crashing", () => {
	const prevDir = process.env.PI_CODING_AGENT_DIR;
	const dir = join(root, "settings-arr");
	mkdirSync(join(dir, "obscurify-code"), { recursive: true });
	writeFileSync(join(dir, "obscurify-code", "settings.json"), "[]");
	process.env.PI_CODING_AGENT_DIR = dir;
	try {
		const s = loadSettings();
		assert.match(s.unreadable ?? "", /expected a JSON object/);
		assert.equal(s.sandbox, true);
	} finally {
		if (prevDir === undefined) delete process.env.PI_CODING_AGENT_DIR;
		else process.env.PI_CODING_AGENT_DIR = prevDir;
	}
});

// ---- 5. Fund locking & concurrency ----
const { createFunding, lock } = await import("../src/fund.mjs");

test("lock creates missing parent dir, rejects empty/corrupt pid=0 lock, respects foreign token, and releases cleanly", () => {
	const walletFile = join(root, "missing-dir", "sub", "vouchers.json");
	const rel = lock(walletFile);
	assert.equal(typeof rel, "function");
	assert.ok(existsSync(`${walletFile}.lock`));
	// Simulate another process owning the lock by changing token
	writeFileSync(`${walletFile}.lock`, `${process.pid}:foreigntoken`);
	rel(); // must NOT unlink another owner's lock
	assert.ok(existsSync(`${walletFile}.lock`));

	// Empty lock file (pid=0) must be treated as stale, NOT kill(0,0)
	writeFileSync(`${walletFile}.lock`, "");
	const rel2 = lock(walletFile);
	assert.equal(typeof rel2, "function");
	rel2();
	assert.ok(!existsSync(`${walletFile}.lock`));
});

test("createFunding serializes concurrent buy calls without clobbering vouchers.json", async () => {
	let seq = 0;
	const srv = createServer(async (req, res) => {
		if (req.method === "POST" && req.url === "/vouchers/orders") {
			const n = ++seq;
			await new Promise((r) => setTimeout(r, n === 1 ? 60 : 10));
			res.writeHead(200, { "content-type": "application/json" });
			return res.end(JSON.stringify({ order_id: `ord-${n}`, amount_cents: 500, addresses: { XMR: "4".repeat(95) }, amounts: { XMR: "0.05" } }));
		}
		if (req.url.startsWith("/vouchers/orders/")) {
			res.writeHead(200, { "content-type": "application/json" });
			return res.end(JSON.stringify({ status: "expired", funded_cents: 0, available_cents: 0 }));
		}
		res.writeHead(404).end();
	});
	await new Promise((r) => srv.listen(0, "127.0.0.1", r));
	const originUrl = `http://127.0.0.1:${srv.address().port}`;
	const walletFile = join(root, "conc-wallet", "vouchers.json");
	const prevWallet = process.env.OBSCURIFY_WALLET;
	process.env.OBSCURIFY_WALLET = walletFile;
	const funding = createFunding({ origin: () => originUrl, apiKey: async () => "k", notify: () => {}, pollMs: 60_000 });
	try {
		await Promise.all([funding.buy(5, "xmr"), funding.buy(5, "xmr")]);
		const w = JSON.parse(readFileSync(walletFile, "utf8"));
		assert.equal(w.orders.length, 2);
		funding.stop();
		assert.ok(!existsSync(`${walletFile}.lock`));
	} finally {
		funding.stop();
		if (prevWallet === undefined) delete process.env.OBSCURIFY_WALLET;
		else process.env.OBSCURIFY_WALLET = prevWallet;
		srv.close();
	}
});

// ---- 6. Extension wiring: non-Obscurify no phone-home, unlinkable catalogue, low-balance wipe guard, status cleanup ----
test("extension skips obscurify.ai/models for third-party providers, preserves low balance across TEE receipts, and removes status file on shutdown", async () => {
	const dir = join(root, "ext-agent");
	const cwd = join(root, "ext-proj");
	mkdirSync(dir, { recursive: true });
	mkdirSync(cwd, { recursive: true });
	const prevDir = process.env.PI_CODING_AGENT_DIR;
	const prevOwner = globalThis.__obscurifyOwner;
	const origFetch = globalThis.fetch;
	process.env.PI_CODING_AGENT_DIR = dir;
	delete globalThis.__obscurifyOwner;

	const calls = [];
	globalThis.fetch = async (target, init) => {
		const u = typeof target === "string" ? target : target.url;
		calls.push(u);
		if (u.endsWith("/models")) {
			return new Response(JSON.stringify({ data: [] }), { status: 200, headers: { "content-type": "application/json" } });
		}
		return new Response("{}", { status: 200, headers: { "content-type": "application/json" } });
	};
	delete globalThis.fetch.obscurifyEdge;

	const handlers = new Map();
	const commands = new Map();
	const fakePi = {
		registerFlag() {},
		getFlag() {
			return false;
		},
		registerProvider() {},
		registerTool() {},
		registerCommand(name, def) {
			commands.set(name, def);
		},
		on(name, fn) {
			if (!handlers.has(name)) handlers.set(name, []);
			handlers.get(name).push(fn);
		},
	};
	const { default: obscurify } = await import(`${pathToFileURL(join(process.cwd(), "src", "extension.mjs")).href}?t=${Date.now()}`);
	const { edge } = await import("../src/edge.mjs");
	const statuses = [];
	const ctx = {
		cwd,
		hasUI: true,
		model: { provider: "openai", id: "gpt-5", baseUrl: "https://api.openai.com/v1" },
		sessionManager: { getSessionId: () => "unit-sess-1" },
		modelRegistry: { getApiKeyForProvider: async () => "k" },
		ui: {
			notify() {},
			setTitle() {},
			setStatus(_k, line) {
				statuses.push(line);
			},
		},
	};
	try {
		obscurify(fakePi);
		for (const h of handlers.get("session_start") ?? []) await h({}, ctx);
		assert.equal(calls.filter((u) => u.includes("obscurify.ai/v1/models")).length, 0);

		const stFile = join(dir, "obscurify-code", "status", "unit-sess-1.json");
		assert.ok(existsSync(stFile));
		assert.equal(JSON.parse(readFileSync(stFile, "utf8")).tee, null);

		// Low balance must NOT be cleared by 200 /v1/tee/receipts/... or evil origin, ONLY by 200 /v1/chat/completions
		edge.onResponse({ url: "https://obscurify.ai/v1/chat/completions", status: 200, headers: new Headers({ "x-obscurify-balance-low": "0.50" }) });
		assert.match(statuses.at(-1), /LOW BALANCE \(\$0\.50/);
		edge.onResponse({ url: "https://obscurify.ai/v1/tee/receipts/rcpt-1", status: 200, headers: new Headers() });
		assert.match(statuses.at(-1), /LOW BALANCE/);
		edge.onResponse({ url: "https://obscurify.ai.evil.com/v1/chat/completions", status: 200, headers: new Headers() });
		assert.match(statuses.at(-1), /LOW BALANCE/);
		edge.onResponse({ url: "https://obscurify.ai/v1/chat/completions", status: 200, headers: new Headers() });
		assert.ok(!statuses.at(-1).includes("LOW BALANCE"));

		for (const h of handlers.get("session_shutdown") ?? []) await h({}, ctx);
		assert.ok(!existsSync(stFile));

		// Unlinkable model with localhost:8899 loads catalogue via proxy (NOT obscurify.ai) and rewrites under --tor;
		// subdirectory .env files are also scanned automatically.
		mkdirSync(join(cwd, "packages", "api"), { recursive: true });
		writeFileSync(join(cwd, "packages", "api", ".env"), "SUBDIR_SECRET=SubdirToken987654321\n");
		const ctxUnlink = {
			...ctx,
			model: { provider: "obscurify", id: "deepseek/deepseek-v4.1-flash", baseUrl: "http://localhost:8899/v1" },
			sessionManager: { getSessionId: () => "unit-sess-2" },
		};
		calls.length = 0;
		for (const h of handlers.get("session_start") ?? []) await h({}, ctxUnlink);
		await new Promise((r) => setTimeout(r, 30));
		assert.ok(calls.some((u) => u.startsWith("http://127.0.0.1:8899/v1/models") || u.startsWith("http://localhost:8899/v1/models")));
		assert.ok(!calls.some((u) => u.includes("obscurify.ai/v1/models")));
		for (const h of handlers.get("session_before_compact") ?? []) await h({}, ctxUnlink);
		const redactedSub = edge.redact({ model: "m", messages: [{ role: "user", content: "SubdirToken987654321" }] });
		assert.match(redactedSub.messages[0].content, /^OBSC_SECRET_[0-9a-f]{12}$/);

		await commands.get("tor").handler("on", ctxUnlink);
		assert.equal(edge.tor.rewrite("http://localhost:8899/v1/chat/completions"), "http://127.0.0.1:18898/v1/chat/completions");

		// Direct and encrypted Obscurify models load catalogue from BASE_URL without throwing
		// ReferenceError, and tee.line in the status file is null before attestation.
		await commands.get("tor").handler("off", ctxUnlink);
		calls.length = 0;
		const ctxDirect = {
			...ctx,
			model: { provider: "obscurify", id: "deepseek/deepseek-v4.1-flash", baseUrl: BASE_URL },
			sessionManager: { getSessionId: () => "unit-sess-3" },
		};
		for (const h of handlers.get("model_select") ?? []) await h({}, ctxDirect);
		await new Promise((r) => setTimeout(r, 30));
		assert.ok(calls.some((u) => u === `${BASE_URL}/models`));

		const ctxTee = {
			...ctx,
			model: { provider: "obscurify", id: "glm-5.3-flash:encrypted", baseUrl: TEE_BASE },
			sessionManager: { getSessionId: () => "unit-sess-4" },
		};
		for (const h of handlers.get("model_select") ?? []) await h({}, ctxTee);
		const teeSt = JSON.parse(readFileSync(join(dir, "obscurify-code", "status", "unit-sess-4.json"), "utf8"));
		assert.equal(teeSt.tee?.line, null);
		for (const h of handlers.get("session_shutdown") ?? []) await h({}, ctxTee);
		assert.ok(!existsSync(join(dir, "obscurify-code", "status", "unit-sess-4.json")));
	} finally {
		edge.tor = undefined;
		edge.redact = undefined;
		edge.onResponse = undefined;
		edge.routes = [];
		globalThis.fetch = origFetch;
		globalThis.__obscurifyOwner = prevOwner;
		if (prevDir === undefined) delete process.env.PI_CODING_AGENT_DIR;
		else process.env.PI_CODING_AGENT_DIR = prevDir;
	}
});

// ---- Run all tests ----
try {
	for (const { name, fn } of tests) {
		try {
			await fn();
			console.log(`ok   ${name}`);
		} catch (e) {
			console.log(`FAIL ${name}: ${e?.stack ?? e}`);
			failures.push(name);
		}
	}
} finally {
	rmSync(root, { recursive: true, force: true });
}

console.log(failures.length ? `\n${failures.length} unit test(s) failed` : `\nall ${tests.length} unit tests passed`);
process.exit(failures.length ? 1 : 0);
