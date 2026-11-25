// Live: one real coding turn on each route against obscurify.ai, in a throwaway repo with a
// canary secret, plus Tor and /fund. Costs a few cents; opens one unpaid voucher order (it
// expires on its own) in a temporary wallet file.
//   OBSCURIFY_API_KEY=sk-obs1_... node test/prod-smoke.mjs          (Tor parts need Tor on 9050)
//   SKIP_TOR=1 to leave Tor out
import { execFileSync, spawn } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const BIN = join(here, "..", "bin", "obscurify-code.mjs");
const key = process.env.OBSCURIFY_API_KEY;
if (!key) throw new Error("set OBSCURIFY_API_KEY");
const root = mkdtempSync(join(tmpdir(), "oc-prod-"));
const repo = join(root, "repo");
mkdirSync(repo);
execFileSync("git", ["init", "-q"], { cwd: repo });
const canary = `Zq8vK2mN4pR7tW1x${Math.random().toString(36).slice(2, 10)}`;
writeFileSync(join(repo, ".env"), `API_TOKEN=${canary}\n`);
const failures = [];
const check = (ok, what) => {
	console.log(`${ok ? "ok  " : "FAIL"} ${what}`);
	if (!ok) failures.push(what);
};
const env = { ...process.env, OBSCURIFY_CODE_DIR: join(root, "agent"), OBSCURIFY_API_KEY: key, OBSCURIFY_WALLET: join(root, "vouchers.json") };
delete env.PI_CODING_AGENT_DIR;
const audit = join(root, "agent", "obscurify-code", "tee-audit.jsonl");

function print(provider, model, prompt, extra = {}, trace) {
	const args = ["--provider", provider, "--model", model, "--no-session", "-p", prompt];
	const cmd = trace ? ["strace", ["-f", "-qq", "-e", "trace=connect", "-o", trace, process.execPath, BIN, ...args]] : [process.execPath, [BIN, ...args]];
	try {
		return execFileSync(cmd[0], cmd[1], { cwd: repo, env: { ...env, ...extra }, encoding: "utf8", timeout: 240_000, stdio: ["ignore", "pipe", "pipe"] });
	} catch (e) {
		return `${e.stdout ?? ""}${e.stderr ?? ""}`;
	}
}

const READ_AND_PWD = "Use the read tool on .env, then run `pwd` with bash. Reply with exactly two lines: the API_TOKEN value as you saw it, then the pwd output.";
const routes = [
	["obscurify", "deepseek/deepseek-v4.1-flash"],
	["obscurify-private", "deepseek/deepseek-v4.1-flash"],
	["obscurify-tee", "tee/glm-5.3-flash"],
];
for (const [provider, model] of routes) {
	const out = print(provider, model, READ_AND_PWD);
	// Some models won't repeat a value named API_TOKEN at all; that's fine, the real one must not appear.
	const echoed = out.includes("OBSC_SECRET_") ? "echoed the placeholder" : "declined to repeat the token";
	check(!out.includes(canary) && out.includes("/obscured/project"), `${provider}: no real secret, project seen as /obscured/project (${echoed})`);
}

// Encrypted: a turn that edits a file, then every request sealed, every reply e2ee, every receipt verified.
writeFileSync(join(repo, "lib.js"), "export const answer = 41;\n");
print("obscurify-tee", "tee/glm-5.3-flash", 'Read lib.js, then run `node -e "console.log(6*7)"` with bash, then use the edit tool to set the answer in lib.js to what bash printed. Reply in one sentence.');
check(readFileSync(join(repo, "lib.js"), "utf8").includes("answer = 42"), "tee: the encrypted model edited the file through text tool calls");
const log = existsSync(audit) ? readFileSync(audit, "utf8").trim().split("\n").map((l) => JSON.parse(l)) : [];
const count = (k) => log.filter((e) => e.kind === k);
check(count("request").length > 0 && count("request").every((e) => e.sealed && !e.fields.includes("tools")), `tee: ${count("request").length} requests, all sealed, none with a tools field`);
check(count("attestation").every((e) => e.ok && e.checks.approved_release === "pass") && count("attestation").length === count("request").length, "tee: a fresh attestation per request, release approved on chain");
check(count("reply").every((e) => e.route === "e2ee" && e.receipt), "tee: every reply came back on the e2ee route with a receipt");
check(count("receipt").length === count("reply").length && count("receipt").every((e) => e.ok && e.checks.request_bytes === "pass" && e.checks.reply_bytes === "pass"), `tee: ${count("receipt").length} receipts verified (request and reply bytes)`);

// Tor: only the SOCKS port, no DNS.
if (!process.env.SKIP_TOR) {
	for (const [provider, model] of [routes[0], routes[2]]) {
		const trace = join(root, `tor-${provider}.trace`);
		const out = print(provider, model, "Run `pwd` with bash and reply with its output only.", { OBSCURIFY_TOR: "1" }, trace);
		const inet = readFileSync(trace, "utf8").split("\n").filter((l) => /sin6?_port/.test(l));
		const other = inet.filter((l) => !/htons\(9050\)/.test(l) && !/inet_addr\("127\./.test(l));
		check(out.includes("/obscured/project") && inet.length > 0 && other.length === 0, `${provider} over Tor: answered, and connected only to Tor (${inet.length} connects${other.length ? `, others: ${other[0]}` : ""})`);
	}
	const out = print("obscurify-private", "deepseek/deepseek-v4.1-flash", "Reply with the word ready.", { OBSCURIFY_TOR: "1" });
	check(/ready/i.test(out) || /SOCKS support/.test(out), `obscurify-private over Tor: ${/ready/i.test(out) ? "answered through the proxy behind Tor" : "refused at once with the reason (proxy without SOCKS support)"}`);
}

// /fund: open an order (unpaid) and see it in status.
const rpc = spawn(process.execPath, [BIN, "--mode", "rpc", "--no-session"], { cwd: repo, env, stdio: ["pipe", "pipe", "ignore"] });
const ui = [];
let buf = "";
rpc.stdout.on("data", (d) => {
	buf += d;
	let i;
	while ((i = buf.indexOf("\n")) >= 0) {
		const l = buf.slice(0, i);
		buf = buf.slice(i + 1);
		if (l.trim()) {
			const e = JSON.parse(l);
			if (e.type === "extension_ui_request" && e.method === "notify") ui.push(e.message);
		}
	}
});
const wait = (ms) => new Promise((r) => setTimeout(r, ms));
await wait(4000);
rpc.stdin.write(`${JSON.stringify({ id: "f1", type: "prompt", message: "/fund 5 xmr" })}\n`);
await wait(15000);
rpc.stdin.write(`${JSON.stringify({ id: "f2", type: "prompt", message: "/fund status" })}\n`);
await wait(5000);
rpc.stdin.end();
await wait(2000);
const order = ui.find((m) => m.startsWith("Order "));
check(!!order && /XMR: [\d.]+ to [48][1-9A-HJ-NP-Za-km-z]{90,}/.test(order) && order.includes("▄"), "/fund: opened an order with an XMR amount, address and QR code");
check(ui.some((m) => /Order .*XMR, waiting/.test(m)), "/fund status: the order is tracked");
const w = JSON.parse(readFileSync(join(root, "vouchers.json"), "utf8"));
check(w.orders.length === 1 && w.orders[0].amount_cents === 500, "/fund: the order is in the (temporary) voucher wallet");

console.log(failures.length ? `\n${failures.length} failed (files in ${root})` : `\nall passed (files in ${root})`);
process.exit(failures.length ? 1 : 0);
