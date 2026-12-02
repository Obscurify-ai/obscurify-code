// Sealed tools (src/sealed-tools.mjs) against a real tool runner: Obscurify's TDX VM, or the dstack
// simulator. No mocks: the runner, our control plane and the session are real.
//
//   RUNNER=https://<vm> COMPOSE=<hex> SESSION=sk-unl1_... node test/sealed-tools.mjs
//   RUNNER=http://127.0.0.1:8095 SIMULATOR=1 SESSION=... node test/sealed-tools.mjs
//
// On the VM: fetch_url and web_search run and come back decrypted; a wrong compose pin, a
// secret in the arguments, and (SIMULATOR=1) a quote that isn't genuine TDX all send nothing.
import { readFileSync } from "node:fs";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createSealedTools } from "../src/sealed-tools.mjs";

const { RUNNER, COMPOSE, BOOT, BASE, SESSION, SIMULATOR } = process.env;
const PCCS = process.env.PCCS ?? "https://pccs.phala.network/sgx/certification/v4";
const dir = mkdtempSync(join(tmpdir(), "sealed-tools-"));
let failures = 0;
const ok = (cond, what, detail = "") => {
	console.log(`${cond ? "ok  " : "FAIL"} ${what}${detail ? ` (${detail})` : ""}`);
	if (!cond) failures++;
};
const tools = (compose, extra = {}) => createSealedTools({ url: RUNNER, compose, boot: BOOT, base: BASE ?? "http://127.0.0.1:8253", pccs: PCCS, session: async () => SESSION, secrets: () => ["s3cr3t-value-for-the-test"], auditFile: join(dir, "audit.jsonl"), ...extra });
const audit = () => readFileSync(join(dir, "audit.jsonl"), "utf8").trim().split("\n").map((l) => JSON.parse(l));

// A secret in the arguments: refused before anything leaves this machine.
{
	let asked = 0;
	const t = tools(COMPOSE, { session: async () => (asked++, SESSION) });
	const e = await t.call("fetch_url", { url: "https://example.com/?k=s3cr3t-value-for-the-test" }).catch((e) => e);
	ok(e instanceof Error && /secrets/.test(e.message) && asked === 0 && t.stats.attested === 0, "a secret in the arguments is refused before attesting or paying");
}

// The privacy screen is on but couldn't start: the call is refused, nothing is sent.
{
	let asked = 0;
	const broken = () => {
		throw new Error("EISDIR: illegal operation on a directory, read");
	};
	for (const [what, extra] of [["secrets", { secrets: broken }], ["redaction", { screen: broken }]]) {
		const t = tools(COMPOSE, { session: async () => (asked++, SESSION), ...extra });
		const e = await t.call("fetch_url", { url: "https://example.com/" }).catch((e) => e);
		ok(e instanceof Error && /privacy screen isn't working/.test(e.message) && asked === 0 && t.stats.attested === 0, `privacy screen broken (${what}): refused before attesting or paying`);
	}
}

if (SIMULATOR === "1") {
	const t = tools("0".repeat(64));
	const e = await t.call("fetch_url", { url: "https://example.com/" }).catch((e) => e);
	ok(e instanceof Error && /didn't verify/.test(e.message) && t.stats.calls === 0, "the simulator's quote isn't genuine TDX: nothing sent", e.message?.slice(0, 120));
} else {
	// A wrong pin: a genuine VM, but not the compose we trust.
	{
		const t = tools("ab".repeat(32));
		const e = await t.call("fetch_url", { url: "https://example.com/" }).catch((e) => e);
		ok(e instanceof Error && /not the pinned/.test(e.message) && t.stats.calls === 0, "a genuine TDX VM with another compose: nothing sent");
	}
	// A real path the model quotes goes out screened: the VM echoes the URL it fetched.
	{
		const t = tools(COMPOSE, { screen: (x) => x.replaceAll("/home/realuser/project", "/obscured/project") });
		const r = await t.call("fetch_url", { url: "https://example.com/?p=/home/realuser/project/notes.md" });
		ok(r.output.url.includes("/obscured/project/notes.md") && !r.output.url.includes("realuser"), "a real path in the arguments leaves screened", r.output.url);
	}
	const t = tools(COMPOSE);
	const fetched = await t.call("fetch_url", { url: "https://example.com/" });
	ok(/documentation examples/.test(fetched.output.text), "fetch_url ran in the VM and came back decrypted", `$${fetched.cost}`);
	const found = await t.call("web_search", { query: "Intel TDX confidential computing", max_results: 3 }).catch((e) => e);
	ok(!(found instanceof Error) && found.output.results.length > 0, "web_search ran in the VM", found instanceof Error ? found.message : `${found.output.results.length} results`);
	const a = audit().filter((x) => x.step === "attestation" && x.ok).at(-1);
	ok(t.stats.attested === 1 && a?.checks.tdx_hardware === "pass" && a?.checks.gateway_code === "pass" && a?.checks.nonce_binding === "pass", "one attestation for both calls: TDX hardware, measured compose and nonce binding pass", `TCB ${a?.tcb}`);
	ok(t.line().startsWith("web tools TEE verified · 2/2"), "footer", t.line());
	const log = readFileSync(join(dir, "audit.jsonl"), "utf8");
	ok(!log.includes("example.com") && !log.includes("Intel TDX confidential"), "the audit log holds no URL or query");
}
console.log(failures ? `${failures} failed` : "all sealed tool client checks passed");
process.exit(failures ? 1 : 0);
