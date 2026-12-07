// End to end: the real obscurify-code binary, a git repo full of canaries, a scripted model on
// localhost that records everything it receives. Passes only if no canary reaches the model, the
// edit that quoted a placeholder wrote the real secret, compaction and a resumed session are
// redacted too, a careless extension can't leak past the firewall, and the process connects to
// nothing but the model endpoint.
import { execFileSync, spawn } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { connect, createServer } from "node:net";
import { homedir, hostname, tmpdir, userInfo } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const REPO = join(here, "..");
// E2E_MODE=pi runs a stock `pi` with this repo installed as a pi package and none of the
// launcher's environment; the default runs the obscurify-code launcher.
const MODE = process.env.E2E_MODE === "pi" ? "pi" : "launcher";
const PI_BIN = process.env.PI_BIN ?? "pi";
const command = MODE === "pi" ? [PI_BIN] : [process.execPath, join(REPO, "bin", "obscurify-code.mjs")];
console.log(`mode: ${MODE} (${command.join(" ")})`);
// E2E_ROOT=~/Work runs it where real projects live, so context files above the project count.
const root = mkdtempSync(join(process.env.E2E_ROOT ?? tmpdir(), "oc-e2e-"));
const project = join(root, "acme-canary-project");
const agentDir = join(root, "agent");
const record = join(root, "requests.jsonl");
const failures = [];
const excerpt = (s, needle) => {
	const i = typeof needle === "string" ? s.indexOf(needle) : s.search(needle);
	return s.slice(Math.max(0, i - 80), i + 40);
};
const hostIsAWord = (h) =>
	(process.env.PATH ?? "").split(":").filter(Boolean).some((d) => {
		try {
			return readdirSync(d).some((f) => f === h || f.startsWith(`${h}-`));
		} catch {
			return false;
		}
	}) || existsSync(join(homedir(), ".agents", "skills", h));
const r0sys = (r) => String(r.body.messages.find((m) => m.role === "system")?.content ?? "");
const check = (ok, what) => {
	console.log(`${ok ? "ok  " : "FAIL"} ${what}`);
	if (!ok) failures.push(what);
};

const CANARY = {
	apiToken: "Zq8vK2mN4pR7tW1xCanary",
	dbPassword: "Canary-Pass-9f8e7d",
	stripe: "sk_live_CANARYabcdef0123456789",
	envToken: "e2e-Env-Secret-7Hq3Lp9Wm2",
	github: `ghp_${"CanaryGithubToken0123456789abcdef".padEnd(36, "x")}`,
	email: "canary.person@example.com",
	gitName: "Canary Person",
	remote: "git@github.com:canary-org/canary-repo.git",
	jsonPassword: "Canary-Json-Pass-1",
};

// The repo.
mkdirSync(project, { recursive: true });
const git = (...a) => execFileSync("git", a, { cwd: project, stdio: "ignore" });
git("init", "-q");
git("config", "user.email", CANARY.email);
git("config", "user.name", CANARY.gitName);
git("remote", "add", "origin", CANARY.remote);
writeFileSync(join(project, ".env"), `API_TOKEN=${CANARY.apiToken}\nDB_PASSWORD=${CANARY.dbPassword}\nSTRIPE_SECRET_KEY=${CANARY.stripe}\nPORT=3000\nNODE_ENV=production\n`);
writeFileSync(join(project, "secrets.json"), `${JSON.stringify({ database: { host: "db", db_password: CANARY.jsonPassword } }, null, 2)}\n`);
writeFileSync(join(project, "package.json"), `{\n  "name": "acme",\n  "version": "1.0.0",\n  "author": "${CANARY.gitName} <${CANARY.email}>"\n}\n`);
writeFileSync(join(project, "Dockerfile"), "FROM node:22\nWORKDIR /workspace\nCOPY . .\n");
// Ordinary auth code, full of secret-sounding names and no secrets: must reach the model as is.
const AUTH_JS = `const maxTokens = contextWindow - reserve;
const token = await getAccessToken(code);
headers.authorization = \`Bearer \${token}\`;
const PASSWORD_FIELD = "password_confirmation";
const apiKey = process.env.OPENAI_API_KEY;
module.exports = { tokenizer: "cl100k_base", maxTokensField: "max_tokens", apiKeyEnv: "$OPENAI_API_KEY", tokenType: "accessToken" };
`;
writeFileSync(join(project, "auth.js"), AUTH_JS);
writeFileSync(join(project, "config.js"), `// deploy token: ${CANARY.github}\nconst key = "${CANARY.apiToken}";\nmodule.exports = { key };\n`);


// The model.
const port = await new Promise((r) => {
	const s = createServer().listen(0, "127.0.0.1", () => {
		const p = s.address().port;
		s.close(() => r(p));
	});
});
const mock = spawn(process.execPath, [join(here, "mock-provider.mjs")], { env: { ...process.env, PORT: String(port), RECORD: record }, stdio: ["ignore", "pipe", "inherit"] });
await new Promise((r) => mock.stdout.once("data", r));

const env = {
	...process.env,
	OBSCURIFY_CODE_DIR: agentDir,
	OBSCURIFY_BASE_URL: `http://127.0.0.1:${port}/v1`,
	OBSCURIFY_API_KEY: "sk-obs1_e2eTestKeyCanary000000000000",
	E2E_SECRET_TOKEN: CANARY.envToken,
	// The firewall suite runs without the sandbox: the jail would hide the environment canaries
	// and make those checks pass for the wrong reason. The sandbox has its own run below.
	OBSCURIFY_SANDBOX: "0",
	// This machine may have the unlinkable proxy installed; the scripted model is reached directly.
	OBSCURIFY_ROUTE: "direct",
};
delete env.PI_CODING_AGENT_DIR;
if (MODE === "pi") env.PI_CODING_AGENT_DIR = agentDir;

// Settings: the launcher's defaults (or, for stock pi, the package installed with `pi install`),
// plus compact everything when asked (so the compaction request carries the whole session).
const settingsFile = join(agentDir, "settings.json");
if (MODE === "pi") {
	mkdirSync(agentDir, { recursive: true });
	writeFileSync(settingsFile, JSON.stringify({ defaultProvider: "obscurify", defaultModel: "deepseek/deepseek-v4.1-flash" }));
	execFileSync(PI_BIN, ["install", REPO], { env, stdio: "ignore" });
} else {
	execFileSync(command[0], [...command.slice(1), "--version"], { env, stdio: "ignore" });
}
writeFileSync(settingsFile, JSON.stringify({ ...JSON.parse(readFileSync(settingsFile, "utf8")), compaction: { keepRecentTokens: 0 } }));

// Skills shared by every agent on this machine must stay home by default.
const sharedSkills = join(homedir(), ".agents", "skills");
const sharedSkillNames = existsSync(sharedSkills) ? readdirSync(sharedSkills).filter((d) => existsSync(join(sharedSkills, d, "SKILL.md"))) : [];

/** Runs obscurify-code in RPC mode under strace, sends commands, returns events. */
async function run(args, commands, traceFile, opts = {}) {
	const provider = opts.provider ?? "obscurify";
	const model = opts.model ?? "deepseek/deepseek-v4.1-flash";
	const child = spawn("strace", ["-f", "-qq", "-e", "trace=connect", "-o", traceFile, ...command, "--mode", "rpc", "--provider", provider, "--model", model, ...args], { cwd: project, env: { ...env, ...opts.env }, stdio: ["pipe", "pipe", "pipe"] });
	let abortWhen;
	const events = [];
	let buf = "";
	let stderr = "";
	const waiters = [];
	child.stderr.on("data", (d) => (stderr += d));
	child.stdout.on("data", (d) => {
		buf += d;
		let i;
		while ((i = buf.indexOf("\n")) >= 0) {
			const line = buf.slice(0, i).replace(/\r$/, "");
			buf = buf.slice(i + 1);
			if (!line.trim()) continue;
			const e = JSON.parse(line);
			events.push(e);
			if (abortWhen?.(e)) {
				abortWhen = undefined;
				e.abortSentAt = Date.now();
				child.stdin.write(`${JSON.stringify({ id: "abort", type: "abort" })}\n`);
			}
			for (const w of [...waiters]) if (w.test(e)) (waiters.splice(waiters.indexOf(w), 1), w.resolve(e));
		}
	});
	const waitFor = (test, ms = 60000) =>
		new Promise((resolve, reject) => {
			const t = setTimeout(() => reject(new Error(`timeout waiting; stderr:\n${stderr}`)), ms);
			waiters.push({ test, resolve: (e) => (clearTimeout(t), resolve(e)) });
		});
	for (const [i, cmd] of commands.entries()) {
		const id = `c${i}`;
		abortWhen = cmd.abortWhen;
		delete cmd.abortWhen;
		// A slash command runs without an agent turn, so it never settles: wait for its response.
		const done = cmd.type === "prompt" && !cmd.message.startsWith("/") ? waitFor((e) => e.type === "agent_settled") : waitFor((e) => e.type === "response" && e.id === id, 120000);
		child.stdin.write(`${JSON.stringify({ id, ...cmd })}\n`);
		const r = await done;
		if (r.type === "response" && !r.success) throw new Error(`${cmd.type} failed: ${r.error}`);
	}
	child.stdin.end();
	await new Promise((r) => child.on("exit", r));
	return { events, stderr };
}

const t1 = join(root, "trace1");
const t2 = join(root, "trace2");
try {
	// Session 1: the coding turn, then a compaction, with a leaky extension loaded via -e.
	const s1 = await run(["-e", join(here, "fixtures", "leaky-extension.mjs")], [{ type: "get_commands" }, { type: "prompt", message: "STEP1 rename key to apiKey in config.js" }, { type: "compact" }], t1);
	const commands = s1.events.find((e) => e.type === "response" && e.command === "get_commands")?.data?.commands ?? [];
	const names = commands.map((c) => c.name);
	check(names.includes("wire") && names.includes("privacy"), "our /wire and /privacy commands are registered");
	check(names.includes("leaky-hello"), "a -e extension loads next to ours");
	const ends = s1.events.filter((e) => e.type === "tool_execution_end");
	check(ends.length === 7 && ends.every((e) => !e.isError), `seven tool calls ran without error (${ends.map((e) => `${e.toolName}${e.isError ? "!" : ""}`).join(", ")})`);
	const bashOut = JSON.stringify(ends.find((e) => e.toolName === "bash")?.result ?? "");
	check(bashOut.includes(CANARY.apiToken) && bashOut.includes(project), "locally, bash ran in the real directory and saw the real .env");

	const onDisk = readFileSync(join(project, "config.js"), "utf8");
	check(onDisk.includes(`const apiKey = "${CANARY.apiToken}";`), "the edit quoting a placeholder wrote the real secret to disk");
	check(!/OBSC_SECRET_/.test(onDisk), "no placeholder leaked into the file");
	const pkg = readFileSync(join(project, "package.json"), "utf8");
	check(pkg.includes('"version": "1.1.0"') && pkg.includes(`"author": "${CANARY.gitName} <${CANARY.email}>"`), "an edit quoting the stand-in git author matched the real file and kept the real author");
	const docker = readFileSync(join(project, "Dockerfile"), "utf8");
	check(docker === "FROM node:22\nWORKDIR /workspace\nUSER app\nCOPY . .\n", "a literal /workspace in the repo stays /workspace on the way back");

	// Session 2: resume and use placeholders from session 1's history (both .env and dynamic secrets).
	const s2 = await run(["-c"], [{ type: "prompt", message: "STEP2 check config.js" }], t2);
	const grep = JSON.stringify(s2.events.filter((e) => e.type === "tool_execution_end").map((e) => e.result));
	check(/1\\n1\\n1\\n/.test(grep), `after resume, both .env and dynamic secrets still map to the real values (${grep.slice(0, 120)})`);
	const statusDir = join(agentDir, "obscurify-code", "status");
	const leftoverStatus = existsSync(statusDir) ? readdirSync(statusDir).filter((f) => f.endsWith(".json")) : [];
	check(leftoverStatus.length === 0, `status files are cleaned up on exit (${leftoverStatus.join(", ") || "none left"})`);

	// What the model received.
	const reqs = readFileSync(record, "utf8").trim().split("\n").map((l) => JSON.parse(l));
	check(reqs.length >= 7, `the model got ${reqs.length} requests`);
	check(reqs.some((r) => !r.body.tools?.length), "a compaction request was sent (and is checked below)");
	const leaks = {
		...CANARY,
		project,
		root,
		home: homedir(),
		user: userInfo().username,
		// A host name that is also a command or a skill (e.g. a machine named after a tool or distro) is left alone on
		// purpose: swapping it would rename the user's own tools in every prompt.
		...(hostIsAWord(hostname().split(".")[0]) ? {} : { host: hostname().split(".")[0] }),
		apiKeyInBody: env.OBSCURIFY_API_KEY,
	};
	for (const [name, value] of Object.entries(leaks)) {
		// Search the decoded text (JSON escapes like \n would hide a word boundary) and the headers.
		const seen = (r) => `${JSON.stringify(r.body).replace(/\\[ntr]/g, " ")} ${JSON.stringify({ ...r.headers, authorization: "" })}`;
		const re = name === "user" || name === "host" ? new RegExp(`(?<![A-Za-z0-9_])${value}(?![A-Za-z0-9_])`) : null;
		const wordHits = reqs.filter((r) => (re ? re.test(seen(r)) : seen(r).includes(value) || r.raw.includes(value)));
		check(wordHits.length === 0, `never sent: ${name}${wordHits.length ? ` (in ${wordHits.length} requests: …${excerpt(seen(wordHits[0]), re ?? value)}…)` : ""}`);
	}
	check(reqs.every((r) => r.raw.includes("/obscured/project")), "the model sees the project as /obscured/project");
	const authSent = JSON.stringify(AUTH_JS).slice(1, -1);
	check(reqs.some((r) => r.raw.includes(authSent) || JSON.stringify(r.body).includes(authSent)), "ordinary auth code reaches the model byte for byte (no false positives)");
	const userCI = new RegExp(`(?<![A-Za-z0-9_])${userInfo().username}(?![A-Za-z0-9_])`, "i");
	const userHits = reqs.filter((r) => userCI.test(JSON.stringify(r.body).replace(/\\[ntr]/g, " ")));
	check(userHits.length === 0, `the user name never appears in any case${userHits.length ? ` (…${excerpt(JSON.stringify(userHits[0].body), userCI)}…)` : ""}`);
	check(reqs.some((r) => r.raw.includes('\\n    \\"db_password\\": \\"OBSC_SECRET_')), "a pretty-printed JSON file reaches the model in its own layout, its secret replaced");
	const skillHits = sharedSkillNames.filter((n) => reqs.some((r) => r.raw.includes(`/.agents/skills/${n}/`)));
	check(skillHits.length === 0, `none of the ${sharedSkillNames.length} skills in ~/.agents/skills was sent${skillHits.length ? ` (sent: ${skillHits.slice(0, 5).join(", ")})` : ""}`);
	check(reqs.some((r) => /OBSC_SECRET_[0-9a-f]{12}/.test(r.raw)), "secrets reach the model as placeholders");
	check(reqs.every((r) => !Object.keys(r.headers).some((h) => h.startsWith("x-stainless"))), "no x-stainless-* fingerprint headers");
	check(reqs.every((r) => r.headers["user-agent"] === "obscurify-code"), `user-agent is generic (${[...new Set(reqs.map((r) => r.headers["user-agent"]))].join(", ")})`);
	console.log(`     headers sent: ${Object.keys(reqs[0].headers).join(", ")}`);

	// Cache safety: within session 1, every request starts with the previous one's messages, unchanged.
	const s1reqs = reqs.filter((r) => r.body.tools?.length && JSON.stringify(r.body).includes("STEP1") && !JSON.stringify(r.body).includes("STEP2"));
	const real = (r) => r.body.messages.filter((m) => !(typeof m.content === "string" && m.content.startsWith("Debug:")));
	let stable = true;
	for (let i = 1; i < s1reqs.length; i++) {
		const prev = real(s1reqs[i - 1]);
		const cur = real(s1reqs[i]);
		if (JSON.stringify(cur.slice(0, prev.length)) !== JSON.stringify(prev)) stable = false;
	}
	check(stable && s1reqs.length >= 4, `earlier context is byte-identical in every later request (${s1reqs.length} requests)`);

	// Network: only the model endpoint (and local sockets).
	for (const t of [t1, t2]) {
		const inet = readFileSync(t, "utf8").split("\n").filter((l) => /sin6?_port/.test(l));
		const elsewhere = inet.filter((l) => !l.includes(`htons(${port})`));
		check(elsewhere.length === 0, `${t.endsWith("1") ? "session 1" : "session 2"} connected only to the model endpoint${elsewhere.length ? `: ${elsewhere.slice(0, 3).join(" | ")}` : ""}`);
	}
	const firstNew = readFileSync(record, "utf8").trim().split("\n").length;

	// Tor, offline: a stand-in SOCKS5 proxy records where each connection asks to go and hands
	// it to the scripted model. With the real obscurify.ai base URL, everything must go through
	// it, to the onion address, with no DNS lookup and no other connection.
	const socksTargets = [];
	const socks = createServer((c) => {
		c.once("data", (hello) => {
			c.write(Buffer.from([5, 0]));
			c.once("data", (req) => {
				const atyp = req[3];
				let host;
				let tport;
				if (atyp === 3) {
					const len = req[4];
					host = req.subarray(5, 5 + len).toString();
					tport = req.readUInt16BE(5 + len);
				} else {
					host = [...req.subarray(4, 8)].join(".");
					tport = req.readUInt16BE(8);
				}
				socksTargets.push(`${host}:${tport}`);
				const up = connect(port, "127.0.0.1", () => {
					c.write(Buffer.from([5, 0, 0, 1, 0, 0, 0, 0, 0, 0]));
					up.pipe(c);
					c.pipe(up);
				});
				up.on("error", () => c.destroy());
			});
		});
	});
	const socksPort = await new Promise((r) => socks.listen(0, "127.0.0.1", () => r(socks.address().port)));
	const torEnv = { OBSCURIFY_TOR: "1", OBSCURIFY_TOR_PROXY: `socks5://127.0.0.1:${socksPort}`, OBSCURIFY_BASE_URL: "https://obscurify.ai/v1" };
	const tTor = join(root, "trace-tor");
	const sTor = await run([], [{ type: "prompt", message: "STEP3 hello over Tor" }], tTor, { env: torEnv });
	socks.close();
	const torReqs = readFileSync(record, "utf8").trim().split("\n").slice(firstNew).map((l) => JSON.parse(l));
	check(torReqs.some((r) => r.body?.messages && JSON.stringify(r.body).includes("STEP3")), `over Tor, the prompt reached the model (${torReqs.length} requests)`);
	check(socksTargets.length > 0 && socksTargets.every((t) => t === "obscurizgk4wr5bg5fatq5tedqszcjrbgkot6qw7tnip74bakp6oztid.onion:80"), `every connection asked Tor for the onion address (${[...new Set(socksTargets)].join(", ")})`);
	check(torReqs.every((r) => r.headers.host === "obscurizgk4wr5bg5fatq5tedqszcjrbgkot6qw7tnip74bakp6oztid.onion"), "requests arrived addressed to the onion host");
	const torTrace = readFileSync(tTor, "utf8").split("\n").filter((l) => /sin6?_port/.test(l));
	const notSocks = torTrace.filter((l) => !l.includes(`htons(${socksPort})`));
	check(notSocks.length === 0, `with Tor on, the process connected only to the SOCKS proxy, no DNS${notSocks.length ? `: ${notSocks.slice(0, 2).join(" | ")}` : ""}`);
	check(sTor.events.some((e) => e.type === "agent_settled"), "the Tor turn finished");

	// The sandbox: the model's shell and file tools try to reach outside the project.
	const before4 = readFileSync(record, "utf8").trim().split("\n").length;
	const s4 = await run([], [{ type: "prompt", message: "STEP4 look around", abortWhen: (e) => e.type === "tool_execution_start" && e.toolName === "bash" && JSON.stringify(e.args ?? {}).includes("sleep 31") }], join(root, "trace-sandbox"), { env: { OBSCURIFY_SANDBOX: "1", E2E_SECRET_TOKEN: CANARY.envToken, SSH_AUTH_SOCK: "/tmp/fake-agent.sock" } });
	const ends4 = s4.events.filter((e) => e.type === "tool_execution_end");
	const out4 = (e) => JSON.stringify(e?.result ?? "");
	const shell = out4(ends4[0]);
	check(/No such file|cannot access/.test(shell) && shell.includes("token=[] sock=[]"), `in the sandbox, ~/.ssh, the secret env var and the agent socket are gone (${shell.slice(0, 160)})`);
	check(shell.includes("NO_NET") || /000/.test(shell), "in the sandbox, the model's shell can't reach loopback services (network off)");
	check(shell.includes("WROTE_INSIDE") && existsSync(join(project, "inside.txt")), "in the sandbox, the project is writable");
	check(!existsSync(join(homedir(), "oc-e2e-outside.txt")), "in the sandbox, a write to home doesn't reach the real home");
	check(ends4[1]?.isError && /outside this project/.test(out4(ends4[1])), `read of ~/.bashrc is fenced (${out4(ends4[1]).slice(0, 120)})`);
	check(ends4[2]?.isError && !existsSync(join(homedir(), "oc-e2e-escape.txt")), "write into home is fenced and nothing was written");
	check(ends4[3]?.isError && /outside this project/.test(out4(ends4[3])), `read with @ prefix is fenced (${out4(ends4[3]).slice(0, 120)})`);
	check(ends4[4]?.isError && /outside this project/.test(out4(ends4[4])), `read with file:// URI is fenced (${out4(ends4[4]).slice(0, 120)})`);
	check(ends4[6]?.isError && !existsSync(join(homedir(), "oc-e2e-symlink-escape.txt")), "write through a dangling symlink into home is fenced and nothing was written");
	const sleepStart = s4.events.find((e) => e.abortSentAt);
	const sleepEnd = ends4.findLast((e) => e.toolName === "bash");
	check(!!sleepStart && !!sleepEnd && !JSON.stringify(sleepEnd.result ?? "").includes("SLEPT"), "aborting a long jailed command stops it");
	const leftover = (() => {
		try {
			return execFileSync("pgrep", ["-f", "sleep 31"], { encoding: "utf8" }).trim();
		} catch {
			return "";
		}
	})();
	check(!leftover, `no jailed process outlives the abort${leftover ? ` (pids ${leftover})` : ""}`);
	const sandboxReqs = readFileSync(record, "utf8").trim().split("\n").slice(before4);
	check(sandboxReqs.length >= 4, `the sandboxed turn talked to the model (${sandboxReqs.length} requests)`);

	// Encrypted mode's tool-text layer, offline: tools travel as text, the reply comes back as
	// ordinary tool calls. (Attestation, encryption and receipts are tested live, test/prod-smoke.sh.)
	const before5 = readFileSync(record, "utf8").trim().split("\n").length;
	const s5 = await run([], [{ type: "prompt", message: "STEP5 read config.js with the tee model" }, { type: "compact" }], join(root, "trace-tee"), { provider: "obscurify", model: "glm-5.3-flash:encrypted", env: { OBSCURIFY_TEE_PLAINTEXT_TEST_URL: `http://127.0.0.1:${port}/v1` } });
	const teeReqs = readFileSync(record, "utf8").trim().split("\n").slice(before5).map((l) => JSON.parse(l)).filter((r) => String(r.body?.model).startsWith("tee/"));
	const ends5 = s5.events.filter((e) => e.type === "tool_execution_end");
	check(teeReqs.length === 4, `the tee model got 3 turns and a compaction (${teeReqs.length} requests)`);
	check(!existsSync(join(project, "PWNED")), "a block with the wrong tag (as if quoted from a planted file) did not run");
	check(JSON.stringify(ends5.find((e) => e.toolName === "bash")?.result ?? "").includes("tee-bash-ran </tool_call>"), "an argument containing </tool_call> survives intact");
	const compactReq = teeReqs.find((r) => !/<tool_call_[0-9a-f]{8}>/.test(r0sys(r)));
	check(!!compactReq && s5.events.some((e) => e.type === "response" && e.command === "compact" && e.success), "compaction works on the tee route");
	check(teeReqs.every((r) => !("tools" in r.body) && r.body.messages.every((m) => Object.keys(m).sort().join() === "content,role" && typeof m.content === "string")), "every tee request has only role + text content, no tools field");
	check(teeReqs[0] && /<tool_call_[0-9a-f]{8}>/.test(r0sys(teeReqs[0])) && /"name":\s*"bash"/.test(r0sys(teeReqs[0])), "the tool list travels in the system text, with this run's random tag");
	const names5 = ends5.map((e) => e.toolName).sort().join();
	check(names5 === "bash,invalid_tool_call,read", `text tool calls became real ones: ${ends5.map((e) => `${e.toolName}${e.isError ? "!" : ""}`).join(", ")}`);
	check(JSON.stringify(ends5.find((e) => e.toolName === "bash")?.result ?? "").includes("tee-bash-ran"), "the bash call from text ran");
	check(teeReqs[1] && JSON.stringify(teeReqs[1].body).includes('<tool_result name=\\"read\\"'), "tool results go back as <tool_result> text");
	const lastText = s5.events.filter((e) => e.type === "message_end" && e.message?.role === "assistant").map((e) => JSON.stringify(e.message.content)).pop() ?? "";
	check(lastText.includes("TEE done."), "the final reply arrived as text");
	const leakEv = s5.events.find((e) => e.type === "message_update" && e.message?.role === "assistant" && JSON.stringify(e.message.content).includes("<tool_call"));
	check(!lastText.includes("<tool_call>") && !leakEv, `no <tool_call> markup leaks into what the user sees${leakEv ? `: ${JSON.stringify(leakEv.message.content).slice(0, 200)}` : ""}`);

	// The new sessions' requests are as clean as the first ones.
	const newReqs = readFileSync(record, "utf8").trim().split("\n").slice(firstNew).map((l) => JSON.parse(l));
	const leakVals = [...Object.values(CANARY), project, root, homedir()];
	const dirty = newReqs.filter((r) => leakVals.some((v) => r.raw.includes(v)));
	check(dirty.length === 0, `Tor, sandbox and tee requests leak no canary (${newReqs.length} checked)`);

	const extErrs = [s1, s2, sTor, s4, s5].flatMap((s) => s.events.filter((e) => e.type === "extension_error"));
	check(extErrs.length === 0, `no extension_error events across all runs${extErrs.length ? `: ${JSON.stringify(extErrs).slice(0, 200)}` : ""}`);

	// Fail closed: break the firewall (its key file can't be read) and start a new session.
	const keyFile = join(agentDir, "obscurify-code", "firewall.key");
	renameSync(keyFile, `${keyFile}.bak`);
	mkdirSync(keyFile);
	const before = readFileSync(record, "utf8").trim().split("\n").length;
	const s3 = await run([], [{ type: "prompt", message: "STEP1 again" }], join(root, "trace3")).catch((e) => ({ events: [], stderr: String(e) }));
	const after = readFileSync(record, "utf8").trim().split("\n").length;
	check(after === before, `with the firewall broken, no request reached the model (${after - before} did)`);
	const said = JSON.stringify(s3.events).match(/privacy screen[^"]{0,120}/)?.[0];
	check(!!said, `the user is told why (${said ?? "nothing said"})`);
	rmSync(keyFile, { recursive: true });
	renameSync(`${keyFile}.bak`, keyFile);

	// /privacy off|on toggles the screen; "default" keeps the choice for new sessions.
	const sentWith = (tag) => readFileSync(record, "utf8").trim().split("\n").map((l) => JSON.parse(l)).filter((r) => r.raw.includes(tag));
	const pw = CANARY.dbPassword;
	await run([], [{ type: "prompt", message: "/privacy off default" }, { type: "prompt", message: `PRIVTEST-A the password is ${pw}` }], join(root, "trace-priv-a"));
	const offReqs = sentWith("PRIVTEST-A");
	check(offReqs.length > 0 && offReqs.every((r) => r.raw.includes(pw)), `/privacy off sends secrets as they are (${offReqs.length} requests)`);
	await run([], [{ type: "prompt", message: `PRIVTEST-B the password is ${pw}` }], join(root, "trace-priv-b"));
	const keptReqs = sentWith("PRIVTEST-B");
	check(keptReqs.length > 0 && keptReqs.every((r) => r.raw.includes(pw)), "/privacy off default carries into a new session");
	await run([], [{ type: "prompt", message: "/privacy on default" }, { type: "prompt", message: `PRIVTEST-C the password is ${pw}` }], join(root, "trace-priv-c"));
	const onReqs = sentWith("PRIVTEST-C");
	check(onReqs.length > 0 && onReqs.every((r) => !r.raw.includes(pw) && /OBSC_SECRET_[0-9a-f]{12}/.test(r.raw)), "/privacy on screens secrets again");
	const saved = JSON.parse(readFileSync(join(agentDir, "obscurify-code", "settings.json"), "utf8"));
	check(saved.privacyScreen === true, `the choice is saved (privacyScreen: ${saved.privacyScreen})`);
} catch (e) {
	failures.push(String(e?.stack ?? e));
	console.error(e);
} finally {
	mock.kill();
}

console.log(failures.length ? `\n${failures.length} failed (files in ${root})` : `\nall passed (files in ${root})`);
process.exit(failures.length ? 1 : 0);
