// End to end: the real obscurify-code binary, a git repo full of canaries, a scripted model on
// localhost that records everything it receives. Passes only if no canary reaches the model, the
// edit that quoted a placeholder wrote the real secret, compaction and a resumed session are
// redacted too, a careless extension can't leak past the firewall, and the process connects to
// nothing but the model endpoint.
import { execFileSync, spawn } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:net";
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
async function run(args, commands, traceFile) {
	const child = spawn("strace", ["-f", "-qq", "-e", "trace=connect", "-o", traceFile, ...command, "--mode", "rpc", "--provider", "obscurify", "--model", "deepseek/deepseek-v4.1-flash", ...args], { cwd: project, env, stdio: ["pipe", "pipe", "pipe"] });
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
		const done = cmd.type === "prompt" ? waitFor((e) => e.type === "agent_settled") : waitFor((e) => e.type === "response" && e.id === id, 120000);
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

	// Session 2: resume and use the placeholder from session 1's history.
	const s2 = await run(["-c"], [{ type: "prompt", message: "STEP2 check config.js" }], t2);
	const grep = JSON.stringify(s2.events.filter((e) => e.type === "tool_execution_end").map((e) => e.result));
	check(/1\\n1\\n/.test(grep), `after resume, the old placeholder still maps to the real secret (${grep.slice(0, 120)})`);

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
		host: hostname().split(".")[0],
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
	// Fail closed: break the firewall (its key file can't be read) and start a new session.
	const keyFile = join(agentDir, "obscurify-code", "firewall.key");
	renameSync(keyFile, `${keyFile}.bak`);
	mkdirSync(keyFile);
	const before = readFileSync(record, "utf8").trim().split("\n").length;
	const s3 = await run([], [{ type: "prompt", message: "STEP1 again" }], join(root, "trace3")).catch((e) => ({ events: [], stderr: String(e) }));
	const after = readFileSync(record, "utf8").trim().split("\n").length;
	check(after === before, `with the firewall broken, no request reached the model (${after - before} did)`);
	const said = JSON.stringify(s3.events).match(/firewall[^"]{0,120}/)?.[0];
	check(!!said, `the user is told why (${said ?? "nothing said"})`);
	rmSync(keyFile, { recursive: true });
	renameSync(`${keyFile}.bak`, keyFile);
} catch (e) {
	failures.push(String(e?.stack ?? e));
	console.error(e);
} finally {
	mock.kill();
}

console.log(failures.length ? `\n${failures.length} failed (files in ${root})` : `\nall passed (files in ${root})`);
process.exit(failures.length ? 1 : 0);
