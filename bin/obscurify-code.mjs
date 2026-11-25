#!/usr/bin/env node
// obscurify-code: pi, with Obscurify's providers and the repo firewall built in.
// Everything else is pi: its commands, flags, sessions, skills, and every pi extension or package
// (`obscurify-code install npm:<pkg>`, `-e ./ext.ts`, ~/.obscurify-code/agent/extensions/).

import { existsSync, mkdirSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";

// Our own config dir, so pi's telemetry setting, logins and sessions here are separate from a
// plain pi install. Point PI_CODING_AGENT_DIR at ~/.pi/agent to share pi's setup instead.
process.env.PI_CODING_AGENT_DIR ??= process.env.OBSCURIFY_CODE_DIR ?? join(homedir(), ".obscurify-code", "agent");
// No install/update reporting, no attribution headers, no version check against pi.dev.
process.env.PI_TELEMETRY = "0";
process.env.PI_SKIP_VERSION_CHECK = "1";
process.env.PI_SELF_UPDATE_COMMAND ??= "npm install -g github:Obscurify-ai/obscurify-code";

const dir = process.env.PI_CODING_AGENT_DIR;
const settingsFile = join(dir, "settings.json");
if (!existsSync(settingsFile)) {
	mkdirSync(dir, { recursive: true, mode: 0o700 });
	const { DEFAULT_MODEL } = await import("../src/providers.mjs");
	const unlinkable = await hasUnlinkable();
	writeFileSync(
		settingsFile,
		`${JSON.stringify(
			{
				defaultProvider: unlinkable ? "obscurify-private" : "obscurify",
				defaultModel: DEFAULT_MODEL,
				enableInstallTelemetry: false,
				// Skills shared by every agent on this machine (~/.agents/skills) describe you and
				// your setup, and their descriptions go into every system prompt. Not by default:
				// remove this line to send them.
				skills: [`!${join(homedir(), ".agents", "skills")}/**`],
			},
			null,
			2,
		)}\n`,
	);
}

const piEntry = import.meta.resolve("@earendil-works/pi-coding-agent");
const { setupCli } = await import(new URL("./cli/setup.js", piEntry).href);
const { main } = await import(piEntry);
const { default: obscurify } = await import("../src/extension.mjs");
const { installEdge } = await import("../src/edge.mjs");

setupCli();
// After pi's setup, which installs its own global fetch: ours must wrap that one. pi makes no
// request before main(); the extension re-wraps if anything swaps fetch out later.
installEdge();
process.title = "obscurify-code";
await main(process.argv.slice(2), { extensionFactories: [{ name: "obscurify", factory: obscurify }] });

async function hasUnlinkable() {
	const { spawnSync } = await import("node:child_process");
	const r = spawnSync(process.env.UNLINKABLE_BIN ?? "unlinkable-inference", ["--version"], { stdio: "ignore" });
	return r.status === 0;
}
