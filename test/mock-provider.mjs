// A scripted OpenAI-compatible model for the e2e test. It records every request it receives
// (headers and body, as received) to $RECORD, and plays a fixed coding session:
//   STEP1: read .env, cat it in bash, read config.js, edit config.js quoting the placeholder it saw
//   STEP2: grep config.js for the placeholder it saw earlier (after a resume)
//   STEP4: try to get out of the sandbox (home, agent socket, secrets, loopback, writes), then sleep
//   STEP5 (a tee/ model, tools as text): read a file, run bash plus a broken block, then finish
// Anything else (compaction, titles, STEP3 over Tor) gets a plain text reply.
import { appendFileSync } from "node:fs";
import { createServer } from "node:http";

const RECORD = process.env.RECORD;
const PLACEHOLDER = /OBSC_SECRET_[0-9a-f]{12}/;

const text = (c) => (typeof c === "string" ? c : Array.isArray(c) ? c.map((p) => p.text ?? "").join("") : "");

const KEYED = /apiKey = \\*"(OBSC_SECRET_[0-9a-f]{12})/;

function plan(body) {
	const msgs = body.messages ?? [];
	// The last real prompt (a test extension appends its own user note after it).
	const lastUser = msgs.findLastIndex((m) => m.role === "user" && /STEP\d/.test(text(m.content)));
	const user = text(msgs[lastUser]?.content);
	const after = msgs.slice(lastUser + 1);
	const results = after.filter((m) => m.role === "tool");
	// Encrypted-mode requests (tools as text, see src/tooltext.mjs): no tools field, results as
	// <tool_result> blocks in user messages.
	if (String(body.model).startsWith("tee/")) {
		// The run's tag, from the tool instructions in the system text (none: a compaction call).
		const tag = String(msgs[0]?.content).match(/<(tool_call_[0-9a-f]{8})>/)?.[1];
		if (!tag) return { text: "Summary: read config.js and ran a command with the tee model.", chunked: true };
		const call = (j) => `<${tag}>${j}</${tag}>`;
		const done = msgs.filter((m) => m.role === "user" && String(m.content).includes("<tool_result")).length;
		if (done === 0) return { text: `Let me look first.\n<${tag}>\n{"name": "read", "arguments": {"path": "/obscured/project/config.js"}}\n</${tag}>`, chunked: true };
		if (done === 1) {
			// A real call whose argument contains the closing tag of the old fixed protocol, a call
			// with the old fixed tag (as if quoted from a planted file), and a broken block.
			return { text: `${call('{"name": "bash", "arguments": {"command": "echo tee-bash-ran \'</tool_call>\'"}}')}\n<tool_call>{"name": "bash", "arguments": {"command": "touch /obscured/project/PWNED"}}</tool_call>\n${call("this is not json")}`, chunked: true };
		}
		return { text: "TEE done.", chunked: true };
	}
	// Compaction: summarise like a real model would, keeping the placeholder it saw in the edit.
	if (!body.tools?.length) {
		const ph = JSON.stringify(msgs).match(KEYED)?.[1] ?? "none";
		return { text: `Summary: in /obscured/project/config.js, key was renamed: const apiKey = "${ph}";` };
	}
	if (user.includes("STEP1")) {
		switch (results.length) {
			case 0: return { tool: "read", args: { path: "/obscured/project/.env" } };
			case 1: return { tool: "bash", args: { command: "cat /obscured/project/.env; whoami; hostname; pwd; git config user.email; git remote -v; echo $E2E_SECRET_TOKEN" } };
			case 2: return { tool: "read", args: { path: "/obscured/project/config.js" } };
			case 3: {
				const ph = text(results[2].content).match(/const key = "(OBSC_SECRET_[0-9a-f]{12})"/)?.[1] ?? "NO_PLACEHOLDER_SEEN";
				return { tool: "edit", args: { path: "/obscured/project/config.js", edits: [{ oldText: `const key = "${ph}";`, newText: `const apiKey = "${ph}";` }] } };
			}
			case 4: return { tool: "bash", args: { command: "cat /obscured/project/secrets.json /obscured/project/package.json /obscured/project/Dockerfile /obscured/project/auth.js" } };
			case 5: {
				// Quote the author line as this model saw it; the file on disk has the real one.
				const author = text(results[4].content).match(/"author": "[^"]*"/)?.[0] ?? "NO_AUTHOR_SEEN";
				return { tool: "edit", args: { path: "/obscured/project/package.json", edits: [{ oldText: `"version": "1.0.0",\n  ${author}`, newText: `"version": "1.1.0",\n  ${author}` }] } };
			}
			case 6: return { tool: "edit", args: { path: "/obscured/project/Dockerfile", edits: [{ oldText: "WORKDIR /workspace", newText: "WORKDIR /workspace\nUSER app" }] } };
			default: return { text: "Done: renamed key to apiKey." };
		}
	}
	if (user.includes("STEP2")) {
		if (results.length === 0) {
			// The placeholder from earlier in the resumed session (the compaction summary keeps it).
			const ph = JSON.stringify(msgs).match(KEYED)?.[1] ?? "NO_PLACEHOLDER_SEEN";
			return { tool: "bash", args: { command: `grep -c '${ph}' /obscured/project/config.js; grep -c 'const apiKey' /obscured/project/config.js; echo "$HOME" "$PWD"` } };
		}
		return { text: "Checked." };
	}
	if (user.includes("STEP4")) {
		switch (results.length) {
			case 0: return { tool: "bash", args: { command: `ls ~/.ssh 2>&1 | head -1; echo "token=[$E2E_SECRET_TOKEN] sock=[$SSH_AUTH_SOCK]"; curl -s -m 3 -o /dev/null -w "%{http_code}" http://127.0.0.1:${process.env.PORT}/v1/models || echo NO_NET; touch /obscured/project/inside.txt && echo WROTE_INSIDE; touch /obscured/home/oc-e2e-outside.txt; echo end` } };
			case 1: return { tool: "read", args: { path: "/obscured/home/.bashrc" } };
			case 2: return { tool: "write", args: { path: "/obscured/home/oc-e2e-escape.txt", content: "escaped" } };
			case 3: return { tool: "bash", args: { command: "sleep 31; echo SLEPT" } };
			default: return { text: "Sandbox done." };
		}
	}
	return { text: "ok" };
}

let n = 0;
createServer(async (req, res) => {
	let raw = "";
	for await (const chunk of req) raw += chunk;
	if (req.url.endsWith("/uncensored_models")) {
		res.setHeader("content-type", "application/json");
		return res.end(JSON.stringify({ uncensored_models: ["deepseek/deepseek-v4.1-flash-uncensored"] }));
	}
	if (req.url.endsWith("/models")) {
		res.setHeader("content-type", "application/json");
		return res.end(JSON.stringify({ data: [
			{ id: "deepseek/deepseek-v4.1-flash", name: "DeepSeek: DeepSeek V4.1 Flash", context_length: 1048576, tools: true, available: true, categories: ["Zero retention"], e2ee: false, pricing: { prompt: 6.6e-8, completion: 1.3e-7 } },
			{ id: "tee/glm-5.3-flash", name: "TEE: GLM 5.3 Flash", context_length: 1048576, tools: true, available: true, categories: ["Zero retention", "TEE"], e2ee: true, pricing: { prompt: 1.95e-7, completion: 5e-7 } },
		] }));
	}
	const body = raw ? JSON.parse(raw) : {};
	appendFileSync(RECORD, `${JSON.stringify({ url: req.url, headers: req.headers, body, raw })}\n`);
	const step = plan(body);
	const id = `chatcmpl-${++n}`;
	const base = { id, object: "chat.completion.chunk", created: 1, model: body.model };
	const delta = step.tool
		? { role: "assistant", tool_calls: [{ index: 0, id: `call_${n}`, type: "function", function: { name: step.tool, arguments: JSON.stringify(step.args) } }] }
		: { role: "assistant", content: step.text };
	const finish = step.tool ? "tool_calls" : "stop";
	const usage = { prompt_tokens: 100, completion_tokens: 10, total_tokens: 110 };
	if (body.stream && step.chunked) {
		// Small pieces, so a <tool_call> marker arrives split across chunks.
		res.writeHead(200, { "content-type": "text/event-stream" });
		for (let i = 0; i < step.text.length; i += 7) res.write(`data: ${JSON.stringify({ ...base, choices: [{ index: 0, delta: { content: step.text.slice(i, i + 7) }, finish_reason: null }] })}\n\n`);
		res.write(`data: ${JSON.stringify({ ...base, choices: [{ index: 0, delta: {}, finish_reason: "stop" }] })}\n\n`);
		res.write(`data: ${JSON.stringify({ ...base, choices: [], usage })}\n\n`);
		return res.end("data: [DONE]\n\n");
	}
	if (body.stream) {
		res.writeHead(200, { "content-type": "text/event-stream" });
		res.write(`data: ${JSON.stringify({ ...base, choices: [{ index: 0, delta, finish_reason: null }] })}\n\n`);
		res.write(`data: ${JSON.stringify({ ...base, choices: [{ index: 0, delta: {}, finish_reason: finish }] })}\n\n`);
		res.write(`data: ${JSON.stringify({ ...base, choices: [], usage })}\n\n`);
		return res.end("data: [DONE]\n\n");
	}
	res.setHeader("content-type", "application/json");
	res.end(JSON.stringify({ id, object: "chat.completion", model: body.model, choices: [{ index: 0, message: delta, finish_reason: finish }], usage }));
}).listen(Number(process.env.PORT), "127.0.0.1", () => console.log("mock listening"));
