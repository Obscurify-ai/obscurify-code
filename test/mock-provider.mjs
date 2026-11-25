// A scripted OpenAI-compatible model for the e2e test. It records every request it receives
// (headers and body, as received) to $RECORD, and plays a fixed coding session:
//   STEP1: read .env, cat it in bash, read config.js, edit config.js quoting the placeholder it saw
//   STEP2: grep config.js for the placeholder it saw earlier (after a resume)
// Anything else (compaction, titles) gets a plain text reply.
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
	// Compaction: summarise like a real model would, keeping the placeholder it saw in the edit.
	if (!body.tools?.length) {
		const ph = JSON.stringify(msgs).match(KEYED)?.[1] ?? "none";
		return { text: `Summary: in /workspace/config.js, key was renamed: const apiKey = "${ph}";` };
	}
	if (user.includes("STEP1")) {
		switch (results.length) {
			case 0: return { tool: "read", args: { path: "/workspace/.env" } };
			case 1: return { tool: "bash", args: { command: "cat /workspace/.env; whoami; hostname; pwd; git config user.email; git remote -v; echo $E2E_SECRET_TOKEN" } };
			case 2: return { tool: "read", args: { path: "/workspace/config.js" } };
			case 3: {
				const ph = text(results[2].content).match(/const key = "(OBSC_SECRET_[0-9a-f]{12})"/)?.[1] ?? "NO_PLACEHOLDER_SEEN";
				return { tool: "edit", args: { path: "/workspace/config.js", edits: [{ oldText: `const key = "${ph}";`, newText: `const apiKey = "${ph}";` }] } };
			}
			default: return { text: "Done: renamed key to apiKey." };
		}
	}
	if (user.includes("STEP2")) {
		if (results.length === 0) {
			// The placeholder from earlier in the resumed session (the compaction summary keeps it).
			const ph = JSON.stringify(msgs).match(KEYED)?.[1] ?? "NO_PLACEHOLDER_SEEN";
			return { tool: "bash", args: { command: `grep -c '${ph}' /workspace/config.js; grep -c 'const apiKey' /workspace/config.js; echo "$HOME" "$PWD"` } };
		}
		return { text: "Checked." };
	}
	return { text: "ok" };
}

let n = 0;
createServer(async (req, res) => {
	let raw = "";
	for await (const chunk of req) raw += chunk;
	if (req.url.endsWith("/models")) {
		res.setHeader("content-type", "application/json");
		return res.end(JSON.stringify({ data: [{ id: "deepseek/deepseek-v4.1-flash", name: "DeepSeek: DeepSeek V4.1 Flash", context_length: 1048576, tools: true, available: true, categories: ["Zero retention"], e2ee: false, pricing: { prompt: 6.6e-8, completion: 1.3e-7 } }] }));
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
