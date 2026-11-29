// Tool calling as text, for encrypted (TEE) chats.
//
// An encrypted request may carry only {role, content} messages, and only content is encrypted,
// so tool definitions, calls and results can't travel as API fields. Instead they travel inside
// the encrypted text: the tool list goes into the system message, the model writes calls as
// <tool_call> blocks, and results go back as <tool_result> blocks in a user message. Here pi's
// ordinary OpenAI request is turned into that form, and the model's text back into ordinary
// tool calls, so pi (and every extension) sees a normal tool-calling model.

import { randomBytes } from "node:crypto";

// The tags carry a random part, new for each run, that a quoted repo file or tool result
// cannot predict: accidental echoes of "<tool_call>" from files can't become real calls, and
// arguments containing "</tool_call>" (this very file, say) can't cut a call short. Since the
// model itself sees the active tag in its system prompt, the random suffix does not block
// prompt injection; it prevents accidental literal matches and delimiter breakout.
// The whole history is written with the current tag on every request, so a resumed session stays
// consistent; the tag changing between runs costs one prompt-cache miss.
export const TAG = `tool_call_${randomBytes(4).toString("hex")}`;
const OPEN = `<${TAG}>`;
const CLOSE = `</${TAG}>`;
const UNTAGGED_CALL = /<(?:tool_call|function_call)\b[^>]*>\s*\{[\s\S]*?\}\s*<\/(?:tool_call|function_call)>|<\|tool_call(?:_start)?\|>/i;

const textOf = (content) => {
	if (content == null) return "";
	if (typeof content === "string") return content;
	return content
		.map((p) => {
			if (p.type === "text" || typeof p.text === "string") return p.text ?? "";
			throw new Error("Encrypted (TEE) models take text only: this message has an image or a file. Pick another model for it.");
		})
		.join("\n\n");
};

// The enclave's gateway turns content that parses as a JSON array into structured content.
const safe = (s) => {
	const t = s.trim();
	if (t.startsWith("[")) {
		try {
			JSON.parse(t);
			return `Text:\n${s}`;
		} catch {}
	}
	return s;
};

function toolsSection(tools) {
	const list = tools.map((t) => ({ name: t.function?.name ?? t.name, description: t.function?.description ?? t.description, parameters: t.function?.parameters ?? t.parameters }));
	return [
		"# Tools",
		"",
		"You can use the tools below. To call one, write a block exactly like this, with valid JSON inside:",
		"",
		OPEN,
		'{"name": "TOOL_NAME", "arguments": {"ARG": "VALUE"}}',
		CLOSE,
		"",
		`Use exactly that tag, ${OPEN}, and nothing else: blocks with any other tag are ignored. You may write several blocks in one reply. After your last block, stop: the results come back in the next message as <tool_result> blocks. Never write a <tool_result> yourself, and don't put a block inside a code fence.`,
		"",
		"Available tools, with a JSON Schema for each one's arguments:",
		JSON.stringify(list),
	].join("\n");
}

const callBlock = (name, args) => `${OPEN}\n${JSON.stringify({ name, arguments: args })}\n${CLOSE}`;

const parseArgs = (s) => {
	if (s && typeof s === "object") return s;
	try {
		return JSON.parse(s || "{}");
	} catch {
		return { raw: String(s) };
	}
};

/** pi's OpenAI chat request -> text-only messages (role + content strings). */
export function toTextMessages(body) {
	const tools = body.tools ?? [];
	const names = new Map(); // tool_call id -> name
	const out = [];
	const push = (role, content) => {
		const last = out.at(-1);
		if (last && last.role === role && role !== "system") last.content += `\n\n${content}`;
		else out.push({ role, content });
	};
	const system = body.messages.filter((m) => m.role === "system" || m.role === "developer").map((m) => textOf(m.content));
	if (tools.length) system.push(toolsSection(tools));
	if (system.length) out.push({ role: "system", content: system.join("\n\n") });
	for (const m of body.messages) {
		if (m.role === "system" || m.role === "developer") continue;
		if (m.role === "assistant") {
			const parts = [textOf(m.content)];
			for (const c of m.tool_calls ?? []) {
				names.set(c.id, c.function?.name);
				parts.push(callBlock(c.function?.name, parseArgs(c.function?.arguments)));
			}
			push("assistant", parts.filter(Boolean).join("\n") || "(no text)");
		} else if (m.role === "tool") {
			const name = names.get(m.tool_call_id) ?? m.name ?? "tool";
			push("user", `<tool_result name="${name}" id="${m.tool_call_id}">\n${textOf(m.content)}\n</tool_result>`);
		} else {
			push("user", textOf(m.content));
		}
	}
	for (const m of out) m.content = safe(m.content);
	return out;
}

/**
 * Streams model text and pulls <tool_call> blocks out of it. `push(text)` returns text that is
 * safe to show now; `end()` returns what's left and the calls found.
 */
export class ToolTextParser {
	constructor() {
		this.buf = "";
		this.all = "";
		this.calls = [];
		this.inCall = false;
		this.sawCall = false;
	}

	push(text) {
		this.buf += text;
		this.all += text;
		let shown = "";
		for (;;) {
			if (!this.inCall) {
				const i = this.buf.indexOf(OPEN);
				if (i >= 0) {
					if (!this.sawCall) shown += this.buf.slice(0, i);
					this.buf = this.buf.slice(i + OPEN.length);
					this.inCall = this.sawCall = true;
					continue;
				}
				// Hold back a tail that could be the start of "<tool_call>".
				let hold = 0;
				for (let k = Math.min(OPEN.length - 1, this.buf.length); k > 0; k--) {
					if (OPEN.startsWith(this.buf.slice(-k))) {
						hold = k;
						break;
					}
				}
				if (!this.sawCall) shown += this.buf.slice(0, this.buf.length - hold);
				this.buf = this.buf.slice(this.buf.length - hold);
				return shown;
			}
			const j = this.buf.indexOf(CLOSE);
			if (j < 0) return shown;
			this.calls.push(this.parse(this.buf.slice(0, j)));
			this.buf = this.buf.slice(j + CLOSE.length);
			this.inCall = false;
		}
	}

	end() {
		let rest = "";
		if (this.inCall) this.calls.push(this.parse(this.buf)); // a reply cut off inside a block
		else if (!this.sawCall) rest = this.buf;
		this.buf = "";
		// A model that falls back on its own native tool-call format gets told the right tag and
		// can try again; plain prose mentioning "<tool_call>" is ignored, and an untagged call
		// never runs.
		if (!this.calls.length && UNTAGGED_CALL.test(this.all)) {
			this.calls.push({ name: "invalid_tool_call", arguments: { error: `Nothing ran: tool calls must be written as ${OPEN}{"name": ..., "arguments": {...}}${CLOSE}, with exactly that tag and JSON inside. Write the call again in that form.` } });
		}
		return { text: rest, calls: this.calls };
	}

	parse(raw) {
		const body = raw.trim().replace(/^```(?:json)?\s*|\s*```$/g, "");
		try {
			const v = JSON.parse(body);
			const name = v.name ?? v.tool ?? v.function?.name;
			const args = v.arguments ?? v.parameters ?? v.input ?? v.function?.arguments ?? {};
			if (typeof name === "string" && name) return { name, arguments: typeof args === "string" ? parseArgs(args) : args };
		} catch {}
		// Not valid JSON: hand it to pi as a call to a tool that doesn't exist, so the model is
		// told and can try again, instead of the turn silently ending.
		return { name: "invalid_tool_call", arguments: { error: "The <tool_call> block was not valid JSON with a name and arguments.", raw: body.slice(0, 2000) } };
	}
}
