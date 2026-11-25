# obscurify-code

A coding agent that keeps your machine out of the prompt. It is [pi](https://pi.dev) with three things built in:

- **Obscurify's models**: 300+ tool-calling models behind one account that is just a random code (no email, phone or password), funded by card, Monero, Bitcoin or Lightning.
- **Unlinkable sessions**: through the local `unlinkable-inference` proxy, each conversation is paid from a wallet of blind-signed vouchers with its own session secret. The server can't tell which account a chat came from or which other chats it goes with.
- **A repo firewall**: the model sees your project as `/obscured/project` and your secrets as placeholders. Tool calls are translated back before they run, so edits still land on the real files and the real values.

Everything else is pi: the TUI, sessions, `/tree`, compaction, skills, prompt templates, themes and **every pi extension and package**.

## Install

```bash
npm install -g github:Obscurify-ai/obscurify-code
obscurify-code
```

You need Node 20.19+. For unlinkable sessions, also run `cargo install unlinkable-inference-cli`. Without it, obscurify-code uses your API key directly.

No account yet? Run `npx -y @obscurify/cli signup`. It makes the account code on your machine and prints an API key (`sk-obs1_...`). Give the key to obscurify-code with `/login` or with `OBSCURIFY_API_KEY`.

## Routes

| Provider | What the server can link |
|---|---|
| `obscurify-private` (default when `unlinkable-inference` is installed) | Nothing to your account: a fresh session secret per conversation, paid with blind vouchers |
| `obscurify` | Requests to your account (the API key), not to your identity |

Pick one with `/model`. The footer shows the current route and what the model's own route promises. For example, `unlinkable · zero retention · firewall on (14 hidden)`. "Zero retention" and "TEE" come from each model's categories in `/v1/models`. TEE models are marked `TEE host (not verified here)`, because this version doesn't check attestation itself yet (see below).

Other pi providers still work, and the firewall applies to them too. The footer then names the provider and says it isn't Obscurify.

## The firewall

The firewall rewrites every model request on its way out:

| On your machine | What the model sees |
|---|---|
| the project directory | `/obscured/project` |
| your home directory | `/obscured/home` |
| your user name, host name | `obscured-user`, `obscured-host` |
| git `user.name`, `user.email` | `Obscured User`, `obscured-user@example.invalid` |
| git remote URLs, secrets | `OBSC_SECRET_<12 hex>` |

Every stand-in is text that doesn't turn up in ordinary code, and every swap can be undone. So translating back never rewrites something that was really in your repo (a Dockerfile's `WORKDIR /workspace` stays as it is), and a file the model writes gets your real git author. Generic user names such as `root`, `node` or `runner` are left alone, because they say nothing about you and swapping them would rewrite ordinary words.

**What counts as a secret:**
- values in `.env` files in the project
- environment variables with secret-looking names
- anything that reads like `PASSWORD=` or `api_key:`
- known key formats: `sk-`, `sk_live_`, `ghp_`, `github_pat_`, AWS, Slack, Google, npm, Hugging Face, JWTs, PEM private keys, passwords in URLs and Obscurify vouchers

It goes over the whole request: tool results, bash output, file contents, your own messages, `AGENTS.md`, the system prompt and whatever other extensions add. It runs in two places:
- **pi's payload hook**, after every other extension
- **the process's `fetch`**, which catches model calls pi doesn't send through the hook. Compaction summaries are one. The e2e test checks that they're covered.

It fails closed. If the firewall can't start, model requests are refused, not sent unredacted.

**Coming back**, tool calls are translated before they run. `edit` on `/obscured/project/config.js` replacing `OBSC_SECRET_…` writes the real secret into the real file. `bash` with `curl -H "Authorization: Bearer OBSC_SECRET_…"` runs with the real token.

**On disk, nothing changes.** Sessions keep the real text.

**Shared skills stay home.** Skills in `~/.agents/skills` (shared by every agent on the machine) describe you and your setup, and pi puts their descriptions in every system prompt. A new obscurify-code config excludes them. To send them, delete the `skills` line from `~/.obscurify-code/agent/settings.json`. `/privacy` lists every context file and skill that is sent.

**Placeholders are keyed per session.** The same secret always gets the same placeholder in one session, so earlier context is byte-identical from request to request and the provider's prompt cache keeps working. In two sessions it gets two different placeholders, so it can't link them.

**The headers are cleaned too.** pi's install telemetry and version check are off. The headers provider SDKs add (OS, CPU architecture, runtime version) are stripped at the process edge. The user agent is just `obscurify-code`.

**Know its limits:**
- It is pattern matching, not magic. A secret with no recognisable shape, in a file that isn't `.env`, under a name that doesn't say "secret", gets through. `/wire` lets you check.
- The firewall hides paths and secrets, not meaning. If you write your name, or a context file such as an `AGENTS.md` above the project describes you, the model reads it. `/privacy` lists the context files that are sent.
- It can't stop the model *using* a secret through a tool. The point is that the provider never reads it.
- The `fetch` layer redacts JSON request bodies sent with `fetch`. That covers every provider pi reaches over HTTP: the e2e and live tests cover the OpenAI-compatible routes. A provider on a WebSocket or its own HTTP client gets only the payload-hook pass, which misses compaction calls.
- Set `OBSCURIFY_CODE_FIREWALL=0` to turn it off. The footer says `FIREWALL OFF`.

## Commands

| | |
|---|---|
| `/wire [n]` | The last *n* model requests exactly as they left the process: URL, headers and body, after the firewall. `/wire save` writes them to a file. |
| `/privacy` | The route, the retention promise, and counts of what the firewall has hidden (never the values) |

All of pi's commands work as usual.

## pi extensions

obscurify-code runs pi itself, pinned to a tested version, so pi extensions and packages work as they are:

```bash
obscurify-code install npm:pi-simplify          # a pi package
obscurify-code -e ./my-extension.ts             # one extension for this run
~/.obscurify-code/agent/extensions/*.ts         # global extensions
.pi/extensions/                                 # project extensions (after you trust the project)
```

The Obscurify extension loads after all of them, and `--no-extensions` does not turn it off. Whatever another extension adds to a request still passes through the firewall. The e2e test loads one that injects the real path and a secret into every request, and checks that neither arrives.

Its config lives in `~/.obscurify-code/agent`: settings, logins, sessions and packages, kept apart from a plain pi install. `OBSCURIFY_CODE_DIR` moves it. Set `PI_CODING_AGENT_DIR=~/.pi/agent` to share your pi setup instead. Telemetry stays off through the environment, and your settings file is never rewritten. That also means pi's settings apply, so the shared `~/.agents/skills` are sent again unless you add `"skills": ["!~/.agents/skills/**"]` there yourself.

## Environment

| | |
|---|---|
| `OBSCURIFY_API_KEY` | Your API key (or `/login`) |
| `OBSCURIFY_CODE_DIR` | Config directory, default `~/.obscurify-code/agent` |
| `OBSCURIFY_CODE_FIREWALL=0` | Turn the firewall off |
| `OBSCURIFY_BASE_URL` | API base, default `https://obscurify.ai/v1` |
| `UNLINKABLE_URL`, `UNLINKABLE_BIN` | Where the unlinkable proxy listens (default `http://127.0.0.1:8899`) and which binary to start |
| `HTTPS_PROXY`, `ALL_PROXY` | Send everything through Tor or a VPN, which hides your IP address too |

## Tests

```bash
npm run test:e2e                                      # local, no network, no money
OBSCURIFY_API_KEY=sk-obs1_... npm run test:prod       # one real turn on each route, < 1¢
```

The e2e test runs the real binary under `strace` against a scripted model on localhost. It works in a git repo full of canaries:
- a `.env` with secrets
- a GitHub token in a source file
- a pretty-printed `secrets.json`
- a secret environment variable
- a `package.json` with the git author
- a Dockerfile with `WORKDIR /workspace`
- a git name, email and remote

The scripted model, with a leaky `-e` extension loaded:
1. reads `.env` and `cat`s it in bash
2. edits `config.js` by quoting a placeholder
3. edits `package.json` by quoting the stand-in author
4. edits the Dockerfile
5. compacts
6. resumes the session in a new process and uses the old placeholder again
7. runs again with the firewall deliberately broken

It fails if:
- any canary, the real path, home, user name or host name reaches the model, including in the compaction request
- any of `~/.agents/skills` is sent
- an edit didn't write the real values, or rewrote the Dockerfile's `/workspace`
- earlier context changed between requests (the cache check)
- a request got out with the firewall broken
- the process connected anywhere but the model endpoint

## Not built yet

- **Encrypted (TEE) mode with tool calls.** The plan is to verify the enclave's attestation with `tee-verify` before sending, encrypt messages and tool calls to it, and check the signed receipt on every reply. Today TEE models work like any other model, unverified.
- **`/fund`.** Buying blind vouchers with Monero or Lightning from inside the agent. Today you run `npx @obscurify/cli vouchers buy`.
- **`/second-opinion`.** Sending a diff to three model families in separate unlinkable sessions.
- **Local-only mode** for files pinned to never leave the machine.
- **A built-in Tor switch.** Today you set `ALL_PROXY` yourself.
