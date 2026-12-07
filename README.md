# obscurify-code

A coding agent that keeps your machine out of the prompt. It is a [pi](https://pi.dev) extension: install it into the pi you already use, or run `obscurify-code`, which is pi with the extension built in and a config of its own.

- **Obscurify's models**: 300+ tool-calling models behind one account that is just a random code (no email, phone or password).
- **Unlinkable sessions**: through the local `unlinkable-inference` proxy, each conversation is paid from a wallet of blind-signed vouchers with its own session secret. The server can't tell which account a chat came from or which other chats it goes with.
- **Encrypted mode (TEE)**: requests are encrypted on your machine to a key inside an Intel TDX enclave, after checking that enclave's attestation. Not even Obscurify's server can read the prompt or the reply. Tool calls work, and every reply's signed receipt is checked.
- **A privacy screen**: the model sees your project as `/obscured/project` and your secrets as placeholders. Tool calls are translated back before they run, so edits land on the real files with the real values.
- **Tor**: one switch sends everything through Tor, and Obscurify is reached at its onion address.
- **A sandbox**: the model's shell runs in a bubblewrap jail that can't see your home, your keys or your agents, and the file tools are fenced to the project.
- **Private funding**: `/fund 20 xmr` buys blind vouchers with no account attached and deposits them after a random wait.

Everything else is pi: the TUI, sessions, `/tree`, compaction, skills, prompt templates, themes, and every other pi extension and package.

## Install

As a pi package, in the pi you already use:

```bash
pi install git:github.com/Obscurify-ai/obscurify-code
```

Or as its own command, with its own config in `~/.obscurify-code/agent`:

```bash
npm install -g github:Obscurify-ai/obscurify-code
obscurify-code
```

Both need Node 20.19 or later. For unlinkable sessions, install the proxy with `cargo install unlinkable-inference-cli`. For the sandbox, install bubblewrap (`bwrap`; Linux only).

No account yet? Run `npx -y @obscurify/cli signup`. It makes the account code on your machine and prints an API key (`sk-obs1_...`). Give the key to pi with `/login` or with `OBSCURIFY_API_KEY`. Or pay first with `/fund`.

### Package or launcher?

In your main pi, the package changes how every session behaves:
- personal skills and `AGENTS.md` files outside the project stop going into prompts
- the model's shell runs jailed and offline by default

`/privacy share-context on` and `/sandbox net on` (or `/sandbox off`) undo those.

**Living alongside an existing setup:**
- If your `models.json` already defines `obscurify`, the extension leaves it alone. pi would replace that list with the extension's, which would lose your edits. To get encrypted models there, add entries with the id `<tee id>:encrypted` and the `baseUrl` `https://tee.obscurify.invalid/v1`, which the extension serves itself.
- The footer names the route by where requests actually go, so an `obscurify` provider pointed at the unlinkable proxy shows as unlinkable.
- A host name that is also a command or a skill on the machine is not swapped out.

The extension does the same work either way. The launcher adds only what an extension can't do, because those things happen before pi loads extensions:
- a separate config directory, so your logins, sessions and settings stay apart from your normal pi
- pi's install report and version check switched off in the environment, not just blocked when they happen
- a default config that starts on the unlinkable route

As a package, the extension still blocks pi's install report and version check when pi makes them. Running stock pi with the package under `strace`, in RPC mode and in the TUI, contacted only the model endpoint. `pi install` itself runs before any extension can, so it is pi's own business. Installing from a local path made no network connections.

## Routes

One provider, `obscurify`, with three routes:

| Route | How you get it | What Obscurify's server can see |
|---|---|---|
| unlinkable | plain models, when `unlinkable-inference` is installed (or `OBSCURIFY_ROUTE=unlinkable`) | The prompt, but not which account sent it, or which other chats it goes with |
| direct | plain models otherwise (or `OBSCURIFY_ROUTE=direct`) | The prompt and your account (the API key), not your identity |
| encrypted | the `:encrypted` models, such as `glm-5.3-flash:encrypted` | Your account, the model name, sizes, timing and token counts. Not the prompt, the reply or the tool calls |

The plain route is chosen once at start and written into the provider's address, so what the footer says is where requests go. Pick a model with `/model`. The footer shows the route, `ZDR` when the model's route keeps nothing (and nothing otherwise), the privacy screen, the sandbox and Tor. For example: `encrypted (account key) · TEE verified · receipts 4/4 · privacy screen (12 hidden) · sandbox · Tor`. `TEE verified` appears once an attestation has passed.

Other pi providers still work, and the privacy screen, sandbox and Tor apply to them too. The footer then names the provider and says it isn't Obscurify.

## Encrypted mode (TEE)

Every model Obscurify runs in an enclave (`e2ee: true` in `/v1/models`) is also listed as `<name>:encrypted` (`glm-5.3-flash:encrypted` for the server's `tee/glm-5.3-flash`; the older `tee/glm-5.3-flash:encrypted` id still works). The plain `tee/…` entry is sent unencrypted, to a host that is merely in an enclave. For every request to an `:encrypted` model, obscurify-code:

1. **Attests.** Asks for the enclave's attestation, bound to a fresh random nonce, and verifies it with [tee-verify](https://github.com/Obscurify-ai/tee-verify). That covers the nonce binding, Intel's DCAP signature on the TDX quote, the measured gateway code, and the release approved on Base (looked up through Obscurify's relay at `/tee/release`, so no Base node sees your address; `OBSCURIFY_TEE_BASE_RPC` names your own Base node instead). Nothing is sent if any check fails. In practice this takes about 0.7 seconds.
2. **Encrypts.** Encrypts every message to the attested key: secp256k1 ECDH, HKDF-SHA256, AES-256-GCM. It refuses to send a request unless every message is only a role and encrypted content, with no `tools` field. A broken encryption step can never fall back to a plain request.
3. **Decrypts and checks.** Decrypts the reply stream, then fetches the reply's receipt and verifies it. The checks: the enclave's signature, and hashes of the exact bytes sent and received.
   - A receipt that arrives and fails stops encrypted mode for the rest of the run.
   - A receipt that can't be fetched (a network problem, retried for about a minute) leaves that reply marked unchecked in the footer.

**Tools as text.** Obscurify's server refuses tools in encrypted requests, and the enclave's gateway only encrypts message content. So obscurify-code sends tools as text:
- the tool list goes into the encrypted system message
- the model writes tool-call blocks in its encrypted reply
- results go back as `<tool_result>` blocks

pi and your other extensions see ordinary tool calls.

The call tag carries a random part that changes every run, such as `<tool_call_9f3k2a1b>`. Accidental `<tool_call>` echoes copied from a file or web page won't match it, and arguments containing `</tool_call>` can't cut a call short. (Because the model sees the active tag in its system prompt, this prevents accidental literal matches and delimiter collisions rather than adversarial prompt injection.) A block that isn't valid JSON comes back to the model as a failed tool call, so it can try again.

**Limits:**
- Text only: no images.
- It needs your account's API key, because encrypted requests aren't open to unlinkable sessions. So it can't also be unlinkable.
- Every request carries the whole conversation; there is no server-side thread.
- How well a model follows the tool-text format depends on the model.

Each check is written, without content, to `tee-audit.jsonl` in obscurify-code's directory (`~/.obscurify-code/agent/obscurify-code/` under the launcher, `~/.pi/agent/obscurify-code/` as a package).

## The privacy screen

The longer explanation is in [docs/privacy-screen.md](docs/privacy-screen.md).

The privacy screen rewrites every model request on its way out:

| On your machine | What the model sees |
|---|---|
| the project directory | `/obscured/project` |
| your home directory | `/obscured/home` |
| your user name, host name | `obscured-user`, `obscured-host` |
| git `user.name`, `user.email` | `Obscured User`, `obscured-user@example.invalid` |
| git remote URLs, secrets | `OBSC_SECRET_<12 hex>` |

Every stand-in is text that doesn't turn up in ordinary code, and every swap can be undone. Translating back never rewrites something that was really in your repo: a Dockerfile's `WORKDIR /workspace` stays as it is. A file the model writes gets your real git author. Generic user names such as `root`, `node` or `runner` are left alone.

**What counts as a secret:**
- values in `.env` files in the project
- environment variables with secret-looking names
- literal values given to secret-looking names (`password: "…"`, `API_KEY=…`), but not code such as `token = getToken()`
- known key formats: `sk-`, `sk_live_`, `ghp_`, `github_pat_`, AWS, Slack, Google, npm, Hugging Face, JWTs, PEM private keys, passwords in URLs, and Obscurify vouchers

It covers the whole request: tool results, bash output, file contents, your messages, the system prompt, and whatever other extensions add. It runs in two places:
- **pi's payload hook**
- **the process's `fetch`**, which catches model calls pi doesn't send through that hook, such as compaction summaries

It fails closed: if the privacy screen can't start, model requests are refused, not sent unredacted. To turn it off, `/privacy off` (this session) or `/privacy off default` (new sessions too); `/privacy on` brings it back.

**Translated back.** Placeholders in tool calls are restored before the calls run:
- `edit` on `/obscured/project/config.js` replacing `OBSC_SECRET_…` writes the real secret into the real file
- `bash` with `curl -H "Authorization: Bearer OBSC_SECRET_…"` runs with the real token

On disk nothing changes: sessions keep the real text. The same secret gets the same placeholder throughout a session, so earlier context stays byte-identical and the provider's prompt cache keeps working. Across two sessions it gets two different placeholders, so it can't link them.

**Headers.** The headers provider SDKs add (OS, CPU architecture, runtime version) are stripped, and the user agent is just `obscurify-code`.

**Personal context stays home.** pi puts skill descriptions and `AGENTS.md` files in every system prompt. Some describe you rather than the project: `~/.agents/skills`, your pi skills and global `AGENTS.md`, and `AGENTS.md` files above the project. Those are left out; skills from installed pi packages stay in. `/privacy` lists what's loaded and what's kept home. `/privacy share-context on` sends it all.

**Know its limits:**
- It is pattern matching. A secret with no recognisable shape, outside `.env`, under a harmless-looking name, gets through. `/wire` shows you exactly what was sent.
- It hides paths and secrets, not meaning. If you write your name, the model reads it.
- It can't stop the model *using* a secret through a tool. What it guarantees is that the provider never reads the secret.
- The `fetch` pass covers providers that pi reaches over HTTP with a JSON body. A provider on a WebSocket gets only the payload-hook pass, which misses compaction calls.
- `OBSCURIFY_CODE_PRIVACY_SCREEN=0` turns it off, and the footer then says `PRIVACY SCREEN OFF`. (The old name, `OBSCURIFY_CODE_FIREWALL`, still works.)

## Tor

`/tor on` (or `--tor`, or `OBSCURIFY_TOR=1`) sends every request the process makes through the Tor SOCKS proxy at `127.0.0.1:9050`. That includes model calls, attestations and receipts, and funding. Obscurify is reached at its onion address, so there's no exit node, no DNS lookup and no TLS certificate pointing at obscurify.ai.

- Tested under `strace`, the process then connects to nothing but Tor's port. If Tor isn't running, nothing goes out. `/tor check` asks check.torproject.org whether requests really leave through Tor.
- Unlinkable sessions over Tor use a second proxy instance behind Tor, on port 18898 (`OBSCURIFY_TOR_PROXY_PORT`), with its own wallet.
  - It is pinned to the keyset the direct proxy already trusts.
  - A proxy already listening on that port is used only if its own status says it talks to the onion address. Anything else there is refused, so it can't carry "Tor" traffic in the clear.
  - This needs an `unlinkable-inference` build with SOCKS support. The current release can't reach Tor, and is refused at once, with the reason.
- The model's shell commands don't go through Tor, so with Tor on the sandbox runs them without network.
- `OBSCURIFY_TOR_PROXY` points at another SOCKS proxy.

## Sandbox

On by default when bubblewrap is installed. The model's shell commands run in a jail that sees:
- the system read-only
- the project read-write
- of your home, only toolchains (mise, cargo, rustup, bun, nvm, pyenv, go) and package caches (npm, cargo, go)

It doesn't get your SSH or GPG agent, session bus, Docker socket, or environment variables with secret-looking names. It has **no network by default**: with network on, the jail shares this machine's loopback, so local services would be reachable from the model's shell. Those include the unlinkable proxy, a browser's debugging port, and dev servers. `/sandbox net on` allows it anyway.

The file tools (`read`, `write`, `edit`, `ls`, `grep`, `find`) are fenced to the project, following symlinks. Your own `!` commands are not sandboxed.

If the project is your home directory, or holds it, the model's shell and file tools are refused: there's nothing to fence it from. The package caches are writable from the jail, so jailed code could plant something a later unjailed build picks up from the cache.

`/sandbox off` (or `--no-sandbox`) turns it off. Without bubblewrap the footer says `NO SANDBOX`. If you asked for the sandbox explicitly (`/sandbox on` or `OBSCURIFY_SANDBOX=1`) and bubblewrap is missing, shell commands are refused instead of run unjailed.

## Funding

`/fund 20 xmr` (or `btc`, `lightning`, `usdc`, `usdt`, `eth`) opens a blind-voucher order with no account attached and shows the address, the amount and a QR code. Once the payment confirms, it does the following on this machine:
1. makes fresh vouchers
2. has the server sign them without seeing them
3. deposits them into your account after a random 5 to 60 minute wait, so the payment and the credit can't be matched by time

You can quit in between: the next start picks it up. `/fund status` shows where things stand. `/fund redeem` deposits now, skipping the wait, and says what that costs you. Card payments go through obscurify.ai/account.

The unlinkable proxy then turns that balance into its own session vouchers. The vouchers are kept in the same wallet file `@obscurify/cli` uses, so either tool can finish what the other started, and only one process works it at a time.

## Commands

| | |
|---|---|
| `/privacy` | The route, encryption, privacy screen counts (never values), Tor, the sandbox, and the context that is loaded or kept home. `on|off` toggles the privacy screen; `share-context on|off`. Add `default` to keep the choice for new sessions. |
| `/wire [n]` | The last *n* model requests exactly as they left the process: URL, headers and body. For encrypted models, the sealed request. `/wire save` writes them to a file |
| `/tor` | `on`, `off`, `check` |
| `/sandbox` | `on`, `off`, `net on`, `net off` |
| `/fund` | `<dollars> <coin>`, `status`, `redeem` |

## Environment

| | |
|---|---|
| `OBSCURIFY_API_KEY` | Your API key (or `/login`) |
| `OBSCURIFY_CODE_DIR` | The launcher's config directory, default `~/.obscurify-code/agent` |
| `OBSCURIFY_CODE_PRIVACY_SCREEN=0` | Privacy screen off |
| `OBSCURIFY_TOR=1`, `OBSCURIFY_TOR_PROXY` | Tor on; its SOCKS proxy (default `socks5://127.0.0.1:9050`) |
| `OBSCURIFY_SANDBOX=0/1`, `OBSCURIFY_SANDBOX_NETWORK=1` | Sandbox off or on; network in the sandbox |
| `OBSCURIFY_SHARE_CONTEXT=1` | Send personal skills and context files |
| `OBSCURIFY_BASE_URL` | API base, default `https://obscurify.ai/v1` |
| `OBSCURIFY_TEE_BASE_RPC` | Base node for the encrypted mode's release check (default: Obscurify's relay, `/tee/release`) |
| `UNLINKABLE_URL`, `UNLINKABLE_BIN` | Where the unlinkable proxy listens (default `http://127.0.0.1:8899`) and which binary to start |
| `OBSCURIFY_WALLET` | Where `/fund` keeps vouchers (shared with `@obscurify/cli`) |

`/tor`, `/sandbox` and `/privacy share-context` change the current session only, so one chat can't flip every agent that shares the config. Add `default` (`/tor on default`) to also save it in `obscurify-code/settings.json` in pi's agent directory, for new sessions. Environment variables override the saved settings for one run.

Each session's privacy state is also written to `obscurify-code/status/<session id>.json`, for front ends that can't show pi's footer (such as `pi-acp` and ACP clients).

## Tests

```bash
npm run test:e2e                                      # local: no network, no money
E2E_MODE=pi npm run test:e2e                          # the same, on stock pi with the package installed
OBSCURIFY_API_KEY=sk-obs1_... npm run test:prod       # live: every route, Tor, /fund; a few cents
```

The e2e test runs the real binary under `strace` against a scripted model on localhost, in a git repo full of canaries:
- `.env` secrets
- a GitHub token in a source file
- a pretty-printed `secrets.json`
- a secret environment variable
- the git author in `package.json`
- a Dockerfile with `WORKDIR /workspace`
- the git name, email and remote
- ordinary auth code that must pass untouched

It checks:
- **Privacy screen:** the model reads, `cat`s, edits by quoting placeholders and stand-ins, compacts, and resumes in a new process; a leaky extension injects real paths and secrets, and a run with the privacy screen broken must send nothing.
- **Tor:** a stand-in SOCKS proxy records where every connection asks to go.
- **Sandbox:** the model's shell tries to reach `~/.ssh`, secret variables, the agent socket and loopback, and to write outside the project, then a long command is aborted.
- **Encrypted mode:** its tool-text layer runs against the mock, with calls split across stream chunks.

It fails if:
- any canary, real path, home, user name or host name reaches the model
- a personal skill is sent
- an edit lands wrong
- earlier context changes between requests
- anything gets out of the jail
- the process connects anywhere but the model endpoint, or with Tor on, anywhere but Tor

The live test runs a coding turn on each route. On the encrypted route, the model edits a file through text tool calls, and the test checks that every request was sealed, freshly attested and release-approved, and that every receipt verified against both request and reply bytes. It also checks Tor (only Tor's port), unlinkable over Tor, and a real (unpaid) `/fund` order in a temporary wallet.

## Licence

GPL-3.0-or-later. It includes the [tee-verify](https://github.com/Obscurify-ai/tee-verify) WebAssembly build (GPL-3.0), in `vendor/tee-verify` (see `SOURCE` there).
