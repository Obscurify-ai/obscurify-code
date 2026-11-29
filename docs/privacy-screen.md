# The privacy screen: what a coding model sees of your machine

A coding agent sends the model whatever it reads. If it opens `.env`, the model gets your Stripe key. If it runs `pwd`, the model gets `/home/yourname/clients/acme-billing`, and `git log` hands over your name and email. All of it lands on someone else's servers as part of a request.

obscurify-code puts a privacy screen between your machine and the model. Every request is rewritten on its way out, so the model works on a stand-in copy of your project. Tool calls coming back are translated the other way before they run, so the work lands on your real files.

## What the model sees

Say your project lives in `/home/alex/clients/acme-billing` and has this `.env`:

```
STRIPE_KEY=sk_live_51Hx...
DATABASE_URL=postgres://app:hunter2hunter2@db.internal/acme
```

You ask the agent to read `.env` and run `pwd && whoami`. Your screen shows the real values. The model gets this:

```
STRIPE_KEY=OBSC_SECRET_3f9a1c07d2be
DATABASE_URL=OBSC_SECRET_81c4e0a95f13

/obscured/project
obscured-user
```

Everything the screen swaps:

| On your machine | What the model sees |
|---|---|
| the project folder | `/obscured/project` |
| your home folder | `/obscured/home` |
| your user name and host name | `obscured-user`, `obscured-host` |
| your git name and email | `Obscured User`, `obscured-user@example.invalid` |
| secrets and git remote URLs | `OBSC_SECRET_` and 12 hex characters |

The model still reads files, runs commands and writes code as usual. What it doesn't learn is where the project is, who you are, or the values of your keys.

## How the work lands on your real files

The model's tool calls use the stand-ins. Before a call runs, the screen puts the real values back:

- `edit /obscured/project/config.js` edits `/home/alex/clients/acme-billing/config.js`.
- An edit that writes `OBSC_SECRET_3f9a1c07d2be` into a file writes your real key.
- `curl -H "Authorization: Bearer OBSC_SECRET_…"` runs with the real token.

The key gets used on your machine without the model provider ever reading it.

The model's final reply is translated back as well, so the chat shows real paths. Secrets in the reply stay as placeholders, since there's no reason to print them.

## What counts as a secret

- every value in the project's `.env` files
- environment variables with names like `TOKEN`, `PASSWORD`, `API_KEY` or `SECRET`
- literal values given to names like those in code and config (`password: "…"`, `API_KEY=…`). Code like `token = getToken()` is left alone.
- well-known key formats wherever they appear: OpenAI, Anthropic and Obscurify keys, Stripe live and test keys, GitHub and GitLab tokens, AWS, Slack, Google and npm keys, Hugging Face tokens, JWTs, PEM private keys, passwords inside URLs, and Obscurify vouchers

## Other details

Within a session, a secret always gets the same placeholder. Earlier messages never change, so the provider's prompt cache keeps working and you don't pay twice for the same tokens. A new session picks new placeholders, so a key that turns up in two sessions looks different in each and can't be used to tie them together.

Nothing on disk changes. Your files and saved sessions keep the real text; the screen only touches what leaves the machine.

Model SDKs add headers naming your operating system, CPU and runtime version. The screen strips those, and the user agent is just `obscurify-code`.

pi puts your global `AGENTS.md` and skill descriptions into every prompt, and those often describe you rather than the project. `/privacy share-context off` keeps them out of requests.

If the screen can't start (say its key file can't be read), model requests are blocked rather than sent unscreened, and pi tells you why.

## Checking it yourself

- The footer says something like `privacy screen (17 hidden)`, meaning 17 swaps so far in this session.
- `/privacy` shows how many swaps of each kind were made (never the values), how many secret values it knows about, and which context files are sent or kept home.
- `/wire` shows the last request exactly as it left your machine, headers and body included.

## Limits

The screen works by pattern. A secret with no recognisable shape, kept outside `.env` under a harmless-looking name, can get through, so check `/wire` when it matters.

It hides paths and secrets. The model still reads your code and what it does, and if you type your name into a message, the model reads your name.

The model can still ask to run a command that uses your key, and that command runs with the real key. What the screen protects is the key's value: the provider sees only the placeholder.

The provider still reads the screened request. To keep the request from Obscurify as well, pick an `:encrypted` model: those requests are encrypted on your machine to a TEE-verified model, and the screen runs on them too.

## Turning it off

`OBSCURIFY_CODE_PRIVACY_SCREEN=0` sends requests unscreened, and the footer then says `PRIVACY SCREEN OFF`.
