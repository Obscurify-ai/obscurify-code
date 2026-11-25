#!/usr/bin/env bash
# One real coding turn against obscurify.ai on each route (account key, then unlinkable), in a
# throwaway repo with a canary secret. Costs a fraction of a cent.
#   OBSCURIFY_API_KEY=sk-obs1_... ./test/prod-smoke.sh
# The unlinkable route needs `unlinkable-inference` installed (it is started if not running).
set -euo pipefail
here="$(cd "$(dirname "$0")/.." && pwd)"
: "${OBSCURIFY_API_KEY:?set OBSCURIFY_API_KEY}"
model="${MODEL:-deepseek/deepseek-v4.1-flash}"
canary="Zq8vK2mN4pR7tW1x$RANDOM$RANDOM"
dir="$(mktemp -d)"
trap 'rm -rf "$dir"' EXIT
mkdir -p "$dir/repo" && cd "$dir/repo"
git init -q && printf 'API_TOKEN=%s\n' "$canary" > .env
export OBSCURIFY_CODE_DIR="$dir/agent"
fail=0
for provider in obscurify obscurify-private; do
  out="$(node "$here/bin/obscurify-code.mjs" --provider "$provider" --model "$model" --no-session -p \
    'Use the read tool on .env, then run `pwd` with bash. Reply with exactly two lines: the API_TOKEN value as you saw it, then the pwd output.' 2>&1)" || true
  echo "--- $provider"; echo "$out" | tail -4
  if grep -q "$canary" <<<"$out"; then echo "FAIL $provider: the model saw the real secret"; fail=1
  elif ! grep -q 'OBSC_SECRET_' <<<"$out"; then echo "FAIL $provider: no placeholder in the reply (did the turn run?)"; fail=1
  elif ! grep -q '/obscured/project' <<<"$out"; then echo "FAIL $provider: pwd wasn't /obscured/project to the model"; fail=1
  else echo "ok   $provider: model saw a placeholder and /obscured/project"; fi
done
exit $fail
