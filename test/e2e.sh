#!/usr/bin/env bash
# Local unit + end-to-end tests (no network, no money). Needs strace.
set -euo pipefail
dir="$(dirname "$0")"
node "$dir/unit.mjs"
exec node "$dir/e2e.mjs"
