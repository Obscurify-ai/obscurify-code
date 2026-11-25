#!/usr/bin/env bash
# Local end-to-end test (no network, no money). Needs strace.
set -euo pipefail
exec node "$(dirname "$0")/e2e.mjs"
