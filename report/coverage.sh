#!/usr/bin/env bash
# Thin compatibility shim; implementation lives in report/coverage.rb.
set -euo pipefail
exec ruby "$(cd "$(dirname "$0")" && pwd)/coverage.rb" "$@"
