#!/usr/bin/env bash
# Wrapper delegating to .github/scripts/clone-sibling-heads.sh, which reads
# canonical sibling pins from .github/sibling-pins.json.
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
exec "${root}/.github/scripts/clone-sibling-heads.sh" "$@"
