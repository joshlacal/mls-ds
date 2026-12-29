#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="${1:-.}"
CARGO_TOML="${REPO_ROOT}/server/Cargo.toml"
LIB_RS="${REPO_ROOT}/server/src/lib.rs"
MAIN_RS="${REPO_ROOT}/server/src/main.rs"
WORKFLOW_FILE="${REPO_ROOT}/.github/workflows/mls-deploy.yml"

for f in "$CARGO_TOML" "$LIB_RS" "$MAIN_RS" "$WORKFLOW_FILE"; do
  if [ ! -f "$f" ]; then
    echo "Required file not found: $f"
    exit 1
  fi
done

fail_if_match() {
  local pattern="$1"
  local file="$2"
  local message="$3"
  if rg -n "$pattern" "$file" >/tmp/lint_policy_matches.txt 2>/dev/null; then
    echo "$message"
    cat /tmp/lint_policy_matches.txt
    exit 1
  fi
}

require_match() {
  local pattern="$1"
  local file="$2"
  local message="$3"
  if ! rg -q "$pattern" "$file"; then
    echo "$message ($file)"
    exit 1
  fi
}

# 1. Block blanket [lints.rust] and [lints.clippy] suppression tables in server/Cargo.toml.
fail_if_match '^\[lints\.(rust|clippy)\]' "$CARGO_TOML" \
  "Blocked blanket lint suppression table in server/Cargo.toml:"

# 2. Block crate-level #![allow(...)] attributes in lib.rs and main.rs.
fail_if_match '^[[:space:]]*#!\[allow\(' "$LIB_RS" \
  "Blocked crate-level #![allow(...)] in server/src/lib.rs:"
fail_if_match '^[[:space:]]*#!\[allow\(' "$MAIN_RS" \
  "Blocked crate-level #![allow(...)] in server/src/main.rs:"

# 3. Require #![forbid(unsafe_code)] in both crate roots.
require_match '^[[:space:]]*#!\[forbid\(unsafe_code\)\]' "$LIB_RS" \
  "Missing #![forbid(unsafe_code)]"
require_match '^[[:space:]]*#!\[forbid\(unsafe_code\)\]' "$MAIN_RS" \
  "Missing #![forbid(unsafe_code)]"

# 4. Require strict --all-targets -- -D warnings clippy enforcement in CI workflow.
require_match 'cargo clippy --all-targets --features namespace-bluecatbird,server-bin -- -D warnings' "$WORKFLOW_FILE" \
  "CI workflow must run strict cargo clippy --all-targets --features namespace-bluecatbird,server-bin -- -D warnings"

echo "Lint policy checks passed"
