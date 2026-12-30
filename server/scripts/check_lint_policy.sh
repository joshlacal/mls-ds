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

CHAT_PROTOCOL_DIR="${REPO_ROOT}/server/src/chat_protocol"
if [ ! -d "$CHAT_PROTOCOL_DIR" ]; then
  echo "Required directory not found: $CHAT_PROTOCOL_DIR"
  exit 1
fi

# 5. Block item-level #[allow(...dead_code...)] and #[cfg_attr(..., allow(...dead_code...))]
#    in server/src/chat_protocol/, and block #![allow(...dead_code...)] outside *_tests.rs.
fail_if_match '^[[:space:]]*#\[(allow\([^)]*\bdead_code\b|[^!].*\ballow\([^)]*\bdead_code\b)' "$CHAT_PROTOCOL_DIR" \
  "Blocked item-level allow(dead_code) in server/src/chat_protocol/ (use #[cfg(...)] gating or #[expect(dead_code, reason = \"...\")]):"

if rg -n --glob '!*_tests.rs' '^[[:space:]]*#!\[.*\ballow\([^)]*\bdead_code\b' "$CHAT_PROTOCOL_DIR" >/tmp/lint_policy_matches.txt 2>/dev/null; then
  echo "Blocked module-level #![allow(dead_code)] outside *_tests.rs in server/src/chat_protocol/:"
  cat /tmp/lint_policy_matches.txt
  exit 1
fi

# 6. Block generic boilerplate dead-code retention comments in server/src/chat_protocol/.
fail_if_match 'Retained for test/feature-gated surfaces|Retained for test-support|Submodule exposes helpers used by test-support|Exercised by cursor integration tests' "$CHAT_PROTOCOL_DIR" \
  "Blocked generic boilerplate dead-code retention comment in server/src/chat_protocol/:"

# 7. Enforce a strict non-increasing ceiling on expect(dead_code) suppressions in
#    server/src/chat_protocol/, and require every expect(dead_code) to state a non-empty reason.
MAX_CHAT_PROTOCOL_DEAD_CODE_EXPECTATIONS=386
python3 - "$CHAT_PROTOCOL_DIR" "$MAX_CHAT_PROTOCOL_DEAD_CODE_EXPECTATIONS" <<'PY'
import os
import re
import sys

chat_protocol_dir = sys.argv[1]
ceiling = int(sys.argv[2])

expect_re = re.compile(r'expect\(([^)]*\bdead_code\b[^)]*)\)', re.S)
reason_re = re.compile(r'\breason\s*=\s*"([^"]+)"')

total = 0
missing_reason = []

for dirpath, _, filenames in os.walk(chat_protocol_dir):
    for fn in sorted(filenames):
        if not fn.endswith(".rs"):
            continue
        path = os.path.join(dirpath, fn)
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
        for match in expect_re.finditer(text):
            total += 1
            reason_match = reason_re.search(match.group(1))
            if not reason_match or not reason_match.group(1).strip():
                line_no = text.count("\n", 0, match.start()) + 1
                missing_reason.append(f"{path}:{line_no}")

if missing_reason:
    print("Dead-code #[expect(...)] attributes in server/src/chat_protocol/ must include a non-empty reason = \"...\":")
    for item in missing_reason:
        print(f"  {item}")
    sys.exit(1)

if total > ceiling:
    print(
        f"Dead-code suppression ceiling exceeded in server/src/chat_protocol/: "
        f"found {total}, ceiling is {ceiling}. "
        f"Delete dead code or gate test-only items with #[cfg(any(test, feature = \"test-support\"))] instead of adding suppressions."
    )
    sys.exit(1)
PY

echo "Lint policy checks passed"
