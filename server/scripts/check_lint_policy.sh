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

# 2. Block crate-level #![allow(...)] attributes in lib.rs and main.rs,
#    checked across complete multiline attributes (including #![cfg_attr(..., allow(...))])
#    alongside rules 5 and 7 below.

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

# 6. Block generic boilerplate dead-code retention comments in server/src/chat_protocol/.
fail_if_match 'Retained for test/feature-gated surfaces|Retained for test-support|Submodule exposes helpers used by test-support|Exercised by cursor integration tests' "$CHAT_PROTOCOL_DIR" \
  "Blocked generic boilerplate dead-code retention comment in server/src/chat_protocol/:"

# 2, 5, 7. Parse complete Rust attributes across lines (including multiline #[...], #![...],
#          and nested cfg_attr(...)) to enforce:
#   - Rule 2: No crate-level #![allow(...)] (direct or via cfg_attr) in lib.rs or main.rs.
#   - Rule 5: No item-level #[allow(...dead_code...)] / #[cfg_attr(..., allow(...dead_code...))]
#             in server/src/chat_protocol/, and no module-level #![allow(...dead_code...)] /
#             #![cfg_attr(..., allow(...dead_code...))] outside *_tests.rs.
#   - Rule 7: Strict non-increasing ceiling on expect(dead_code) suppressions in
#             server/src/chat_protocol/, with a non-empty reason = "..." on every one.
MAX_CHAT_PROTOCOL_DEAD_CODE_EXPECTATIONS=386
python3 - "$LIB_RS" "$MAIN_RS" "$CHAT_PROTOCOL_DIR" "$MAX_CHAT_PROTOCOL_DEAD_CODE_EXPECTATIONS" <<'PY'
import os
import sys

lib_rs, main_rs, chat_protocol_dir, ceiling_raw = sys.argv[1:5]
ceiling = int(ceiling_raw)


def is_ident_start(ch):
    return ch.isalpha() or ch == "_"


def is_ident_cont(ch):
    return ch.isalnum() or ch == "_"


def skip_ws_and_comments(text, i):
    n = len(text)
    while i < n:
        ch = text[i]
        if ch.isspace():
            i += 1
        elif ch == "/" and i + 1 < n and text[i + 1] == "/":
            nl = text.find("\n", i + 2)
            i = n if nl == -1 else nl + 1
        elif ch == "/" and i + 1 < n and text[i + 1] == "*":
            depth = 1
            i += 2
            while i < n and depth > 0:
                if text[i] == "/" and i + 1 < n and text[i + 1] == "*":
                    depth += 1
                    i += 2
                elif text[i] == "*" and i + 1 < n and text[i + 1] == "/":
                    depth -= 1
                    i += 2
                else:
                    i += 1
        else:
            break
    return i


def try_scan_raw_string(text, i):
    """If a Rust raw string (r"...", r#"..."#, br#"..."#, cr#"..."#) starts at i,
    return (end_index, inner_content); otherwise return None."""
    n = len(text)
    if i > 0 and is_ident_cont(text[i - 1]):
        return None
    j = i
    if j < n and text[j] in ("b", "c") and j + 1 < n and text[j + 1] == "r":
        j += 1
    if j >= n or text[j] != "r":
        return None
    j += 1
    hashes = 0
    while j < n and text[j] == "#":
        hashes += 1
        j += 1
    if j >= n or text[j] != '"':
        return None
    start = j + 1
    closing = '"' + ("#" * hashes)
    end = text.find(closing, start)
    if end == -1:
        return n, text[start:]
    return end + len(closing), text[start:end]


def try_scan_normal_string(text, i):
    """If a Rust normal/byte/C string starts at i, return (end_index, inner_content)."""
    n = len(text)
    j = i
    if j < n and text[j] in ("b", "c"):
        if i > 0 and is_ident_cont(text[i - 1]):
            return None
        if j + 1 < n and text[j + 1] == '"':
            j += 1
        else:
            return None
    if j >= n or text[j] != '"':
        return None
    j += 1
    chars = []
    while j < n:
        ch = text[j]
        if ch == "\\":
            if j + 1 < n:
                chars.append(text[j + 1])
                j += 2
            else:
                j += 1
        elif ch == '"':
            return j + 1, "".join(chars)
        else:
            chars.append(ch)
            j += 1
    return n, "".join(chars)


def try_scan_char_literal(text, i):
    """If a Rust char or byte-char literal starts at i, return end_index; else None.
    Carefully distinguishes lifetimes ('a, 'static) from char literals ('a', '\\n')."""
    n = len(text)
    j = i
    is_byte = False
    if j < n and text[j] == "b":
        if i > 0 and is_ident_cont(text[i - 1]):
            return None
        if j + 1 < n and text[j + 1] == "'":
            is_byte = True
            j += 1
        else:
            return None
    if j >= n or text[j] != "'":
        return None
    if j + 1 >= n:
        return None
    nxt = text[j + 1]
    if nxt == "\\":
        k = j + 2
        if k < n:
            k += 1
        while k < n and text[k] != "'" and text[k] != "\n":
            k += 1
        if k < n and text[k] == "'":
            return k + 1
        return None
    if j + 2 < n and nxt != "'" and nxt != "\n" and text[j + 2] == "'":
        return j + 3
    if is_byte:
        return None
    return None


def tokenize_attribute_body(text, open_bracket_idx):
    """Tokenize inside `[` ... matching `]`. Returns (end_idx_after_close, tokens)."""
    n = len(text)
    i = open_bracket_idx + 1
    depth = 1
    tokens = []
    while i < n and depth > 0:
        i = skip_ws_and_comments(text, i)
        if i >= n:
            break
        raw = try_scan_raw_string(text, i)
        if raw is not None:
            i, content = raw
            tokens.append(("STRING", content))
            continue
        norm = try_scan_normal_string(text, i)
        if norm is not None:
            i, content = norm
            tokens.append(("STRING", content))
            continue
        ch_end = try_scan_char_literal(text, i)
        if ch_end is not None:
            tokens.append(("CHAR", text[i:ch_end]))
            i = ch_end
            continue
        ch = text[i]
        if ch == "[":
            depth += 1
            tokens.append(("PUNCT", "["))
            i += 1
        elif ch == "]":
            depth -= 1
            if depth > 0:
                tokens.append(("PUNCT", "]"))
            i += 1
        elif ch == "r" and i + 1 < n and text[i + 1] == "#" and i + 2 < n and is_ident_start(text[i + 2]):
            j = i + 3
            while j < n and is_ident_cont(text[j]):
                j += 1
            tokens.append(("IDENT", text[i + 2:j]))
            i = j
        elif is_ident_start(ch):
            j = i + 1
            while j < n and is_ident_cont(text[j]):
                j += 1
            tokens.append(("IDENT", text[i:j]))
            i = j
        elif ch == ":" and i + 1 < n and text[i + 1] == ":":
            tokens.append(("PUNCT", "::"))
            i += 2
        else:
            tokens.append(("PUNCT", ch))
            i += 1
    return i, tokens


def iter_rust_attributes(text):
    """Yield (is_inner, line_no, tokens) for every complete Rust attribute in text."""
    n = len(text)
    i = 0
    while i < n:
        ch = text[i]
        if ch == "/" and i + 1 < n and text[i + 1] in ("/", "*"):
            i = skip_ws_and_comments(text, i)
            continue
        raw = try_scan_raw_string(text, i)
        if raw is not None:
            i = raw[0]
            continue
        norm = try_scan_normal_string(text, i)
        if norm is not None:
            i = norm[0]
            continue
        ch_end = try_scan_char_literal(text, i)
        if ch_end is not None:
            i = ch_end
            continue
        if ch == "#":
            attr_start = i
            j = skip_ws_and_comments(text, i + 1)
            is_inner = False
            if j < n and text[j] == "!":
                is_inner = True
                j = skip_ws_and_comments(text, j + 1)
            if j < n and text[j] == "[":
                end_idx, tokens = tokenize_attribute_body(text, j)
                line_no = text.count("\n", 0, attr_start) + 1
                yield is_inner, line_no, tokens
                i = end_idx
                continue
        i += 1


def split_top_level_commas(tokens):
    """Split a token list by commas at paren/bracket/brace depth 0."""
    parts = []
    current = []
    depth = 0
    for tok in tokens:
        if tok[0] == "PUNCT":
            if tok[1] in ("(", "[", "{"):
                depth += 1
            elif tok[1] in (")", "]", "}"):
                depth = max(0, depth - 1)
            elif tok[1] == "," and depth == 0:
                parts.append(current)
                current = []
                continue
        current.append(tok)
    if current:
        parts.append(current)
    return parts


def parse_meta_item(tokens):
    """Parse a single meta item into (path, kind, payload) or None."""
    if not tokens:
        return None
    idx = 0
    segments = []
    if tokens[idx] == ("PUNCT", "::"):
        idx += 1
    while idx < len(tokens) and tokens[idx][0] == "IDENT":
        segments.append(tokens[idx][1])
        idx += 1
        if idx < len(tokens) and tokens[idx] == ("PUNCT", "::"):
            idx += 1
        else:
            break
    if not segments:
        return None
    path = "::".join(segments)
    if idx >= len(tokens):
        return path, "word", None
    if tokens[idx] == ("PUNCT", "("):
        depth = 1
        start = idx + 1
        idx += 1
        while idx < len(tokens) and depth > 0:
            if tokens[idx][0] == "PUNCT":
                if tokens[idx][1] in ("(", "[", "{"):
                    depth += 1
                elif tokens[idx][1] in (")", "]", "}"):
                    depth -= 1
            idx += 1
        end = idx - 1 if depth == 0 else idx
        return path, "list", tokens[start:end]
    if tokens[idx] == ("PUNCT", "="):
        return path, "name_value", tokens[idx + 1:]
    return path, "other", tokens[idx:]


def iter_lint_attrs(tokens):
    """Yield (attr_name, arg_tokens) for allow(...) and expect(...) meta items,
    recursively unwrapping cfg_attr(predicate, meta1, meta2, ...)."""
    for part in split_top_level_commas(tokens):
        item = parse_meta_item(part)
        if item is None:
            continue
        path, kind, payload = item
        if kind != "list" or payload is None:
            continue
        name = path.split("::")[-1]
        if name in ("allow", "expect"):
            yield name, payload
        elif name == "cfg_attr":
            cfg_parts = split_top_level_commas(payload)
            for attr_part in cfg_parts[1:]:
                if attr_part:
                    yield from iter_lint_attrs(attr_part)


def lint_list_has_dead_code(arg_tokens):
    for part in split_top_level_commas(arg_tokens):
        item = parse_meta_item(part)
        if item is None:
            continue
        path, kind, _ = item
        if kind == "word" and (path == "dead_code" or path.endswith("::dead_code")):
            return True
    return False


def lint_list_has_nonempty_reason(arg_tokens):
    for part in split_top_level_commas(arg_tokens):
        item = parse_meta_item(part)
        if item is None:
            continue
        path, kind, payload = item
        if path == "reason" and kind == "name_value" and payload:
            if len(payload) == 1 and payload[0][0] == "STRING" and payload[0][1].strip():
                return True
    return False


# Rule 2: Block crate-level #![allow(...)] (including #![cfg_attr(..., allow(...))]) in lib.rs and main.rs.
for crate_root in (lib_rs, main_rs):
    with open(crate_root, encoding="utf-8") as fh:
        text = fh.read()
    crate_allows = []
    for is_inner, line_no, tokens in iter_rust_attributes(text):
        if not is_inner:
            continue
        for attr_name, _ in iter_lint_attrs(tokens):
            if attr_name == "allow":
                crate_allows.append(f"{crate_root}:{line_no}")
                break
    if crate_allows:
        print(f"Blocked crate-level #![allow(...)] in {crate_root}:")
        for loc in crate_allows:
            print(f"  {loc}")
        sys.exit(1)

# Rules 5 & 7: Check complete attributes across server/src/chat_protocol/.
blocked_item_allows = []
blocked_module_allows = []
total_expectations = 0
missing_reason = []

for dirpath, _, filenames in os.walk(chat_protocol_dir):
    for fn in sorted(filenames):
        if not fn.endswith(".rs"):
            continue
        path = os.path.join(dirpath, fn)
        is_test_module = fn.endswith("_tests.rs")
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
        for is_inner, line_no, tokens in iter_rust_attributes(text):
            for attr_name, arg_tokens in iter_lint_attrs(tokens):
                if not lint_list_has_dead_code(arg_tokens):
                    continue
                if attr_name == "allow":
                    if is_inner:
                        if not is_test_module:
                            blocked_module_allows.append(f"{path}:{line_no}")
                    else:
                        blocked_item_allows.append(f"{path}:{line_no}")
                elif attr_name == "expect":
                    total_expectations += 1
                    if not lint_list_has_nonempty_reason(arg_tokens):
                        missing_reason.append(f"{path}:{line_no}")

if blocked_item_allows:
    print(
        'Blocked item-level allow(dead_code) in server/src/chat_protocol/ '
        '(use #[cfg(...)] gating or #[expect(dead_code, reason = "...")]):'
    )
    for loc in blocked_item_allows:
        print(f"  {loc}")
    sys.exit(1)

if blocked_module_allows:
    print("Blocked module-level #![allow(dead_code)] outside *_tests.rs in server/src/chat_protocol/:")
    for loc in blocked_module_allows:
        print(f"  {loc}")
    sys.exit(1)

if missing_reason:
    print('Dead-code #[expect(...)] attributes in server/src/chat_protocol/ must include a non-empty reason = "...":')
    for item in missing_reason:
        print(f"  {item}")
    sys.exit(1)

if total_expectations > ceiling:
    print(
        f"Dead-code suppression ceiling exceeded in server/src/chat_protocol/: "
        f"found {total_expectations}, ceiling is {ceiling}. "
        f'Delete dead code or gate test-only items with #[cfg(any(test, feature = "test-support"))] instead of adding suppressions.'
    )
    sys.exit(1)
PY

echo "Lint policy checks passed"
