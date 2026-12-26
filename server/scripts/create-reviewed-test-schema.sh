#!/usr/bin/env bash
# Install the reviewed clean-protocol migrations, and nothing newer, into an
# empty local test database. The library tests check the shared test database
# against this exact list (CLEAN_PROTOCOL_13_MANIFEST in
# tests/common/chat_protocol.rs) and refuse any other schema.
#
# Usage: scripts/create-reviewed-test-schema.sh postgresql://127.0.0.1:5432/<empty database>
set -euo pipefail

url="${1:?usage: $0 postgresql://127.0.0.1:5432/<empty database>}"
case "$url" in
  *[?#]*) echo "refusing a URL with parameters" >&2; exit 1 ;;
  postgresql://127.0.0.1:5432/?*) ;;
  *) echo "refusing anything but a database on 127.0.0.1:5432" >&2; exit 1 ;;
esac

cd "$(dirname "$0")/.."
source_dir="$(mktemp -d)"
trap 'rm -rf "$source_dir"' EXIT

while read -r filename; do
  cp "migrations/$filename" "$source_dir/"
done < <(sed -nE 's/^ *filename: "([0-9]+_[a-z0-9_]+\.sql)",$/\1/p' tests/common/chat_protocol.rs)

PGOPTIONS="-c chat.operation_claim_activation_approved=handlers-and-legacy-apis-sealed" \
  sqlx migrate run --source "$source_dir" --database-url "$url"
