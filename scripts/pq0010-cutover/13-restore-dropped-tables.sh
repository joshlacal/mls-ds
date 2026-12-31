#!/usr/bin/env bash
# Undo step 13 without losing messages sent since: restore only the objects that
# 20261231000001_drop_labyrinth_and_space_host.sql removed, with their rows, from the
# dump taken just before it, and take the migration back out of the sqlx ledger.
#
# Usage: 13-restore-dropped-tables.sh DUMP DATABASE [--commit]
# Without --commit it only lists what it would restore. Run as the database
# administrator with the mls-ds service stopped. Connection settings come from the
# usual PG* environment variables.
set -euo pipefail

dump=${1:?dump file}
database=${2:?database name}
mode=${3:-}
objects=' (partridge|authorized_space_subscribers|conversation_space[a-z_]*|managed_space[a-z_]*|space_[a-z_]+|withdraw_lost_space_grants|lock_deleted_managed_grants|claim_blob_object_gc|wipe_closed_conversation_operational_rows)([ (]|$)'

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

pg_restore --list "$dump" > "$work/all"
grep -vE '^;' "$work/all" | grep -E "$objects" > "$work/selected" || true
for required in 'SCHEMA - partridge ' 'TABLE DATA partridge recovery_shares ' \
  'TABLE DATA partridge epoch_heads ' 'TABLE DATA chat conversation_spaces ' \
  'FUNCTION chat wipe_closed_conversation_operational_rows'; do
  grep -qF "$required" "$work/selected" || {
    echo "The dump has no entry for: $required" >&2
    exit 1
  }
done
echo "$(wc -l < "$work/selected") objects to restore from $dump"

if [[ $mode != --commit ]]; then
  cut -d' ' -f4- "$work/selected"
  exit 0
fi

pg_restore --use-list="$work/selected" --file="$work/restore.sql" "$dump"
{
  cat <<'SQL'
DO $guard$
BEGIN
  ASSERT (SELECT max(version) FROM public._sqlx_migrations) = 20261231000001,
    'Step 13 is not the newest migration in this database; do not run this restore';
  ASSERT to_regnamespace('partridge') IS NULL,
    'The partridge schema is still present; there is nothing to restore';
END
$guard$;
DROP FUNCTION chat.wipe_closed_conversation_operational_rows(UUID);
SQL
  cat "$work/restore.sql"
  cat <<'SQL'
DELETE FROM public._sqlx_migrations WHERE version = 20261231000001;
SQL
} > "$work/rollback.sql"
psql -X -v ON_ERROR_STOP=1 --single-transaction --quiet -d "$database" -f "$work/rollback.sql" > /dev/null
echo "Restored. $database is back at migration $(psql -X -At -d "$database" -c 'SELECT max(version) FROM public._sqlx_migrations')."
