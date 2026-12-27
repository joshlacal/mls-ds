#!/usr/bin/env bash
# Deploy a verified mls-ds container image digest via catbird-deploy with:
#   1. release-manifest.json validation (image digest, newest_migration, UID 999)
#   2. Read-only PostgreSQL _sqlx_migrations readiness check (SKIP_MIGRATIONS=1)
#   3. Post-deploy /health verification on port 3001
#   4. Automatic rollback to the prior pinned digest if /health fails
set -euo pipefail

MANIFEST_PATH="${MANIFEST_PATH:-release-manifest.json}"
DEPLOY_CMD="${DEPLOY_CMD:-catbird-deploy}"
STATE_FILE="${STATE_FILE:-/var/lib/catbird-mls/current-image-digest}"
HEALTH_HOST="${HEALTH_HOST:-127.0.0.1}"
HEALTH_PORT="${HEALTH_PORT:-3001}"
HEALTH_PATH="${HEALTH_PATH:-/health}"
HEALTH_RETRIES="${HEALTH_RETRIES:-15}"
HEALTH_INTERVAL_SECS="${HEALTH_INTERVAL_SECS:-2}"
HEALTH_TIMEOUT_SECS="${HEALTH_TIMEOUT_SECS:-5}"
EXPECTED_RUNTIME_UID="${EXPECTED_RUNTIME_UID:-999}"
SKIP_MIGRATIONS="${SKIP_MIGRATIONS:-1}"

if [ "$SKIP_MIGRATIONS" != "1" ]; then
  echo "ERROR: SKIP_MIGRATIONS must be 1 for managed mls-ds rollouts (got '$SKIP_MIGRATIONS')" >&2
  exit 1
fi

if [ ! -f "$MANIFEST_PATH" ]; then
  echo "ERROR: Release manifest not found: $MANIFEST_PATH" >&2
  exit 1
fi

if [ -z "${DATABASE_URL:-}" ]; then
  echo "ERROR: DATABASE_URL must be set for read-only schema readiness verification" >&2
  exit 1
fi

IMAGE_REF="$(jq -er '.image' "$MANIFEST_PATH")"
NEWEST_MIGRATION="$(jq -er '.newest_migration' "$MANIFEST_PATH")"
RUNTIME_ID="$(jq -er '.runtime_id' "$MANIFEST_PATH")"

if ! [[ "$IMAGE_REF" =~ @sha256:[0-9a-f]{64}$ ]]; then
  echo "ERROR: Release image must be pinned by sha256 digest (got '$IMAGE_REF')" >&2
  exit 1
fi

if ! [[ "$NEWEST_MIGRATION" =~ ^[0-9]+$ ]]; then
  echo "ERROR: Invalid newest_migration in manifest (got '$NEWEST_MIGRATION')" >&2
  exit 1
fi

if [[ "$RUNTIME_ID" != *"uid=${EXPECTED_RUNTIME_UID}("* ]]; then
  echo "ERROR: Runtime UID mismatch; expected uid=${EXPECTED_RUNTIME_UID}, got '$RUNTIME_ID'" >&2
  exit 1
fi

echo "[1/4] Verifying target database schema readiness (required migration >= ${NEWEST_MIGRATION})..."
DB_MIGRATION="$(
  psql "$DATABASE_URL" -X -t -A -v ON_ERROR_STOP=1 \
    -c "SELECT COALESCE(MAX(version), 0) FROM _sqlx_migrations WHERE success = true;" \
  | tr -d '[:space:]'
)"

if ! [[ "$DB_MIGRATION" =~ ^[0-9]+$ ]]; then
  echo "ERROR: Could not read applied migration version from _sqlx_migrations (got '$DB_MIGRATION')" >&2
  exit 1
fi

if (( DB_MIGRATION < NEWEST_MIGRATION )); then
  echo "ERROR: Target database migration ${DB_MIGRATION} is behind release requirement ${NEWEST_MIGRATION}; refusing deploy with SKIP_MIGRATIONS=1" >&2
  exit 1
fi
echo "Schema readiness verified: db_migration=${DB_MIGRATION} >= required=${NEWEST_MIGRATION}"

PREVIOUS_IMAGE_REF="${PREVIOUS_IMAGE_REF:-}"
if [ -z "$PREVIOUS_IMAGE_REF" ] && [ -f "$STATE_FILE" ]; then
  PREVIOUS_IMAGE_REF="$(tr -d '[:space:]' < "$STATE_FILE")"
fi

check_health() {
  local url="http://${HEALTH_HOST}:${HEALTH_PORT}${HEALTH_PATH}"
  local attempt
  for attempt in $(seq 1 "$HEALTH_RETRIES"); do
    if curl -fsS --max-time "$HEALTH_TIMEOUT_SECS" "$url" >/dev/null 2>&1; then
      echo "Health check passed on attempt ${attempt}/${HEALTH_RETRIES}: ${url}"
      return 0
    fi
    echo "Health check attempt ${attempt}/${HEALTH_RETRIES} failed for ${url}" >&2
    if [ "$attempt" -lt "$HEALTH_RETRIES" ]; then
      sleep "$HEALTH_INTERVAL_SECS"
    fi
  done
  return 1
}

echo "[2/4] Deploying pinned image digest via ${DEPLOY_CMD}: ${IMAGE_REF}"
SKIP_MIGRATIONS=1 SERVER_PORT="$HEALTH_PORT" "$DEPLOY_CMD" "$IMAGE_REF"

echo "[3/4] Running post-deploy health check on port ${HEALTH_PORT}..."
if check_health; then
  echo "[4/4] Recording active image digest in ${STATE_FILE}"
  mkdir -p "$(dirname "$STATE_FILE")"
  tmp_state="$(mktemp "$(dirname "$STATE_FILE")/.current-image-digest.XXXXXX")"
  printf '%s\n' "$IMAGE_REF" > "$tmp_state"
  mv "$tmp_state" "$STATE_FILE"
  echo "Deployment succeeded for ${IMAGE_REF}"
  exit 0
fi

echo "ERROR: Post-deploy health check failed for ${IMAGE_REF} on port ${HEALTH_PORT}" >&2
if [ -n "$PREVIOUS_IMAGE_REF" ] && [ "$PREVIOUS_IMAGE_REF" != "$IMAGE_REF" ]; then
  echo "[rollback] Restoring previous pinned image digest: ${PREVIOUS_IMAGE_REF}" >&2
  SKIP_MIGRATIONS=1 SERVER_PORT="$HEALTH_PORT" "$DEPLOY_CMD" "$PREVIOUS_IMAGE_REF"
  if check_health; then
    echo "[rollback] Previous image digest ${PREVIOUS_IMAGE_REF} is healthy on port ${HEALTH_PORT}" >&2
  else
    echo "ERROR: Rollback health check also failed for ${PREVIOUS_IMAGE_REF}" >&2
  fi
else
  echo "WARN: No distinct previous image digest recorded in ${STATE_FILE}; skipping automatic rollback" >&2
fi

exit 1
