#!/bin/bash
#
# Catbird MLS Server Deployment Script (Host Deployment)
# Usage: ./deploy.sh <ghcr_image_ref@sha256:...> [release-manifest.json]
#
# Environment overrides:
#   IMAGE_REF                   Immutable GHCR image reference (alternative to $1)
#   RELEASE_MANIFEST            Path to release-manifest.json (alternative to $2)
#   MLS_ROOT                    Repository/deploy root (default: script directory)
#   BACKUP_DIR                  Binary backup directory (default: $MLS_ROOT/backups)
#   BINARY_PATH                 Installed binary path (default: $MLS_ROOT/target/release/catbird-server)
#   SERVER_PORT                 HTTP health-check port (default: 3001)
#   HEALTH_URL                  Full health-check base URL (default: http://localhost:${SERVER_PORT})
#   ATTESTATION_REPO            GitHub owner/repo for provenance verification (default: joshlacal/mls-ds)
#   ATTESTATION_SIGNER_WORKFLOW Signer workflow path for provenance verification
#   EXPECTED_IMAGE_REPO         Expected GHCR image repository (default: ghcr.io/joshlacal/mls-ds/mls-server)
#
# This script:
# 1. Verifies deployment prerequisites and immutable GHCR image reference
# 2. Verifies Sigstore OIDC build provenance attestation via gh attestation verify
# 3. Validates release-manifest.json (image, binary_sha256, newest_migration)
# 4. Pulls the verified image, extracts catbird-server, and verifies binary_sha256
# 5. Stops the systemd service for a migration maintenance window
# 6. Backs up the active binary to $MLS_ROOT/backups and installs the verified binary
# 7. Bootstraps and runs pending SQL migrations via sqlx under Doppler
# 8. Starts the service and verifies /health/live, /health/ready, and /health via health-check.sh
#

set -euo pipefail

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

# Configuration — derive repo root from script location (overridable via MLS_ROOT)
MLS_ROOT="${MLS_ROOT:-$(cd "$(dirname "$0")" && pwd)}"
TARGET_DIR="${TARGET_DIR:-$MLS_ROOT/target}"
BACKUP_DIR="${BACKUP_DIR:-$MLS_ROOT/backups}"
BINARY_NAME="catbird-server"
BINARY_PATH="${BINARY_PATH:-$TARGET_DIR/release/$BINARY_NAME}"
SERVICE_NAME="${SERVICE_NAME:-catbird-mls-server}"
SERVER_PORT="${SERVER_PORT:-3001}"
HEALTH_URL="${HEALTH_URL:-http://localhost:${SERVER_PORT}}"
ATTESTATION_REPO="${ATTESTATION_REPO:-joshlacal/mls-ds}"
ATTESTATION_SIGNER_WORKFLOW="${ATTESTATION_SIGNER_WORKFLOW:-${ATTESTATION_REPO}/.github/workflows/mls-deploy.yml}"
EXPECTED_IMAGE_REPO="${EXPECTED_IMAGE_REPO:-ghcr.io/joshlacal/mls-ds/mls-server}"

IMAGE_REF="${1:-${IMAGE_REF:-}}"
RELEASE_MANIFEST="${2:-${RELEASE_MANIFEST:-$MLS_ROOT/release/release-manifest.json}}"

STAGING_DIR=""
CONTAINER_ID=""

cleanup() {
    if [ -n "$CONTAINER_ID" ]; then
        docker rm -f "$CONTAINER_ID" >/dev/null 2>&1 || true
    fi
    if [ -n "$STAGING_DIR" ] && [ -d "$STAGING_DIR" ]; then
        rm -rf "$STAGING_DIR"
    fi
}
trap cleanup EXIT

compute_sha256() {
    local file="$1"
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$file" | awk '{print $1}'
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$file" | awk '{print $1}'
    else
        echo -e "${RED}ERROR: Neither sha256sum nor shasum found${NC}" >&2
        return 1
    fi
}

echo -e "${GREEN}=== Catbird MLS Server Host Deployment ===${NC}"
echo

# Step 1: Verify inputs and prerequisites before changing binary or service state.
echo -e "${YELLOW}[1/8] Verifying deployment prerequisites and image reference...${NC}"
if [ -z "$IMAGE_REF" ]; then
    echo -e "${RED}ERROR: Immutable GHCR image reference is required${NC}"
    echo "Usage: $0 <${EXPECTED_IMAGE_REPO}@sha256:...> [release-manifest.json]"
    exit 1
fi

if [[ ! "$IMAGE_REF" =~ ^${EXPECTED_IMAGE_REPO}@sha256:[0-9a-f]{64}$ ]]; then
    echo -e "${RED}ERROR: Image reference must be an immutable digest in ${EXPECTED_IMAGE_REPO}@sha256:<64-hex>${NC}"
    echo "  Received: $IMAGE_REF"
    exit 1
fi

for prerequisite in docker gh jq doppler sudo systemctl; do
    if ! command -v "$prerequisite" >/dev/null 2>&1; then
        echo -e "${RED}ERROR: Required command not found: $prerequisite${NC}"
        exit 1
    fi
done

if ! command -v sha256sum >/dev/null 2>&1 && ! command -v shasum >/dev/null 2>&1; then
    echo -e "${RED}ERROR: Required command not found: sha256sum or shasum${NC}"
    exit 1
fi

for required_script in \
    "$MLS_ROOT/server/scripts/bootstrap-sqlx-migrations.sh" \
    "$MLS_ROOT/server/scripts/run-migrations.sh" \
    "$MLS_ROOT/server/scripts/health-check.sh"
do
    if [ ! -x "$required_script" ]; then
        echo -e "${RED}ERROR: Required script is not executable: $required_script${NC}"
        exit 1
    fi
done

if [ ! -f "$RELEASE_MANIFEST" ]; then
    echo -e "${RED}ERROR: Release manifest not found: $RELEASE_MANIFEST${NC}"
    exit 1
fi

echo -e "${GREEN}✓ Prerequisites verified${NC}"
echo "  Image:    $IMAGE_REF"
echo "  Manifest: $RELEASE_MANIFEST"
echo

# Step 2: Verify Sigstore OIDC build provenance attestation before pulling or stopping service.
echo -e "${YELLOW}[2/8] Verifying Sigstore OIDC provenance attestation...${NC}"
if ! gh attestation verify "oci://${IMAGE_REF}" \
    --repo "$ATTESTATION_REPO" \
    --signer-workflow "$ATTESTATION_SIGNER_WORKFLOW"
then
    echo -e "${RED}ERROR: Image provenance attestation verification failed for $IMAGE_REF${NC}"
    exit 1
fi
echo -e "${GREEN}✓ Provenance attestation verified${NC}"
echo

# Step 3: Validate release-manifest.json before pulling or stopping service.
echo -e "${YELLOW}[3/8] Validating release manifest...${NC}"
manifest_image=$(jq -r '.image // empty' "$RELEASE_MANIFEST")
manifest_binary_sha256=$(jq -r '.binary_sha256 // empty' "$RELEASE_MANIFEST")
manifest_newest_migration=$(jq -r '.newest_migration // empty' "$RELEASE_MANIFEST")

if [ "$manifest_image" != "$IMAGE_REF" ]; then
    echo -e "${RED}ERROR: Release manifest image does not match requested image${NC}"
    echo "  Requested: $IMAGE_REF"
    echo "  Manifest:  ${manifest_image:-<missing>}"
    exit 1
fi

if [[ ! "$manifest_binary_sha256" =~ ^[0-9a-f]{64}$ ]]; then
    echo -e "${RED}ERROR: Release manifest binary_sha256 is missing or malformed: ${manifest_binary_sha256:-<missing>}${NC}"
    exit 1
fi

if [[ ! "$manifest_newest_migration" =~ ^[0-9]+$ ]]; then
    echo -e "${RED}ERROR: Release manifest newest_migration is missing or malformed: ${manifest_newest_migration:-<missing>}${NC}"
    exit 1
fi

local_newest_migration=$(printf '%s\n' "$MLS_ROOT/server/migrations"/*.sql \
    | sed -nE 's|^.*/([0-9]+)_.*[.]sql$|\1|p' \
    | sort -n \
    | tail -n1)

if [ -z "$local_newest_migration" ]; then
    echo -e "${RED}ERROR: No local SQL migrations found under $MLS_ROOT/server/migrations${NC}"
    exit 1
fi

if [ "$local_newest_migration" -lt "$manifest_newest_migration" ]; then
    echo -e "${RED}ERROR: Local migration catalog ($local_newest_migration) is older than release newest_migration ($manifest_newest_migration)${NC}"
    exit 1
fi

echo -e "${GREEN}✓ Release manifest validated${NC}"
echo "  Expected binary sha256: $manifest_binary_sha256"
echo "  Release migration:      $manifest_newest_migration (local newest: $local_newest_migration)"
echo

# Step 4: Pull verified image, extract binary, and verify binary_sha256 before stopping service.
echo -e "${YELLOW}[4/8] Pulling verified image and extracting binary...${NC}"
STAGING_DIR="$(mktemp -d)"
docker pull --quiet "$IMAGE_REF"
CONTAINER_ID="$(docker create "$IMAGE_REF")"
docker cp "${CONTAINER_ID}:/usr/local/bin/${BINARY_NAME}" "${STAGING_DIR}/${BINARY_NAME}"
docker rm "$CONTAINER_ID" >/dev/null
CONTAINER_ID=""

if [ ! -f "${STAGING_DIR}/${BINARY_NAME}" ]; then
    echo -e "${RED}ERROR: Extracted binary not found at ${STAGING_DIR}/${BINARY_NAME}${NC}"
    exit 1
fi

actual_binary_sha256="$(compute_sha256 "${STAGING_DIR}/${BINARY_NAME}")"
if [ "$actual_binary_sha256" != "$manifest_binary_sha256" ]; then
    echo -e "${RED}ERROR: Extracted binary SHA-256 mismatch${NC}"
    echo "  Expected: $manifest_binary_sha256"
    echo "  Actual:   $actual_binary_sha256"
    exit 1
fi

chmod +x "${STAGING_DIR}/${BINARY_NAME}"
echo -e "${GREEN}✓ Binary extracted and SHA-256 verified${NC}"
echo "  Size: $(du -h "${STAGING_DIR}/${BINARY_NAME}" | cut -f1)"
echo

# Step 5: Stop service before binary swap and migration bootstrap. This maintenance
# gate prevents old writers from running in the A -> A2 micro-window.
echo -e "${YELLOW}[5/8] Stopping service for migration maintenance...${NC}"
if ! sudo systemctl stop "$SERVICE_NAME"; then
    echo -e "${RED}ERROR: Could not stop $SERVICE_NAME; binary and migrations were not modified${NC}"
    exit 1
fi
echo -e "${GREEN}✓ Service stopped${NC}"
echo

# Step 6: Back up active binary and install verified binary.
echo -e "${YELLOW}[6/8] Backing up active binary and installing verified binary...${NC}"
mkdir -p "$BACKUP_DIR"
mkdir -p "$(dirname "$BINARY_PATH")"

BACKUP_FILE=""
if [ -f "$BINARY_PATH" ]; then
    BACKUP_TIMESTAMP="$(date +%Y%m%d_%H%M%S)"
    BACKUP_FILE="$BACKUP_DIR/${BINARY_NAME}.${BACKUP_TIMESTAMP}"
    cp -p "$BINARY_PATH" "$BACKUP_FILE"
    echo "  Backed up previous binary to: $BACKUP_FILE"
else
    echo "  No existing binary at $BINARY_PATH; skipping backup copy"
fi

install -m 0755 "${STAGING_DIR}/${BINARY_NAME}" "${BINARY_PATH}.new"
mv -f "${BINARY_PATH}.new" "$BINARY_PATH"
echo -e "${GREEN}✓ Verified binary installed at $BINARY_PATH${NC}"
echo

# Step 7: Run SQL migrations while the service remains stopped.
# SKIP_MIGRATIONS=true in systemd env disables the startup check, so this is the
# only deployment path that advances the SQLx ledger.
#
# Bootstrap-first: mark historical 14-digit-format migrations as applied
# (prod was seeded outside sqlx; _sqlx_migrations is missing those rows).
# Idempotent — no-op after first successful run on each DB.
echo -e "${YELLOW}[7/8] Running database migrations...${NC}"
if ! doppler run --project catbird-mls --config prd -- \
    "$MLS_ROOT/server/scripts/bootstrap-sqlx-migrations.sh"
then
    echo -e "${RED}ERROR: SQLx migration bootstrap failed; $SERVICE_NAME remains stopped${NC}"
    exit 1
fi
if ! doppler run --project catbird-mls --config prd -- \
    "$MLS_ROOT/server/scripts/run-migrations.sh"
then
    echo -e "${RED}ERROR: Database migration failed; $SERVICE_NAME remains stopped${NC}"
    exit 1
fi
echo -e "${GREEN}✓ Migrations applied${NC}"
echo

# Step 8: Start service and verify HTTP health probes via health-check.sh.
echo -e "${YELLOW}[8/8] Starting service and verifying health...${NC}"
if ! sudo systemctl start "$SERVICE_NAME"; then
    echo -e "${RED}ERROR: Service start failed; $SERVICE_NAME remains stopped${NC}"
    exit 1
fi
echo -e "${GREEN}✓ Service started${NC}"

if ! SERVER_PORT="$SERVER_PORT" "$MLS_ROOT/server/scripts/health-check.sh" "$HEALTH_URL"; then
    echo -e "${RED}ERROR: Health check failed for $HEALTH_URL${NC}"
    echo "Service status:"
    sudo systemctl status "$SERVICE_NAME" --no-pager | tail -20 || true
    echo "Recent logs:"
    sudo journalctl -u "$SERVICE_NAME" --no-pager -n 20 || true
    if [ -n "$BACKUP_FILE" ]; then
        echo "Previous binary backup: $BACKUP_FILE"
        echo "To roll back binary (does not downgrade DB schema): $MLS_ROOT/server/scripts/rollback.sh"
    fi
    exit 1
fi

echo -e "${GREEN}✓ Health checks passed${NC}"
echo

# Show recent logs
echo "Recent logs:"
sudo journalctl -u "$SERVICE_NAME" --no-pager -n 10 | tail -5 || true
echo

echo -e "${GREEN}=== Deployment Complete ===${NC}"
echo "The server is now running with the verified GHCR release binary."
echo "  Image:  $IMAGE_REF"
echo "  Binary: $BINARY_PATH"
if [ -n "$BACKUP_FILE" ]; then
    echo "  Backup: $BACKUP_FILE"
fi
echo
echo "Useful commands:"
echo "  View logs:    sudo journalctl -u $SERVICE_NAME -f"
echo "  Stop server:  sudo systemctl stop $SERVICE_NAME"
echo "  Start:        sudo systemctl start $SERVICE_NAME"
echo "  Status:       sudo systemctl status $SERVICE_NAME"
echo "  Rollback:     $MLS_ROOT/server/scripts/rollback.sh"
