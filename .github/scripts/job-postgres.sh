#!/usr/bin/env bash
# Manage a unique disposable PostgreSQL container owned by a single CI job.
#
# Usage:
#   ./.github/scripts/job-postgres.sh start --state-file FILE [options]
#   ./.github/scripts/job-postgres.sh cleanup --state-file FILE
#
# Guarantees:
#   - Never removes or modifies any pre-existing container (such as `postgres`).
#   - Starts a uniquely named container and records its container ID in FILE.
#   - Cleanup removes ONLY the container ID recorded in FILE for this job.
set -euo pipefail

usage() {
  cat >&2 <<'EOF'
usage:
  job-postgres.sh start --state-file FILE [--name-prefix PREFIX] [--image IMAGE] [--db DB] [--user USER] [--port PORT] [--wait-attempts N] [--wait-sleep SEC]
  job-postgres.sh cleanup --state-file FILE
EOF
  exit 2
}

sanitize_token() {
  printf '%s' "$1" | tr -c 'A-Za-z0-9_.-' '-' | sed -E 's/^-+//; s/-+$//'
}

random_hex() {
  python3 -c 'import secrets; print(secrets.token_hex(4))'
}

if [[ $# -lt 1 ]]; then
  usage
fi

subcommand="$1"
shift

state_file=""
name_prefix="mls-ds-pg"
image="postgres:16"
pg_db="catbird_chat_protocol_test_20260722"
pg_user="anonymous"
pg_port="5432"
wait_attempts="60"
wait_sleep="2"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --state-file)
      [[ $# -ge 2 ]] || usage
      state_file="$2"
      shift 2
      ;;
    --name-prefix)
      [[ $# -ge 2 ]] || usage
      name_prefix="$2"
      shift 2
      ;;
    --image)
      [[ $# -ge 2 ]] || usage
      image="$2"
      shift 2
      ;;
    --db)
      [[ $# -ge 2 ]] || usage
      pg_db="$2"
      shift 2
      ;;
    --user)
      [[ $# -ge 2 ]] || usage
      pg_user="$2"
      shift 2
      ;;
    --port)
      [[ $# -ge 2 ]] || usage
      pg_port="$2"
      shift 2
      ;;
    --wait-attempts)
      [[ $# -ge 2 ]] || usage
      wait_attempts="$2"
      shift 2
      ;;
    --wait-sleep)
      [[ $# -ge 2 ]] || usage
      wait_sleep="$2"
      shift 2
      ;;
    *)
      echo "error: unknown option: $1" >&2
      usage
      ;;
  esac
done

if [[ -z "${state_file}" ]]; then
  echo "error: --state-file is required" >&2
  usage
fi

case "${subcommand}" in
  start)
    if [[ -s "${state_file}" ]]; then
      echo "error: state file already exists and is non-empty: ${state_file}" >&2
      exit 1
    fi

    prefix_tok=$(sanitize_token "${name_prefix}")
    run_tok=$(sanitize_token "${GITHUB_RUN_ID:-local}")
    attempt_tok=$(sanitize_token "${GITHUB_RUN_ATTEMPT:-0}")
    job_tok=$(sanitize_token "${GITHUB_JOB:-db}")
    rand_tok=$(random_hex)
    container_name="${prefix_tok:-mls-ds-pg}-${run_tok:-local}-${attempt_tok:-0}-${job_tok:-db}-${rand_tok}"

    container_id=$(docker run -d --name "${container_name}" --network host \
      -e POSTGRES_HOST_AUTH_METHOD=trust \
      -e "POSTGRES_USER=${pg_user}" \
      -e "POSTGRES_DB=${pg_db}" \
      "${image}")
    container_id=$(printf '%s' "${container_id}" | head -n 1 | tr -d '[:space:]')
    if [[ -z "${container_id}" ]]; then
      echo "error: docker run did not return a container ID for ${container_name}" >&2
      exit 1
    fi

    mkdir -p "$(dirname "${state_file}")"
    {
      printf 'CONTAINER_ID=%s\n' "${container_id}"
      printf 'CONTAINER_NAME=%s\n' "${container_name}"
    } > "${state_file}"

    attempt=1
    while [[ "${attempt}" -le "${wait_attempts}" ]]; do
      if docker exec "${container_id}" pg_isready -h 127.0.0.1 -p "${pg_port}"; then
        exit 0
      fi
      if [[ "${attempt}" -lt "${wait_attempts}" && "${wait_sleep}" != "0" ]]; then
        sleep "${wait_sleep}"
      fi
      attempt=$((attempt + 1))
    done

    docker logs "${container_id}" || true
    exit 1
    ;;

  cleanup)
    if [[ ! -f "${state_file}" ]]; then
      exit 0
    fi
    container_id=$(sed -n 's/^CONTAINER_ID=//p' "${state_file}" | head -n 1 | tr -d '[:space:]')
    if [[ -n "${container_id}" ]]; then
      docker rm -f -- "${container_id}" >/dev/null 2>&1 || true
    fi
    rm -f -- "${state_file}"
    ;;

  *)
    echo "error: unknown subcommand: ${subcommand}" >&2
    usage
    ;;
esac
