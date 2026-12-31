#!/usr/bin/env bash
# Manage a unique disposable PostgreSQL container owned by a single CI job.
#
# Usage:
#   ./.github/scripts/job-postgres.sh start --state-file FILE [options]
#   ./.github/scripts/job-postgres.sh cleanup --state-file FILE
#
# Guarantees:
#   - Never removes or modifies any pre-existing container (such as `postgres`).
#   - Configures PostgreSQL on loopback (`127.0.0.1`), the selected `--port`,
#     and a unique `cluster_name` tied to the job-owned container.
#   - Readiness probing verifies both that the job-owned container is running
#     and that `127.0.0.1:<port>` serves the exact job-owned `cluster_name`,
#     so an unrelated pre-existing server on the same port cannot pass the probe.
#   - Records its container ID in FILE and removes ONLY that container ID on
#     failure or `cleanup`.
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

validate_port() {
  local port="$1"
  if [[ ! "${port}" =~ ^[0-9]+$ ]] || (( 10#${port} < 1 || 10#${port} > 65535 )); then
    echo "error: invalid --port value: ${port} (expected 1..65535)" >&2
    exit 2
  fi
}

cleanup_owned_container() {
  local cid="$1"
  local sfile="$2"
  if [[ -n "${cid}" ]]; then
    docker rm -f -- "${cid}" >/dev/null 2>&1 || true
  fi
  rm -f -- "${sfile}"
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
    validate_port "${pg_port}"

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

    # PostgreSQL limits cluster_name to NAMEDATALEN - 1 (63 bytes).
    if [[ ${#container_name} -le 63 ]]; then
      cluster_name="${container_name}"
    else
      cluster_name="${container_name:0:54}-${rand_tok}"
    fi

    container_id=$(docker run -d --name "${container_name}" --network host \
      -e POSTGRES_HOST_AUTH_METHOD=trust \
      -e "POSTGRES_USER=${pg_user}" \
      -e "POSTGRES_DB=${pg_db}" \
      "${image}" \
      postgres \
      -c "listen_addresses=127.0.0.1" \
      -c "port=${pg_port}" \
      -c "cluster_name=${cluster_name}")
    container_id=$(printf '%s' "${container_id}" | head -n 1 | tr -d '[:space:]')
    if [[ -z "${container_id}" ]]; then
      echo "error: docker run did not return a container ID for ${container_name}" >&2
      exit 1
    fi

    mkdir -p "$(dirname "${state_file}")"
    {
      printf 'CONTAINER_ID=%s\n' "${container_id}"
      printf 'CONTAINER_NAME=%s\n' "${container_name}"
      printf 'CLUSTER_NAME=%s\n' "${cluster_name}"
      printf 'PG_HOST=127.0.0.1\n'
      printf 'PG_PORT=%s\n' "${pg_port}"
    } > "${state_file}"

    attempt=1
    while [[ "${attempt}" -le "${wait_attempts}" ]]; do
      running=$(docker inspect -f '{{.State.Running}}' "${container_id}" 2>/dev/null || true)
      running=$(printf '%s' "${running}" | tr -d '[:space:]')
      if [[ "${running}" != "true" ]]; then
        echo "error: job-owned PostgreSQL container ${container_name} (${container_id}) exited before becoming ready on 127.0.0.1:${pg_port}" >&2
        docker logs "${container_id}" || true
        cleanup_owned_container "${container_id}" "${state_file}"
        exit 1
      fi

      observed_cluster=$(docker exec -e PGCONNECT_TIMEOUT=2 "${container_id}" \
        psql -h 127.0.0.1 -p "${pg_port}" -U "${pg_user}" -d "${pg_db}" -Atqc "SHOW cluster_name;" 2>/dev/null || true)
      observed_cluster=$(printf '%s' "${observed_cluster}" | head -n 1 | tr -d '[:space:]')
      if [[ "${observed_cluster}" == "${cluster_name}" ]]; then
        exit 0
      fi

      if [[ "${attempt}" -lt "${wait_attempts}" && "${wait_sleep}" != "0" ]]; then
        sleep "${wait_sleep}"
      fi
      attempt=$((attempt + 1))
    done

    echo "error: timed out waiting for job-owned PostgreSQL ${cluster_name} on 127.0.0.1:${pg_port}" >&2
    docker logs "${container_id}" || true
    cleanup_owned_container "${container_id}" "${state_file}"
    exit 1
    ;;

  cleanup)
    if [[ ! -f "${state_file}" ]]; then
      exit 0
    fi
    container_id=$(sed -n 's/^CONTAINER_ID=//p' "${state_file}" | head -n 1 | tr -d '[:space:]')
    cleanup_owned_container "${container_id}" "${state_file}"
    ;;

  *)
    echo "error: unknown subcommand: ${subcommand}" >&2
    usage
    ;;
esac
