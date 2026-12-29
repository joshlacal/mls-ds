# Self-Hosted CI Runner Preparation

Heavy Rust compilation and PostgreSQL/Docker test jobs in `.github/workflows/mls-deploy.yml` and `.github/workflows/sibling-heads.yml` currently remain on GitHub-hosted `ubuntu-latest` runners until an isolated self-hosted runner is explicitly approved.

The workflows are structured so they do not assume exclusive ownership of a shared host or mutate pre-existing files/containers if moved to an isolated self-hosted runner later.

## Current Runner Selection

- **All jobs currently stay on `ubuntu-latest`** (no unapproved `runs-on: self-hosted` routing).
- Once an isolated self-hosted runner is explicitly approved, heavy test jobs (`mls-deploy.yml`: `test`, `db-integration-tests`; `sibling-heads.yml`: `heads`) can be opted in by updating their `runs-on:` target to the approved isolated runner label.

## Shared-Host and Workspace Protections

- **No deletion of pre-existing sibling directories**: `test`, `db-integration-tests`, and `heads` each create a fresh job-owned parent directory under `${GITHUB_WORKSPACE}/.ci-jobs/<run_id>-<attempt>-<job>-XXXXXX`, check out `mls-ds` inside it, clone pinned/head siblings into that same job-owned parent directory via `--dest`, and remove only that job-owned directory in an `if: always()` cleanup step. Pre-existing sibling directories outside the checkout are never touched.
- **No deletion of pre-existing database containers**: `db-integration-tests` uses `.github/scripts/job-postgres.sh` to start a uniquely named disposable `postgres:16` container configured with `listen_addresses=127.0.0.1`, the selected `--port`, and a unique `cluster_name`. The readiness probe checks that the job-owned container is running and that `127.0.0.1:<port>` serves that exact `cluster_name` before succeeding, records its exact container ID in a job-owned state file, and cleans up only that container ID on failure or `if: always()` cleanup. Any pre-existing `postgres` container or server on the host is never touched.
- **Host-destructive steps gated**: Disk-reclaiming steps (`sudo rm -rf /usr/local/lib/android /usr/share/dotnet /opt/ghc`, `docker buildx prune -af` / `docker system prune -af`), `sudo apt-get install -y ripgrep`, and `Swatinem/rust-cache` are gated behind `if: runner.environment == 'github-hosted'`.
- **Portable PostgreSQL role setup**: `db-integration-tests` creates the PostgreSQL role matching `$(id -un)` in addition to `runner`.

## Required Tools for an Approved Isolated Runner

Before opting a job onto an isolated self-hosted runner, provision the runner environment with:

- **Rust toolchain (`rustup`)**: Workflows run `rustup install` using `rust-toolchain.toml`.
- **Docker Engine + Docker Compose + Buildx**: Required for the PostgreSQL 16 service container, host-network disposable PostgreSQL container (`db-integration-tests`), and the two-node federation Docker image test. Ensure port `5432` is free inside the isolated runner environment when `db-integration-tests` runs.
- **PostgreSQL client (`psql`)**: Required by `db-integration-tests` to initialize roles and the reviewed test schema.
- **`ripgrep` (`rg`)**: Required by static policy lint scripts (`did_web_builder_lint.sh`, `check_deploy_policy.sh`, etc.).
- **`python3`**: Required by repository hygiene and operations safety checks.
- **Cargo tools**: `sqlx-cli` (postgres feature), `cargo-machete`, and `cargo-deny` (installed automatically if missing, or pre-installed on `PATH`).

## Registering an Isolated Runner (When Approved)

1. Open **Settings → Actions → Runners → New self-hosted runner** in `joshlacal/mls-ds`.
2. Download and unpack the GitHub Actions runner package inside the isolated runner environment (VM/container/ephemeral host).
3. Configure the runner with an explicit label for the approved isolated pool:
   ```bash
   ./config.sh --url https://github.com/joshlacal/mls-ds --token <REGISTRATION_TOKEN>
   ```
4. Start the runner service and update `runs-on:` in the approved workflow jobs.
