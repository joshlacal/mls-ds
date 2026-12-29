# Self-Hosted CI Runner

Heavy Rust compilation and PostgreSQL/Docker test jobs in this repository run on a self-hosted GitHub Actions runner instead of GitHub-hosted cloud runners.

## Expected Runner Label

- **Label:** `self-hosted` (the default label applied automatically when registering a GitHub Actions runner).
- **Workflows/jobs using `self-hosted`:**
  - `.github/workflows/mls-deploy.yml`: `test` (`Run Tests`) and `db-integration-tests` (`DB-gated regression suites (--include-ignored)`)
  - `.github/workflows/sibling-heads.yml`: `heads` (runs on `pull_request` and `workflow_dispatch`; daily `schedule` is disabled)
- **Workflows/jobs remaining on GitHub-hosted runners:**
  - `mls-deploy.yml` release/security jobs (`build`, `security-scan-pr`, `security-scan`), plus `workflow-lint.yml`, `security-audit.yml`, `claude-code-review.yml`, and `claude.yml`.

## Required Local Tools

Install these tools on the machine hosting the runner:

- **Rust toolchain (`rustup`)**: Workflows run `rustup install` using `rust-toolchain.toml`.
- **Docker Engine + Docker Compose + Buildx**: Required for the PostgreSQL 16 service container, host-network PostgreSQL container (`db-integration-tests`), and the two-node federation Docker image test. Ensure port `5432` is free when test jobs run.
- **PostgreSQL client (`psql`)**: Required by `db-integration-tests` to initialize roles and the reviewed test schema.
- **`ripgrep` (`rg`)**: Required by static policy lint scripts (`did_web_builder_lint.sh`, `check_deploy_policy.sh`, etc.).
- **`python3`**: Required by repository hygiene and operations safety checks.
- **Cargo tools**: `sqlx-cli` (postgres feature), `cargo-machete`, and `cargo-deny` (installed automatically if missing, or pre-installed on `PATH`).

## Local Machine Protections

- Destructive disk-reclaiming steps (`sudo rm -rf /usr/local/lib/android /usr/share/dotnet /opt/ghc`) and `sudo apt-get` installs are gated behind `if: runner.environment == 'github-hosted'` so they never run on your machine.
- `Swatinem/rust-cache` is gated behind `if: runner.environment == 'github-hosted'`, keeping your local `~/.cargo` cache untouched and fast.
- The `db-integration-tests` job always removes its temporary `postgres` container in an `if: always()` cleanup step and creates the PostgreSQL role matching the runner's OS user (`$(id -un)`).
- Scheduled runs on `sibling-heads.yml` are disabled; trigger manually via `workflow_dispatch` or PRs.

## Registering the Runner

1. Open **Settings → Actions → Runners → New self-hosted runner** in `joshlacal/mls-ds`.
2. Download and unpack the GitHub Actions runner package for your OS/architecture.
3. Configure the runner (the `self-hosted` label is added automatically):
   ```bash
   ./config.sh --url https://github.com/joshlacal/mls-ds --token <REGISTRATION_TOKEN>
   ```
4. Start the runner interactively or install it as a background service:
   ```bash
   ./run.sh
   # Or as a service:
   ./svc.sh install && ./svc.sh start
   ```
