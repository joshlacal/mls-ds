#!/usr/bin/env python3
"""Transactional dry-run & execution wrapper for the OpenMLS 0.10 (0x0010) Clean-Slate Cutover.

Enforces two absolute hard invariants:
1. Catbird `nest` user sessions (Valkey DB 1) and Bluesky DM / social push tables
   (`catbird_push_prod`) are NEVER wiped, restarted, or reduced.
2. Defaults to `--dry-run` (`ROLLBACK` across all SQL scripts). Live `COMMIT`
   requires `--execute-pq0010-cutover` AND `--backup-dir <path>`, verifies
   quiesced write services, triggers `valkey-cli BGSAVE`, writes `pg_dump -Fc`
   backups verified with `pg_restore --list`, and enforces hard pre/post
   session-count assertions (`post_count >= pre_count`).

Pure Python 3 standard library. Never logs credentials, tokens, or session keys.
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Optional
from urllib.parse import unquote, urlparse


SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parents[1]
MIGRATION_PQ0010 = REPO_ROOT / "server" / "migrations" / "20261201000001_pq0010_protocol_capabilities.sql"
EXPECTED_MIGRATION_SHA384 = (
    "faec94be0a67f41cfae4a3840be11180d83d571beca58241367547323d3efdec3661c5adcc70f9c674c724a5e560c377"
)

SQL_FILES = {
    "migration": SCRIPT_DIR / "00-apply-pq0010-migration.sql",
    "mls_wipe": SCRIPT_DIR / "01-mlsds-clean-slate-wipe.sql",
    "circle_wipe": SCRIPT_DIR / "02-circle-appview-clean-slate-wipe.sql",
    "nest_wipe": SCRIPT_DIR / "03-nest-push-clean-slate-wipe.sql",
    "post_assert": SCRIPT_DIR / "04-assert-pq0010-post-cutover.sql",
}

NEST_PROTECTED_SQL_METRICS = (
    "_sqlx_migrations",
    "push_accounts",
    "push_accounts_unrevoked",
    "user_devices_total",
    "user_devices_active",
    "chat_muted_convos",
    "chat_notified_watermarks",
    "chat_poll_state",
    "chat_mute_sync_generations",
    "push_gateway_keys_non_mls",
)


class CutoverError(RuntimeError):
    """Raised when any preflight, backup, SQL, or session-preservation gate fails."""


def utc_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def redact_db_target(db_name: str, db_url: Optional[str]) -> str:
    if not db_url:
        return f"peer:{db_name}"
    try:
        parsed = urlparse(db_url)
        if not parsed.scheme or not parsed.hostname:
            return "url:(redacted)"
        port = f":{parsed.port}" if parsed.port else ""
        path = parsed.path or ""
        return f"{parsed.scheme}://{parsed.hostname}{port}{path}"
    except Exception:
        return "url:(redacted)"


_PG_QUERY_TO_ENV: dict[str, str] = {
    "sslmode": "PGSSLMODE",
    "sslrootcert": "PGSSLROOTCERT",
    "sslcert": "PGSSLCERT",
    "sslkey": "PGSSLKEY",
    "sslcrl": "PGSSLCRL",
    "sslcrldir": "PGSSLCRLDIR",
    "ssl_min_protocol_version": "PGSSLMINPROTOCOLVERSION",
    "ssl_max_protocol_version": "PGSSLMAXPROTOCOLVERSION",
    "sslcompression": "PGSSLCOMPRESSION",
    "sslsni": "PGSSLSNI",
    "channel_binding": "PGCHANNELBINDING",
    "connect_timeout": "PGCONNECT_TIMEOUT",
    "application_name": "PGAPPNAME",
    "target_session_attrs": "PGTARGETSESSIONATTRS",
    "hostaddr": "PGHOSTADDR",
    "krbsrvname": "PGKRBSRVNAME",
    "gssencmode": "PGGSSENCMODE",
    "options": "PGOPTIONS",
}

_INHERITED_PG_TLS_ENV_KEYS: tuple[str, ...] = (
    "PGSSLMODE",
    "PGSSLROOTCERT",
    "PGSSLCERT",
    "PGSSLKEY",
    "PGSSLCRL",
    "PGSSLCRLDIR",
    "PGSSLMINPROTOCOLVERSION",
    "PGSSLMAXPROTOCOLVERSION",
    "PGSSLCOMPRESSION",
    "PGSSLSNI",
    "PGCHANNELBINDING",
    "PGGSSENCMODE",
    "PGKRBSRVNAME",
)

_VALID_SSLMODES = frozenset({"disable", "allow", "prefer", "require", "verify-ca", "verify-full"})
_REMOTE_ALLOWED_SSLMODES = frozenset({"require", "verify-ca", "verify-full"})
_VALID_CHANNEL_BINDINGS = frozenset({"disable", "prefer", "require"})
_LOOPBACK_PG_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})


def _is_loopback_pg_host(host: str) -> bool:
    normalized = host.strip().lower()
    return normalized in _LOOPBACK_PG_HOSTS or normalized.startswith("/")


def _uses_remote_pg_transport(env: dict[str, str]) -> bool:
    host = env["PGHOST"]
    hostaddr = env.get("PGHOSTADDR")
    return not _is_loopback_pg_host(host) or (
        hostaddr is not None and hostaddr not in {"127.0.0.1", "::1"}
    )


def parse_pg_url_env(db_url: str) -> tuple[str, dict[str, str]]:
    """Use supported libpq defaults and reject options that cannot be preserved."""
    try:
        parsed = urlparse(db_url)
        port = parsed.port
    except ValueError as exc:
        raise CutoverError("Malformed PostgreSQL URL") from exc
    if parsed.scheme not in ("postgres", "postgresql") or not parsed.hostname:
        raise CutoverError("Invalid PostgreSQL URL (must use postgres:// or postgresql:// with explicit host)")
    if parsed.fragment:
        raise CutoverError("Invalid PostgreSQL URL (fragments are not supported)")
    dbname = unquote((parsed.path or "").lstrip("/"))
    if not dbname or "/" in dbname:
        raise CutoverError("Invalid PostgreSQL URL database path")
    env: dict[str, str] = {
        "PGHOST": parsed.hostname,
        "PGDATABASE": dbname,
    }
    if port is not None:
        env["PGPORT"] = str(port)
    if parsed.username:
        env["PGUSER"] = unquote(parsed.username)
    if parsed.password:
        env["PGPASSWORD"] = unquote(parsed.password)

    seen_query_keys: set[str] = set()
    # libpq URI parameters use percent encoding and preserve literal '+' characters.
    for pair in parsed.query.split("&") if parsed.query else ():
        raw_key, separator, raw_value = pair.partition("=")
        if not separator or re.search(r"%(?![0-9a-fA-F]{2})", pair):
            raise CutoverError("Malformed PostgreSQL URL query parameter")
        try:
            key = unquote(raw_key, errors="strict")
            value = unquote(raw_value, errors="strict")
        except UnicodeError as exc:
            raise CutoverError("Malformed PostgreSQL URL query parameter") from exc
        if key in seen_query_keys:
            raise CutoverError(f"Duplicate PostgreSQL URL query parameter: {key!r}")
        seen_query_keys.add(key)
        env_name = _PG_QUERY_TO_ENV.get(key)
        if env_name is None:
            raise CutoverError(f"Unsupported PostgreSQL URL query parameter: {key!r}")
        if value == "":
            raise CutoverError(f"Empty PostgreSQL URL query parameter value for {key!r}")
        if key == "sslmode" and value not in _VALID_SSLMODES:
            raise CutoverError("Invalid PostgreSQL sslmode")
        if key == "channel_binding" and value not in _VALID_CHANNEL_BINDINGS:
            raise CutoverError(f"Invalid PostgreSQL channel_binding: {value!r}")
        env[env_name] = value

    if _uses_remote_pg_transport(env) and env.get("PGSSLMODE", "verify-full") not in _REMOTE_ALLOWED_SSLMODES:
        raise CutoverError("Remote PostgreSQL URL must use sslmode=verify-full, verify-ca, or require")

    return dbname, env


class PgTarget:
    def __init__(self, label: str, db_name: str, db_url: Optional[str]) -> None:
        self.label = label
        if db_url:
            parsed_db, pg_env = parse_pg_url_env(db_url)
            self.db_name = parsed_db
            self.db_url = db_url
            self.pg_env = pg_env
        else:
            if not re.fullmatch(r"[a-zA-Z0-9_]+", db_name):
                raise CutoverError(f"Invalid database identifier for {label}: {db_name!r}")
            self.db_name = db_name
            self.db_url = None
            self.pg_env = {}

    @property
    def display(self) -> str:
        return redact_db_target(self.db_name, self.db_url)

    def _base_env(self) -> dict[str, str]:
        env = {
            "PATH": os.environ.get("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"),
            "LC_ALL": "C",
        }
        if self.db_url:
            for key in _INHERITED_PG_TLS_ENV_KEYS:
                inherited = os.environ.get(key)
                if inherited:
                    env[key] = inherited
            env.update(self.pg_env)
            if _uses_remote_pg_transport(env):
                if env.setdefault("PGSSLMODE", "verify-full") not in _REMOTE_ALLOWED_SSLMODES:
                    raise CutoverError(f"Remote PostgreSQL target {self.label} requires TLS")
                # libpq otherwise prefers GSS encryption over certificate-checked TLS.
                if env.setdefault("PGGSSENCMODE", "disable") != "disable":
                    raise CutoverError(f"Remote PostgreSQL target {self.label} requires gssencmode=disable")
        return env

    def _peer_prefix(self) -> list[str]:
        prefix = ["/usr/sbin/runuser", "-u", "postgres", "--"]
        if os.geteuid() != 0:
            prefix = ["sudo", "-n", *prefix]
        return prefix

    def query_tsv(self, sql: str, timeout: int = 30) -> list[list[str]]:
        if self.db_url:
            argv = ["psql", "-X", "-v", "ON_ERROR_STOP=1", "-P", "pager=off", "-At", "-F", "\t", "-c", sql]
        else:
            argv = [
                *self._peer_prefix(),
                "psql",
                "-X",
                "-v",
                "ON_ERROR_STOP=1",
                "-P",
                "pager=off",
                "-At",
                "-F",
                "\t",
                "-d",
                self.db_name,
                "-c",
                sql,
            ]
        cp = subprocess.run(argv, env=self._base_env(), text=True, capture_output=True, timeout=timeout)
        if cp.returncode != 0:
            raise CutoverError(
                f"PostgreSQL query failed on {self.label} ({self.display}): {(cp.stderr or cp.stdout).strip()}"
            )
        rows: list[list[str]] = []
        for line in cp.stdout.splitlines():
            if line != "":
                rows.append(line.split("\t"))
        return rows

    def run_sql_file(self, sql_file: Path, variables: dict[str, str], timeout: int = 120) -> str:
        var_args: list[str] = ["-v", "ON_ERROR_STOP=1", "-v", f"expected_db={self.db_name}"]
        for k, v in sorted(variables.items()):
            if not re.fullmatch(r"[a-zA-Z_][a-zA-Z0-9_]*", k):
                raise CutoverError(f"Invalid psql variable name: {k!r}")
            var_args.extend(["-v", f"{k}={v}"])

        if self.db_url:
            argv = ["psql", "-X", "-P", "pager=off", *var_args, "-f", str(sql_file)]
        else:
            argv = [*self._peer_prefix(), "psql", "-X", "-P", "pager=off", *var_args, "-d", self.db_name, "-f", str(sql_file)]

        cp = subprocess.run(argv, env=self._base_env(), text=True, capture_output=True, timeout=timeout)
        if cp.returncode != 0:
            raise CutoverError(
                f"SQL script {sql_file.name} failed on {self.label} ({self.display}):\n{(cp.stderr or cp.stdout).strip()}"
            )
        return cp.stdout

    def pg_dump_custom(self, dest_path: Path, table: Optional[str] = None, timeout: int = 600) -> str:
        dest_path.parent.mkdir(parents=True, exist_ok=True)
        extra = [f"--table={table}"] if table else []
        if self.db_url:
            argv = ["pg_dump", "-Fc", "--no-password", *extra]
            restore_argv = ["pg_restore", "--list"]
        else:
            argv = [*self._peer_prefix(), "pg_dump", "-Fc", "--no-password", *extra, "-d", self.db_name]
            restore_argv = [*self._peer_prefix(), "pg_restore", "--list"]

        with dest_path.open("wb") as fh:
            cp = subprocess.run(argv, env=self._base_env(), stdout=fh, stderr=subprocess.PIPE, timeout=timeout)
        if cp.returncode != 0:
            err = cp.stderr.decode("utf-8", "replace").strip()
            raise CutoverError(f"pg_dump failed for {self.label} ({self.display}): {err}")
        os.chmod(dest_path, 0o600)

        with dest_path.open("rb") as fh:
            chk = subprocess.run(
                restore_argv,
                env=self._base_env(),
                stdin=fh,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
                timeout=120,
            )
        if chk.returncode != 0:
            err = chk.stderr.decode("utf-8", "replace").strip()
            raise CutoverError(f"pg_restore --list validation failed for {dest_path}: {err}")

        h = hashlib.sha256()
        with dest_path.open("rb") as fh:
            for chunk in iter(lambda: fh.read(65536), b""):
                h.update(chunk)
        return h.hexdigest()


class ValkeyInspector:
    """Read-only + BGSAVE client for Nest's Valkey session store (NEVER mutates or flushes keys)."""

    def __init__(self, host: str, port: int, db: int, key_prefix: str, cli_bin: Optional[str] = None) -> None:
        if not key_prefix.endswith(":v2:session:"):
            raise CutoverError(f"Expected Nest v2 key_prefix ending in ':v2:session:', got {key_prefix!r}")
        self.host = host
        self.port = port
        self.db = db
        self.key_prefix = key_prefix
        self.v3_prefix = key_prefix[: -len(":v2:session:")] + ":v3:"
        resolved = cli_bin or shutil.which("valkey-cli") or shutil.which("redis-cli")
        if not resolved:
            raise CutoverError("Neither valkey-cli nor redis-cli found in PATH")
        self.cli_bin = resolved

    def _run(self, *args: str, timeout: int = 30) -> str:
        # Enforce read-only / backup command allowlist so Valkey keys can NEVER be mutated.
        allowed_cmds = {"PING", "DBSIZE", "SCAN", "INFO", "BGSAVE", "LASTSAVE"}
        if not args or args[0].upper() not in allowed_cmds:
            raise CutoverError(f"Forbidden Valkey command attempted: {args[0] if args else '<empty>'}")
        env = {"PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"), "LC_ALL": "C"}
        pw = os.environ.get("PQ0010_VALKEY_PASSWORD")
        if pw:
            env["REDISCLI_AUTH"] = pw
        argv = [self.cli_bin, "-h", self.host, "-p", str(self.port), "-n", str(self.db), *args]
        cp = subprocess.run(argv, env=env, text=True, capture_output=True, timeout=timeout)
        if cp.returncode != 0:
            raise CutoverError(f"Valkey command {args[0]} failed: {(cp.stderr or cp.stdout).strip()}")
        return cp.stdout.strip()

    def scan_keys(self, pattern: str) -> set[str]:
        cursor = "0"
        seen: set[str] = set()
        while True:
            lines = self._run("SCAN", cursor, "MATCH", pattern, "COUNT", "500").splitlines()
            if not lines:
                raise CutoverError(f"Unexpected empty SCAN output for {pattern}")
            cursor = lines[0].strip()
            for k in lines[1:]:
                if k:
                    seen.add(k)
            if cursor == "0":
                break
        return seen

    def scan_count(self, pattern: str) -> int:
        return len(self.scan_keys(pattern))

    def snapshot(self) -> tuple[dict[str, int], dict[str, set[str]]]:
        pong = self._run("PING")
        if pong != "PONG":
            raise CutoverError(f"Unexpected Valkey PING reply: {pong!r}")
        dbsize_raw = self._run("DBSIZE")
        m = re.search(r"(\d+)$", dbsize_raw)
        if not m:
            raise CutoverError(f"Could not parse Valkey DBSIZE reply: {dbsize_raw!r}")
        dbsize = int(m.group(1))
        p = self.key_prefix
        protected_keys = {
            "session": self.scan_keys(f"{p}session:*"),
            "v3_ps": self.scan_keys(f"{self.v3_prefix}ps:*"),
        }
        session = len(protected_keys["session"])
        session_index = self.scan_count(f"{p}session_index:*")
        session_fp_index = self.scan_count(f"{p}session_fp_index:*")
        did_index = self.scan_count(f"{p}did_index:*")
        upgrade_retired = self.scan_count(f"{p}upgrade_retired:*")
        push_device_session = self.scan_count(f"{p}push_device_session:*")
        push_session_devices = self.scan_count(f"{p}push_session_devices:*")
        return {
            "dbsize": dbsize,
            "session": session,
            "session_index": session_index,
            "session_fp_index": session_fp_index,
            "did_index": did_index,
            "upgrade_retired": upgrade_retired,
            "active_plus_retired": session + upgrade_retired,
            "push_device_session": push_device_session,
            "push_session_devices": push_session_devices,
            "v3_ps": len(protected_keys["v3_ps"]),
        }, protected_keys

    def trigger_bgsave_and_wait(self, timeout_secs: int = 30) -> dict[str, Any]:
        before_save = int(re.findall(r"\d+", self._run("LASTSAVE"))[-1])
        env = {"PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"), "LC_ALL": "C"}
        pw = os.environ.get("PQ0010_VALKEY_PASSWORD")
        if pw:
            env["REDISCLI_AUTH"] = pw
        cp = subprocess.run(
            [self.cli_bin, "-h", self.host, "-p", str(self.port), "-n", str(self.db), "BGSAVE"],
            env=env,
            text=True,
            capture_output=True,
            timeout=30,
        )
        bgsave_out = (cp.stdout or cp.stderr).strip()
        if cp.returncode != 0 and "already in progress" not in bgsave_out.lower():
            raise CutoverError(f"Valkey BGSAVE failed: {bgsave_out}")
        time.sleep(0.1)
        deadline = time.monotonic() + timeout_secs
        while time.monotonic() < deadline:
            info = self._run("INFO", "persistence")
            kv: dict[str, str] = {}
            for line in info.splitlines():
                if ":" in line:
                    k, v = line.split(":", 1)
                    kv[k.strip()] = v.strip()
            in_prog = kv.get("rdb_bgsave_in_progress", "0")
            status = kv.get("rdb_last_bgsave_status", "unknown")
            last_save = int(kv.get("rdb_last_save_time", "0") or "0")
            if in_prog == "0" and status == "ok" and last_save >= before_save:
                return {"last_save_time": last_save, "status": status}
            time.sleep(0.5)
        raise CutoverError(f"Timed out after {timeout_secs}s waiting for Valkey BGSAVE completion")


def verify_migration_sha384() -> None:
    if not MIGRATION_PQ0010.is_file():
        raise CutoverError(f"Missing migration file: {MIGRATION_PQ0010}")
    digest = hashlib.sha384(MIGRATION_PQ0010.read_bytes()).hexdigest()
    if digest != EXPECTED_MIGRATION_SHA384:
        raise CutoverError(
            f"SHA-384 mismatch on {MIGRATION_PQ0010.name}: got {digest}, expected {EXPECTED_MIGRATION_SHA384}"
        )


def check_systemd_units_for_cutover(
    quiesced_units: tuple[str, ...],
    required_active_units: tuple[str, ...],
) -> dict[str, str]:
    states: dict[str, str] = {}
    for unit in (*quiesced_units, *required_active_units):
        cp = subprocess.run(["systemctl", "is-active", unit], text=True, capture_output=True, timeout=10)
        states[unit] = (cp.stdout or cp.stderr).strip() or "unknown"

    for unit in required_active_units:
        if states[unit] != "active":
            raise CutoverError(
                f"Refusing cutover: protected session service {unit} MUST stay active (found {states[unit]!r})"
            )
    for unit in quiesced_units:
        if states[unit] in ("active", "activating", "reloading"):
            raise CutoverError(
                f"Refusing cutover: write service {unit} is still {states[unit]!r}; stop it before --execute-pq0010-cutover"
            )
    return states


def snapshot_nest_postgres(nest_pg: PgTarget, mls_service_did: str) -> dict[str, int]:
    escaped_did = mls_service_did.replace("'", "''")
    rows = nest_pg.query_tsv(
        f"""
        SELECT '_sqlx_migrations', count(*) FROM public._sqlx_migrations
        UNION ALL SELECT 'push_accounts', count(*) FROM public.push_accounts
        UNION ALL SELECT 'push_accounts_unrevoked', count(*) FROM public.push_accounts WHERE auth_revoked_at IS NULL
        UNION ALL SELECT 'user_devices_total', count(*) FROM public.user_devices
        UNION ALL SELECT 'user_devices_active', count(*) FROM public.user_devices WHERE is_active = TRUE
        UNION ALL SELECT 'chat_muted_convos', count(*) FROM public.chat_muted_convos
        UNION ALL SELECT 'chat_notified_watermarks', count(*) FROM public.chat_notified_watermarks
        UNION ALL SELECT 'chat_poll_state', count(*) FROM public.chat_poll_state
        UNION ALL SELECT 'chat_mute_sync_generations', count(*) FROM public.chat_mute_sync_generations
        UNION ALL SELECT 'push_gateway_keys_non_mls', count(*) FROM public.push_gateway_keys WHERE allowed_mls_service_did IS DISTINCT FROM '{escaped_did}'
        UNION ALL SELECT 'push_gateway_keys_mls', count(*) FROM public.push_gateway_keys WHERE allowed_mls_service_did = '{escaped_did}'
        ORDER BY 1;
        """
    )
    return {k: int(v) for k, v in rows}


def snapshot_circle_postgres(circle_pg: PgTarget) -> dict[str, int]:
    rows = circle_pg.query_tsv(
        """
        SELECT '_sqlx_migrations', count(*) FROM public._sqlx_migrations
        UNION ALL SELECT 'oauth_sessions', count(*) FROM public.oauth_sessions
        UNION ALL SELECT 'circle_account_status', count(*) FROM public.circle_account_status
        UNION ALL SELECT 'circles', count(*) FROM public.circles
        UNION ALL SELECT 'circle_records', count(*) FROM public.circle_records
        ORDER BY 1;
        """
    )
    return {k: int(v) for k, v in rows}


def snapshot_mls_postgres(mls_pg: PgTarget) -> dict[str, Any]:
    rows = mls_pg.query_tsv(
        """
        SELECT '_sqlx_migrations', count(*)::TEXT FROM public._sqlx_migrations
        UNION ALL SELECT 'max_migration', COALESCE(max(version)::TEXT, '0') FROM public._sqlx_migrations
        UNION ALL SELECT 'chat_devices', count(*)::TEXT FROM chat.devices
        UNION ALL SELECT 'chat_conversations', count(*)::TEXT FROM chat.conversations
        UNION ALL SELECT 'chat_key_packages', count(*)::TEXT FROM chat.key_packages
        UNION ALL SELECT 'labyrinth_epoch_heads', count(*)::TEXT FROM labyrinth.epoch_heads
        UNION ALL SELECT 'labyrinth_recovery_shares', count(*)::TEXT FROM labyrinth.recovery_shares
        UNION ALL SELECT 'direct_request_receipt_keys', count(*)::TEXT FROM chat.direct_request_receipt_keys
        UNION ALL SELECT 'service_auth_admissions', count(*)::TEXT FROM chat.service_auth_admissions
        UNION ALL SELECT 'budget_pending_bytes', COALESCE((SELECT pending_bytes::TEXT FROM chat.direct_request_budget WHERE singleton = TRUE), '0')
        UNION ALL SELECT 'budget_retained_bytes', COALESCE((SELECT retained_bytes::TEXT FROM chat.direct_request_budget WHERE singleton = TRUE), '0')
        UNION ALL SELECT 'retention_floor', COALESCE((SELECT retained_floor::TEXT FROM chat.event_retention LIMIT 1), '0')
        ORDER BY 1;
        """
    )
    out: dict[str, Any] = {}
    for k, v in rows:
        out[k] = int(v) if v.lstrip("-").isdigit() else v
    return out


def assert_session_invariants(
    pre_valkey: Optional[dict[str, int]],
    post_valkey: Optional[dict[str, int]],
    pre_nest: dict[str, int],
    post_nest: dict[str, int],
    pre_circle: dict[str, int],
    post_circle: dict[str, int],
    *,
    is_commit: bool,
    allow_logout_tombstones: bool,
) -> None:
    # 1. Nest Postgres protected tables & Bluesky DM tables MUST satisfy post >= pre.
    for metric in NEST_PROTECTED_SQL_METRICS:
        if post_nest[metric] < pre_nest[metric]:
            raise CutoverError(
                f"CRITICAL INVARIANT FAILURE on Nest Postgres metric {metric!r}: "
                f"post={post_nest[metric]} < pre={pre_nest[metric]}"
            )

    if is_commit:
        if post_nest["push_gateway_keys_mls"] != 0:
            raise CutoverError(
                f"Expected 0 MLS push_gateway_keys after cutover commit, found {post_nest['push_gateway_keys_mls']}"
            )
    else:
        if post_nest["push_gateway_keys_mls"] != pre_nest["push_gateway_keys_mls"]:
            raise CutoverError(
                f"MLS push key count changed during the read-only observation: "
                f"pre={pre_nest['push_gateway_keys_mls']}, post={post_nest['push_gateway_keys_mls']}"
            )

    # 2. Circle AppView OAuth sessions & migrations MUST satisfy post >= pre.
    if post_circle["oauth_sessions"] < pre_circle["oauth_sessions"]:
        raise CutoverError(
            f"CRITICAL INVARIANT FAILURE on circle_appview.oauth_sessions: "
            f"post={post_circle['oauth_sessions']} < pre={pre_circle['oauth_sessions']}"
        )
    if post_circle["_sqlx_migrations"] != pre_circle["_sqlx_migrations"]:
        raise CutoverError("circle_appview._sqlx_migrations count changed unexpectedly")
    if is_commit and post_circle["circles"] != 0:
        raise CutoverError(f"Expected 0 circles after cutover commit, found {post_circle['circles']}")
    if not is_commit and post_circle["circles"] != pre_circle["circles"]:
        raise CutoverError("Circle count changed during the read-only observation")

    # 3. Valkey DB 1 Catbird user sessions MUST satisfy post >= pre.
    if (pre_valkey is None) != (post_valkey is None):
        raise CutoverError("Valkey preservation gate needs both pre- and post-cutover snapshots")
    if pre_valkey is not None and post_valkey is not None:
        # v2 retirement markers cannot account for the loss of a v3 session.
        if post_valkey["v3_ps"] < pre_valkey["v3_ps"]:
            raise CutoverError(
                f"CRITICAL VALKEY SESSION LOSS on v3_ps: pre={pre_valkey['v3_ps']}, post={post_valkey['v3_ps']}"
            )
        if post_valkey["active_plus_retired"] < pre_valkey["active_plus_retired"]:
            raise CutoverError(
                "CRITICAL VALKEY SESSION LOSS: active_plus_retired decreased "
                f"({pre_valkey['active_plus_retired']} -> {post_valkey['active_plus_retired']})"
            )
        retired_delta = max(0, post_valkey["upgrade_retired"] - pre_valkey["upgrade_retired"])
        allowed_drop = retired_delta if allow_logout_tombstones else 0
        for key in ("session", "session_index", "session_fp_index"):
            if post_valkey[key] < pre_valkey[key] - allowed_drop:
                raise CutoverError(
                    f"CRITICAL VALKEY SESSION LOSS on {key}: pre={pre_valkey[key]}, post={post_valkey[key]} "
                    f"(retired_delta={retired_delta})"
                )
        if allowed_drop == 0:
            for key in ("did_index", "push_device_session", "push_session_devices"):
                if post_valkey[key] < pre_valkey[key]:
                    raise CutoverError(
                        f"CRITICAL VALKEY SESSION INDEX LOSS on {key}: "
                        f"pre={pre_valkey[key]}, post={post_valkey[key]}"
                    )


def record_progress(journal: Path, step: str, state: str, *, create: bool = False) -> None:
    flags = os.O_WRONLY | os.O_CREAT | (os.O_EXCL if create else os.O_APPEND)
    fd = os.open(journal, flags, 0o600)
    with os.fdopen(fd, "a") as file:
        file.write(json.dumps({"at": utc_iso(), "step": step, "state": state}) + "\n")
        file.flush()
        os.fsync(file.fileno())


def stage_world_readable_sql_tree() -> tempfile.TemporaryDirectory[str]:
    """Copy non-secret repo SQL files into a 0755 /tmp tree so `runuser -u postgres` works even from /root."""
    tmp = tempfile.TemporaryDirectory(prefix="pq0010-cutover-sql-")
    root = Path(tmp.name)
    os.chmod(root, 0o755)
    mig_dir = root / "server" / "migrations"
    cut_dir = root / "scripts" / "pq0010-cutover"
    mig_dir.mkdir(parents=True, exist_ok=True)
    cut_dir.mkdir(parents=True, exist_ok=True)
    for d in (root / "server", mig_dir, root / "scripts", cut_dir):
        os.chmod(d, 0o755)

    dst_mig = mig_dir / MIGRATION_PQ0010.name
    shutil.copyfile(MIGRATION_PQ0010, dst_mig)
    os.chmod(dst_mig, 0o644)

    for src in SQL_FILES.values():
        if not src.is_file():
            raise CutoverError(f"Missing SQL file: {src}")
        dst = cut_dir / src.name
        shutil.copyfile(src, dst)
        os.chmod(dst, 0o644)
    return tmp


def export_pre_cutover_inventory(
    mls_pg: PgTarget,
    circle_pg: PgTarget,
    nest_pg: PgTarget,
    mls_service_did: str,
    dest: Path,
) -> None:
    """Export non-secret pre-cutover structural metadata (never tokens or ciphertexts)."""
    escaped_did = mls_service_did.replace("'", "''")
    circles = [
        {"space_uri": r[0], "authority_did": r[1], "space_type": r[2]}
        for r in circle_pg.query_tsv("SELECT space_uri, authority_did, space_type FROM public.circles ORDER BY space_uri;")
    ]
    conv_spaces = [
        {"conversation_id": r[0], "space_uri": r[1]}
        for r in mls_pg.query_tsv("SELECT conversation_id::TEXT, space_uri FROM chat.conversation_spaces ORDER BY 1;")
    ]
    labyrinth_heads = [
        {"did": r[0], "epoch_number": int(r[1])}
        for r in mls_pg.query_tsv("SELECT did, epoch_number::TEXT FROM labyrinth.epoch_heads ORDER BY 1, 2;")
    ]
    gateway_key_hashes = [
        {"push_key_sha256_hex": r[0], "app_id": r[1], "platform": r[2]}
        for r in nest_pg.query_tsv(
            f"SELECT encode(push_key_sha256, 'hex'), app_id, platform "
            f"FROM public.push_gateway_keys WHERE allowed_mls_service_did = '{escaped_did}' ORDER BY 1;"
        )
    ]
    payload = {
        "captured_at_utc": utc_iso(),
        "circle_spaces_count": len(circles),
        "circle_spaces": circles,
        "mls_conversation_spaces_count": len(conv_spaces),
        "mls_conversation_spaces": conv_spaces,
        "labyrinth_epoch_heads_count": len(labyrinth_heads),
        "labyrinth_epoch_heads": labyrinth_heads,
        "nest_mls_push_gateway_keys_count": len(gateway_key_hashes),
        "nest_mls_push_gateway_key_hashes": gateway_key_hashes,
    }
    dest.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    os.chmod(dest, 0o600)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Transactional OpenMLS 0.10 (0x0010) Clean-Slate Cutover runner (defaults to --dry-run ROLLBACK)."
    )
    mode = p.add_mutually_exclusive_group()
    mode.add_argument(
        "--dry-run",
        action="store_true",
        help="Run all migration & wipe SQL scripts with pq0010_commit=0 (ROLLBACK) and verify zero mutation (default).",
    )
    mode.add_argument(
        "--execute-pq0010-cutover",
        action="store_true",
        help="Commit the Phase 2 migration & clean-slate wipes after verified backups and session-count gates.",
    )
    p.add_argument(
        "--backup-dir",
        type=Path,
        help="Required for --execute-pq0010-cutover: directory for pg_dump backups and pre/post session receipts.",
    )
    p.add_argument("--mls-db", default="catbird_mls", help="MLS database name under local postgres peer auth.")
    p.add_argument("--circle-db", default="circle_appview", help="Circle AppView database name under peer auth.")
    p.add_argument("--nest-db", default="catbird_push_prod", help="Nest push database name under peer auth.")
    p.add_argument("--mls-db-url", help="Optional PostgreSQL URL override for MLS DB (credentials never logged).")
    p.add_argument("--circle-db-url", help="Optional PostgreSQL URL override for Circle AppView DB.")
    p.add_argument("--nest-db-url", help="Optional PostgreSQL URL override for Nest push DB.")
    p.add_argument("--mls-service-did", default="did:web:chat.catbird.blue", help="Target MLS service DID in push_gateway_keys.")
    p.add_argument("--allow-custom-mls-did", action="store_true", help="Allow non-default --mls-service-did (test harnesses only).")
    p.add_argument("--allow-unbootstrapped", action="store_true", help="Allow 0 rows in chat.protocol_instances/event_retention (test harnesses only).")
    p.add_argument("--valkey-host", default="127.0.0.1", help="Valkey/Redis host for Nest session verification.")
    p.add_argument("--valkey-port", type=int, default=6379, help="Valkey/Redis port.")
    p.add_argument("--valkey-db", type=int, default=1, help="Valkey/Redis logical DB index (prod Nest uses DB 1).")
    p.add_argument("--valkey-key-prefix", default="catbird:v2:session:", help="Nest Redis v2 session key prefix.")
    p.add_argument("--valkey-cli", help="Optional explicit path to valkey-cli / redis-cli.")
    p.add_argument(
        "--skip-valkey-check",
        action="store_true",
        help="Skip Valkey session inspection ONLY in local PostgreSQL-only unit tests (forbidden on production).",
    )
    p.add_argument(
        "--skip-systemd-check",
        action="store_true",
        help="Skip systemd unit quiesce check ONLY in local/container test harnesses.",
    )
    p.add_argument(
        "--allow-explicit-logout-tombstones",
        action="store_true",
        help="Permit active Valkey session count to decrease only by exact matching increase in upgrade_retired:* tombstones.",
    )
    return p


def main(argv: Optional[list[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    is_commit = bool(args.execute_pq0010_cutover)
    mode_label = "EXECUTE_COMMIT" if is_commit else "DRY_RUN_ROLLBACK"

    if is_commit and args.backup_dir is None:
        parser.error("--execute-pq0010-cutover requires --backup-dir <path>")
    if is_commit and args.skip_valkey_check and not (args.mls_db_url and args.circle_db_url and args.nest_db_url):
        parser.error("--skip-valkey-check cannot be combined with peer-auth production cutover")

    verify_migration_sha384()

    mls_pg = PgTarget("mls-ds", args.mls_db, args.mls_db_url)
    circle_pg = PgTarget("circle-appview", args.circle_db, args.circle_db_url)
    nest_pg = PgTarget("nest-push", args.nest_db, args.nest_db_url)

    valkey: Optional[ValkeyInspector] = None
    if not args.skip_valkey_check:
        valkey = ValkeyInspector(
            host=args.valkey_host,
            port=args.valkey_port,
            db=args.valkey_db,
            key_prefix=args.valkey_key_prefix,
            cli_bin=args.valkey_cli,
        )

    systemd_states: Optional[dict[str, str]] = None
    if is_commit and not args.skip_systemd_check:
        systemd_states = check_systemd_units_for_cutover(
            quiesced_units=("catbird-mls-server.service", "catbird-circle-appview.service"),
            required_active_units=("valkey-server.service", "catbird-nest-prod.service"),
        )

    backup_hashes: dict[str, str] = {}
    valkey_bgsave: Optional[dict[str, Any]] = None
    journal: Optional[Path] = None
    if args.backup_dir is not None:
        args.backup_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        if not args.backup_dir.is_dir() or args.backup_dir.stat().st_mode & 0o077:
            raise CutoverError("Receipt directory must be private (mode 0700)")
        if is_commit:
            existing_artifacts = [
                p.name
                for p in (
                    args.backup_dir / "catbird_mls.dump",
                    args.backup_dir / "circle_appview.dump",
                    args.backup_dir / "catbird_push_prod.dump",
                    args.backup_dir / "catbird_push_prod_push_gateway_keys.dump",
                    args.backup_dir / "cutover-receipt.json",
                    args.backup_dir / "cutover-progress.jsonl",
                    args.backup_dir / "pre-cutover-inventory.json",
                    args.backup_dir / "pre-nest-sessions.json",
                    args.backup_dir / "post-nest-sessions.json",
                )
                if p.exists()
            ]
            if existing_artifacts:
                raise CutoverError(
                    f"Refusing to overwrite existing backup artifacts in {args.backup_dir}: {existing_artifacts}. "
                    "Pass a fresh timestamped --backup-dir."
                )

    if is_commit:
        assert args.backup_dir is not None
        journal = args.backup_dir / "cutover-progress.jsonl"
        try:
            record_progress(journal, "backup", "started", create=True)
        except FileExistsError as exc:
            raise CutoverError(f"Cutover already started in {args.backup_dir}") from exc
        if valkey is not None:
            valkey_bgsave = valkey.trigger_bgsave_and_wait()
        backup_hashes["catbird_mls.dump"] = mls_pg.pg_dump_custom(args.backup_dir / "catbird_mls.dump")
        backup_hashes["circle_appview.dump"] = circle_pg.pg_dump_custom(args.backup_dir / "circle_appview.dump")
        backup_hashes["catbird_push_prod.dump"] = nest_pg.pg_dump_custom(args.backup_dir / "catbird_push_prod.dump")
        backup_hashes["catbird_push_prod_push_gateway_keys.dump"] = nest_pg.pg_dump_custom(
            args.backup_dir / "catbird_push_prod_push_gateway_keys.dump",
            table="public.push_gateway_keys",
        )
        export_pre_cutover_inventory(
            mls_pg,
            circle_pg,
            nest_pg,
            args.mls_service_did,
            args.backup_dir / "pre-cutover-inventory.json",
        )

        record_progress(journal, "backup", "completed")

    pre_nest = snapshot_nest_postgres(nest_pg, args.mls_service_did)
    pre_circle = snapshot_circle_postgres(circle_pg)
    pre_mls = snapshot_mls_postgres(mls_pg)
    pre_valkey, pre_session_keys = valkey.snapshot() if valkey is not None else (None, {})

    if journal is not None:
        pre_path = args.backup_dir / "pre-nest-sessions.json"
        pre_path.write_text(
            json.dumps(
                {
                    "captured_at_utc": utc_iso(),
                    "mode": mode_label,
                    "valkey": pre_valkey,
                    "nest_postgres": pre_nest,
                    "circle_postgres": pre_circle,
                    "mls_postgres": pre_mls,
                },
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
        os.chmod(pre_path, 0o600)

    allow_unboot = "1" if args.allow_unbootstrapped else "0"
    allow_custom_did = "1" if args.allow_custom_mls_did else "0"
    steps = (
        ("migration", mls_pg, {}),
        ("mls_wipe", mls_pg, {"allow_unbootstrapped": allow_unboot}),
        ("circle_wipe", circle_pg, {}),
        (
            "nest_wipe",
            nest_pg,
            {"mls_service_did": args.mls_service_did, "allow_custom_mls_did": allow_custom_did},
        ),
    )

    with stage_world_readable_sql_tree() as tmp_root_str:
        staged_cut_dir = Path(tmp_root_str) / "scripts" / "pq0010-cutover"
        # Validate every target before allowing the first commit.
        for step, db, variables in steps:
            db.run_sql_file(staged_cut_dir / SQL_FILES[step].name, {"pq0010_commit": "0", **variables})
        if journal is not None:
            for step, db, variables in steps:
                record_progress(journal, step, "started")
                db.run_sql_file(staged_cut_dir / SQL_FILES[step].name, {"pq0010_commit": "1", **variables})
                record_progress(journal, step, "completed")
            mls_pg.run_sql_file(
                staged_cut_dir / SQL_FILES["post_assert"].name, {"allow_unbootstrapped": allow_unboot}
            )

    post_nest = snapshot_nest_postgres(nest_pg, args.mls_service_did)
    post_circle = snapshot_circle_postgres(circle_pg)
    post_mls = snapshot_mls_postgres(mls_pg)
    post_valkey, post_session_keys = valkey.snapshot() if valkey is not None else (None, {})
    # Counts alone can hide a missing session behind a newly created session.
    # Never serialize key names. The legacy v2 tombstone override remains count-based.
    for scope, previous_keys in pre_session_keys.items():
        missing_count = len(previous_keys - post_session_keys[scope])
        if missing_count and (scope == "v3_ps" or not args.allow_explicit_logout_tombstones):
            raise CutoverError(f"CRITICAL VALKEY SESSION LOSS on {scope}: {missing_count} session key(s) missing")

    if not is_commit:
        if post_mls != pre_mls:
            raise CutoverError(f"MLS state changed during the read-only observation: pre={pre_mls}, post={post_mls}")

    assert_session_invariants(
        pre_valkey,
        post_valkey,
        pre_nest,
        post_nest,
        pre_circle,
        post_circle,
        is_commit=is_commit,
        allow_logout_tombstones=args.allow_explicit_logout_tombstones,
    )

    summary = {
        "status": "ok",
        "mode": mode_label,
        "completed_at_utc": utc_iso(),
        "targets": {
            "mls_db": mls_pg.display,
            "circle_db": circle_pg.display,
            "nest_db": nest_pg.display,
            "valkey": f"{args.valkey_host}:{args.valkey_port}/{args.valkey_db}" if valkey else "skipped",
        },
        "systemd_states": systemd_states,
        "valkey_bgsave": valkey_bgsave,
        "backup_sha256": backup_hashes,
        "valkey_pre": pre_valkey,
        "valkey_post": post_valkey,
        "nest_pre": pre_nest,
        "nest_post": post_nest,
        "circle_pre": pre_circle,
        "circle_post": post_circle,
        "mls_pre": pre_mls,
        "mls_post": post_mls,
    }

    if journal is not None:
        record_progress(journal, "verification", "completed")
        post_path = args.backup_dir / "post-nest-sessions.json"
        post_path.write_text(
            json.dumps(
                {
                    "captured_at_utc": summary["completed_at_utc"],
                    "mode": mode_label,
                    "valkey": post_valkey,
                    "nest_postgres": post_nest,
                    "circle_postgres": post_circle,
                    "mls_postgres": post_mls,
                },
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
        os.chmod(post_path, 0o600)
        receipt_path = args.backup_dir / "cutover-receipt.json"
        fd, temp_path = tempfile.mkstemp(prefix=".cutover-receipt-", dir=args.backup_dir)
        with os.fdopen(fd, "w", encoding="utf-8") as file:
            file.write(json.dumps(summary, indent=2) + "\n")
            file.flush()
            os.fsync(file.fileno())
        os.replace(temp_path, receipt_path)
    elif args.backup_dir is not None:
        # Refuse to overwrite even a previous dry-run report.
        report_path = args.backup_dir / "dry-run-receipt.json"
        fd = os.open(report_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as file:
            file.write(json.dumps(summary, indent=2) + "\n")

    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except CutoverError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        raise SystemExit(1)
