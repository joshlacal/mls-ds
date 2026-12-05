#!/usr/bin/env python3
"""Audit Gap 5 helper: inventory and purge test Circle & Labyrinth Spaces / mailboxKeys on PDSes.

Truncating `circle_appview` and `catbird_mls` alone leaves surviving pre-cutover Spaces on
Swan or external PDSes (`blue.catbird.circle*`, `blue.catbird.labyrinth.*`) and repo records
in `blue.catbird.labyrinth.mailboxKeys`. This helper:
  1. Defaults to `--dry-run` (100% read-only inventory).
  2. Requires an explicit `--allow-did <did>` allowlist (refuses wildcard/unbounded runs).
  3. Never touches non-Catbird Spaces (such as `app.bulleted.space` or `my.bulletin.board`)
     and never logs out or invalidates any Catbird `nest` session.
  4. Reads optional authenticated session bearers strictly from `--session-bearer-env <VAR>`
     (never from command-line arguments) when `--execute` is passed.

No single session can clear both targets, so `--execute` takes exactly one `--targets`:
  * `--targets spaces`: a Catbird nest session bearer against the nest URL. nest forwards
    with the session's OAuth grant. Swan lists only per Space type and authority under the
    granted `space:` scopes (an unfiltered listing needs a `space:*?authority=*` grant no
    Catbird session holds), and deletes only with `manage=delete` on that type.
  * `--targets mailbox-keys`: a password (`createSession`) access token sent directly to the
    account's PDS. nest refuses every `deleteRecord` on `blue.catbird.labyrinth.mailboxKeys`,
    and Swan refuses password sessions at the Space listing and lifecycle routes.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sqlite3
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Optional

# Swan serves Space deletion as `com.atproto.space.deleteSpace`. `com.atproto.simplespace.*`
# was retired and answers `404 permissioned_endpoint_unavailable` to every method.
DELETE_SPACE_NSID = "com.atproto.space.deleteSpace"
LIST_SPACES_NSID = "com.atproto.space.listSpaces"


TARGET_SPACE_TYPES = (
    "blue.catbird.circle",
    "blue.catbird.circle.encrypted",
)
TARGET_SPACE_PREFIXES = (
    "blue.catbird.labyrinth.mailbox",
    "blue.catbird.labyrinth.conversation",
)
MAILBOX_KEYS_COLLECTION = "blue.catbird.labyrinth.mailboxKeys"
# The exact Space types listed. Swan's listing fence needs a grant that covers the requested
# type and authority, so every listing names one of these and the verified account DID.
LISTABLE_SPACE_TYPES = TARGET_SPACE_TYPES + TARGET_SPACE_PREFIXES
# Conversation Spaces cannot be deleted with the Labyrinth conversation scope (it has no `manage`),
# so a real run that included them would stop at the first one and leave the mailbox Space unpurged.
# They are skipped unless --include-conversation-spaces is passed.
CONVERSATION_SPACE_TYPE = "blue.catbird.labyrinth.conversation"
DEFAULT_SPACE_TYPES = tuple(t for t in LISTABLE_SPACE_TYPES if t != CONVERSATION_SPACE_TYPE)
SESSION_NEST = "nest"
SESSION_PDS_PASSWORD = "pds-password"


def parse_space_uri(space_uri: str) -> Optional[tuple[str, str, str]]:
    """Parse an AT Space URI into (authority_did, nsid, rkey), or return None."""
    normalized = space_uri.strip()
    if normalized.startswith("at-space://"):
        body = normalized[len("at-space://") :]
        parts = body.split("/")
    elif normalized.startswith("at:space/"):
        body = normalized[len("at:space/") :]
        parts = body.split("/")
    elif normalized.startswith("at://") and "/space/" in normalized[len("at://") :]:
        auth, rest = normalized[len("at://") :].split("/space/", 1)
        parts = [auth, *rest.split("/")]
    else:
        return None
    if len(parts) != 3 or not parts[0] or not parts[1] or not parts[2]:
        return None
    return parts[0], parts[1], parts[2]


def is_target_catbird_space_uri(space_uri: str) -> bool:
    """Match ONLY blue.catbird.circle(.encrypted) and blue.catbird.labyrinth.{mailbox*,conversation*} Spaces."""
    parsed = parse_space_uri(space_uri)
    if parsed is None:
        return False
    _, nsid, _ = parsed
    if nsid in TARGET_SPACE_TYPES:
        return True
    return any(nsid == p or nsid.startswith(f"{p}.") for p in TARGET_SPACE_PREFIXES)


def is_authorized_target_space_for_did(space_uri: str, verified_did: str) -> bool:
    parsed = parse_space_uri(space_uri)
    return parsed is not None and parsed[0] == verified_did and is_target_catbird_space_uri(space_uri)


def inspect_swan_sqlite_readonly(
    swan_data_dir: Path,
    allowed_dids: set[str],
) -> list[dict[str, Any]]:
    """Read-only (`mode=ro`) inventory of Swan actor SQLite databases for allowlisted test DIDs."""
    actors_root = swan_data_dir / "actors"
    if not actors_root.is_dir():
        raise RuntimeError(f"Swan actors directory not found: {actors_root}")

    results: list[dict[str, Any]] = []
    for sqlite_path in sorted(actors_root.rglob("*.sqlite")):
        conn = sqlite3.connect(f"file:{sqlite_path}?mode=ro", uri=True)
        try:
            cur = conn.execute("SELECT did FROM public_repository_state LIMIT 1;")
            row = cur.fetchone()
            if not row:
                continue
            did = str(row[0])
            if did not in allowed_dids:
                continue

            spaces: set[str] = set()
            ignored_non_catbird_spaces: set[str] = set()
            for tbl in ("permissioned_simple_space_authorities", "permissioned_repository_state"):
                for (s_uri,) in conn.execute(f'SELECT DISTINCT space_uri FROM "{tbl}";'):
                    s_str = str(s_uri)
                    if is_target_catbird_space_uri(s_str):
                        spaces.add(s_str)
                    else:
                        ignored_non_catbird_spaces.add(s_str)

            rkeys = [
                str(r[0])
                for r in conn.execute(
                    "SELECT rkey FROM public_repository_record_index WHERE collection = ? ORDER BY rkey;",
                    (MAILBOX_KEYS_COLLECTION,),
                )
            ]
            results.append(
                {
                    "did": did,
                    "target_spaces": sorted(spaces),
                    "ignored_non_catbird_spaces": sorted(ignored_non_catbird_spaces),
                    "mailbox_keys_rkeys": rkeys,
                }
            )
        finally:
            conn.close()
    return results


def validate_xrpc_base_url(raw_url: str, *, has_bearer: bool) -> str:
    parsed = urllib.parse.urlparse(raw_url)
    if parsed.scheme not in ("https", "http") or not parsed.hostname:
        raise ValueError(f"Invalid --nest-url: {raw_url!r}")
    if parsed.scheme == "http" and has_bearer and parsed.hostname not in ("127.0.0.1", "localhost", "::1"):
        raise ValueError(f"Refusing to send session bearer over cleartext HTTP to non-loopback host {parsed.hostname!r}")
    return raw_url.rstrip("/")


class _SameOriginRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuse cross-origin or HTTPS->HTTP redirects when an Authorization bearer is attached."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        orig = urllib.parse.urlparse(req.full_url)
        dest = urllib.parse.urlparse(newurl)
        if req.has_header("Authorization") or req.has_unredirected_header("Authorization"):
            if (orig.scheme, orig.hostname, orig.port) != (dest.scheme, dest.hostname, dest.port):
                raise RuntimeError(
                    f"Refusing cross-origin redirect on authenticated request ({orig.scheme}://{orig.hostname} -> {dest.scheme}://{dest.hostname})"
                )
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def http_json(
    method: str,
    url: str,
    *,
    bearer: Optional[str] = None,
    payload: Optional[dict[str, Any]] = None,
    timeout: int = 20,
) -> tuple[int, dict[str, Any]]:
    headers = {"Accept": "application/json", "User-Agent": "pq0010-cutover/1"}
    body_bytes: Optional[bytes] = None
    if bearer:
        headers["Authorization"] = f"Bearer {bearer}"
    if payload is not None:
        headers["Content-Type"] = "application/json"
        body_bytes = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(url, data=body_bytes, headers=headers, method=method)
    opener = urllib.request.build_opener(_SameOriginRedirectHandler)
    try:
        with opener.open(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", "replace")
            return resp.status, (json.loads(raw) if raw.strip() else {})
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", "replace")
        try:
            parsed = json.loads(raw) if raw.strip() else {}
        except Exception:
            parsed = {"raw": raw[:200]}
        return exc.code, parsed


def verify_authenticated_bearer_did(
    base_url: str,
    bearer: str,
    *,
    expected_did: str,
    allowed_dids: set[str],
) -> tuple[str, str]:
    """Verify via Nest (/auth/session) or direct PDS (getSession) that bearer belongs to expected_did.

    Returns (did, session_kind). A bearer nest accepts at /auth/session is a nest session; one
    only the PDS accepts is a password session, because this helper sends no DPoP proof.
    """
    base = base_url.rstrip("/")
    session_kind = SESSION_NEST
    status, data = http_json("GET", f"{base}/auth/session", bearer=bearer)
    if status in (404, 501):
        session_kind = SESSION_PDS_PASSWORD
        status, data = http_json("GET", f"{base}/xrpc/com.atproto.server.getSession", bearer=bearer)
    if status != 200:
        raise RuntimeError(
            f"Session bearer identity check failed with HTTP {status}: {data.get('error') or 'unauthorized'}"
        )
    auth_did = str(data.get("did") or "").strip()
    if not re.fullmatch(r"did:(plc|web):[a-zA-Z0-9._:%-]+", auth_did):
        raise RuntimeError("Session identity endpoint returned HTTP 200 without a valid account DID")
    if auth_did != expected_did:
        raise RuntimeError(
            f"Session bearer belongs to {auth_did!r}, which does not match --did {expected_did!r}; "
            "refusing to inspect or delete Spaces"
        )
    if auth_did not in allowed_dids:
        raise RuntimeError(f"Authenticated bearer DID {auth_did!r} is not in --allow-did allowlist")
    return auth_did, session_kind


def list_public_mailbox_keys(pds_or_nest_url: str, did: str, bearer: Optional[str]) -> list[str]:
    base = pds_or_nest_url.rstrip("/")
    expected_prefix = f"at://{did}/{MAILBOX_KEYS_COLLECTION}/"
    rkeys: list[str] = []
    cursor: Optional[str] = None
    while True:
        qs = urllib.parse.urlencode(
            {
                "repo": did,
                "collection": MAILBOX_KEYS_COLLECTION,
                "limit": "100",
                **({"cursor": cursor} if cursor else {}),
            }
        )
        status, data = http_json("GET", f"{base}/xrpc/com.atproto.repo.listRecords?{qs}", bearer=bearer)
        if status != 200:
            raise RuntimeError(f"listRecords({MAILBOX_KEYS_COLLECTION}) failed with HTTP {status}: {data.get('error')}")
        for rec in data.get("records", []):
            uri = str(rec.get("uri", ""))
            if not uri.startswith(expected_prefix):
                raise RuntimeError(
                    f"listRecords({MAILBOX_KEYS_COLLECTION}) returned unexpected record URI {uri!r} for {did}"
                )
            rkey = uri[len(expected_prefix) :]
            if not rkey or "/" in rkey:
                raise RuntimeError(f"Invalid record key in URI {uri!r}")
            rkeys.append(rkey)
        cursor = data.get("cursor")
        if not cursor:
            break
    return sorted(set(rkeys))


def list_authenticated_target_spaces(
    nest_url: str,
    bearer: str,
    *,
    verified_did: str,
    space_types: tuple[str, ...] = LISTABLE_SPACE_TYPES,
) -> tuple[list[str], list[str], list[str]]:
    base = nest_url.rstrip("/")
    targets: list[str] = []
    skipped_unowned: list[str] = []
    ignored: list[str] = []
    for space_type in space_types:
        if space_type not in LISTABLE_SPACE_TYPES:
            raise RuntimeError(f"Refusing to list non-Catbird Space type {space_type!r}")
        _list_target_spaces_of_type(
            base,
            bearer,
            verified_did=verified_did,
            space_type=space_type,
            targets=targets,
            skipped_unowned=skipped_unowned,
            ignored=ignored,
        )
    return sorted(set(targets)), sorted(set(skipped_unowned)), sorted(set(ignored))


def _list_target_spaces_of_type(
    base: str,
    bearer: str,
    *,
    verified_did: str,
    space_type: str,
    targets: list[str],
    skipped_unowned: list[str],
    ignored: list[str],
) -> None:
    cursor: Optional[str] = None
    while True:
        query = {"spaceType": space_type, "spaceDid": verified_did, "limit": "100"}
        if cursor:
            query["cursor"] = cursor
        qs = urllib.parse.urlencode(query)
        status, data = http_json("GET", f"{base}/xrpc/{LIST_SPACES_NSID}?{qs}", bearer=bearer)
        if status != 200:
            raise RuntimeError(
                f"{LIST_SPACES_NSID}(spaceType={space_type}) failed with HTTP {status}: {data.get('error')}. "
                f"Listing needs a nest session granted a read action on space:{space_type} for {verified_did}; "
                "narrow the run with --space-type, or use --targets mailbox-keys with a direct PDS password session"
            )
        for item in data.get("spaces", []):
            uri = item.get("space")
            if not isinstance(uri, str) or not uri:
                raise RuntimeError("listSpaces returned a view without its required space field")
            # Only the authority sees spaceRev. A writer's repoRev grants no right to delete.
            space_rev = item.get("spaceRev")
            is_authority = isinstance(space_rev, str) and bool(space_rev)
            if not is_target_catbird_space_uri(uri):
                ignored.append(uri)
            elif is_authority and is_authorized_target_space_for_did(uri, verified_did):
                targets.append(uri)
            else:
                skipped_unowned.append(uri)
        next_cursor = data.get("cursor")
        if not next_cursor:
            break
        if next_cursor == cursor:
            raise RuntimeError(f"{LIST_SPACES_NSID}(spaceType={space_type}) repeated cursor {next_cursor!r}")
        cursor = next_cursor


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Inventory and purge pre-cutover test Circle & Labyrinth Spaces.")
    mode = p.add_mutually_exclusive_group()
    mode.add_argument("--dry-run", action="store_true", help="Read-only inventory only (default).")
    mode.add_argument("--execute", action="store_true", help="Delete matched test Spaces & mailboxKeys via authenticated XRPC.")
    p.add_argument(
        "--allow-did",
        action="append",
        dest="allow_dids",
        required=True,
        help="Explicit test-account DID allowlist (repeatable, required).",
    )
    p.add_argument("--swan-data-dir", type=Path, help="Optional Swan /srv/swan/data path for offline read-only SQLite inventory.")
    p.add_argument("--nest-url", default="https://api.catbird.blue", help="Nest gateway or PDS base URL for XRPC calls.")
    p.add_argument("--did", help="Target DID for authenticated XRPC --dry-run/--execute (must be in --allow-did).")
    p.add_argument(
        "--session-bearer-env",
        help="Environment variable name holding the authenticated session bearer (never pass tokens on CLI).",
    )
    p.add_argument(
        "--targets",
        choices=("spaces", "mailbox-keys", "both"),
        help=(
            "What to inventory or delete. --execute requires 'spaces' (nest session bearer at the nest URL) "
            "or 'mailbox-keys' (password session bearer at the account's PDS). Dry-run defaults to 'both'."
        ),
    )
    p.add_argument(
        "--space-type",
        action="append",
        dest="space_types",
        choices=LISTABLE_SPACE_TYPES,
        help=(
            "Limit Space listing and deletion to these Catbird Space types (repeatable; default all "
            "except conversation Spaces)."
        ),
    )
    p.add_argument(
        "--include-conversation-spaces",
        action="store_true",
        help=(
            "Also list and delete blue.catbird.labyrinth.conversation Spaces. Off by default: the "
            "conversation scope has no manage, so deleting one fails and would stop the run."
        ),
    )
    return p


def main(argv: Optional[list[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    allowed_dids: set[str] = set()
    for d in args.allow_dids:
        if not re.fullmatch(r"did:(plc|web):[a-zA-Z0-9._:%-]+", d):
            parser.error(f"Invalid DID in --allow-did: {d!r}")
        allowed_dids.add(d)

    report: dict[str, Any] = {
        "mode": "EXECUTE" if args.execute else "DRY_RUN",
        "allowed_dids": sorted(allowed_dids),
        "swan_readonly_inventory": None,
        "xrpc_result": None,
    }

    if args.swan_data_dir is not None:
        if args.execute and args.did is None:
            parser.error("--swan-data-dir alone is read-only; pass --did and --session-bearer-env for XRPC --execute")
        report["swan_readonly_inventory"] = inspect_swan_sqlite_readonly(args.swan_data_dir, allowed_dids)

    if args.did is not None:
        if args.did not in allowed_dids:
            parser.error(f"--did {args.did!r} is not present in --allow-did allowlist")
        bearer: Optional[str] = None
        if args.session_bearer_env:
            if not re.fullmatch(r"[A-Z_][A-Z0-9_]*", args.session_bearer_env):
                parser.error(f"Invalid --session-bearer-env variable name: {args.session_bearer_env!r}")
            bearer = os.environ.get(args.session_bearer_env, "").strip() or None
        if args.execute and not bearer:
            parser.error("--execute requires a non-empty token in the env var named by --session-bearer-env")
        targets_mode = args.targets or "both"
        if args.execute and targets_mode == "both":
            parser.error(
                "--execute needs --targets spaces (nest session) or --targets mailbox-keys "
                "(direct PDS password session); no single session can delete both"
            )
        if targets_mode == "spaces" and not bearer:
            parser.error("--targets spaces lists Spaces with an authenticated session; pass --session-bearer-env")
        if args.space_types and targets_mode == "mailbox-keys":
            parser.error("--space-type applies only to Space targets")
        want_spaces = targets_mode in ("spaces", "both")
        want_mailbox_keys = targets_mode in ("mailbox-keys", "both")
        if args.include_conversation_spaces and targets_mode == "mailbox-keys":
            parser.error("--include-conversation-spaces applies only to Space targets")
        if CONVERSATION_SPACE_TYPE in (args.space_types or ()) and not args.include_conversation_spaces:
            parser.error(f"--space-type {CONVERSATION_SPACE_TYPE} also needs --include-conversation-spaces")
        if args.space_types:
            space_types = tuple(dict.fromkeys(args.space_types))
        elif args.include_conversation_spaces:
            space_types = LISTABLE_SPACE_TYPES
        else:
            space_types = DEFAULT_SPACE_TYPES
        base_url = validate_xrpc_base_url(args.nest_url, has_bearer=bool(bearer))

        verified_bearer_did: Optional[str] = None
        session_kind: Optional[str] = None
        target_spaces: list[str] = []
        skipped_unowned_spaces: list[str] = []
        ignored_spaces: list[str] = []
        if bearer:
            verified_bearer_did, session_kind = verify_authenticated_bearer_did(
                base_url,
                bearer,
                expected_did=args.did,
                allowed_dids=allowed_dids,
            )
            # Refuse a combination the services will reject before any further request, so an
            # --execute run never stops halfway.
            if args.execute and want_spaces and session_kind != SESSION_NEST:
                raise RuntimeError(
                    "--targets spaces needs a Catbird nest session bearer at the nest URL; "
                    "Swan refuses password sessions at the Space listing and lifecycle routes"
                )
            if args.execute and want_mailbox_keys and session_kind != SESSION_PDS_PASSWORD:
                raise RuntimeError(
                    "--targets mailbox-keys needs a password session bearer sent directly to the account's PDS; "
                    f"nest refuses deleteRecord on {MAILBOX_KEYS_COLLECTION}"
                )
            if want_spaces:
                target_spaces, skipped_unowned_spaces, ignored_spaces = list_authenticated_target_spaces(
                    base_url,
                    bearer,
                    verified_did=verified_bearer_did,
                    space_types=space_types,
                )
        rkeys = list_public_mailbox_keys(base_url, args.did, bearer) if want_mailbox_keys else []

        deleted_spaces: list[str] = []
        deleted_rkeys: list[str] = []
        if args.execute:
            if bearer is None or verified_bearer_did is None or verified_bearer_did not in allowed_dids:
                raise RuntimeError("Space deletion requires a verified bearer for an allowlisted DID")
            for s_uri in target_spaces:
                if not is_authorized_target_space_for_did(s_uri, verified_bearer_did):
                    raise RuntimeError(f"Refusing to delete unauthorized or non-Catbird space {s_uri!r}")
                st, body = http_json(
                    "POST",
                    f"{base_url}/xrpc/{DELETE_SPACE_NSID}",
                    bearer=bearer,
                    payload={"space": s_uri},
                )
                if st not in (200, 204) and not (st in (400, 404) and body.get("error") == "SpaceNotFound"):
                    raise RuntimeError(f"deleteSpace({s_uri}) failed with HTTP {st}: {body.get('error')}")
                deleted_spaces.append(s_uri)

            for rkey in rkeys:
                st, body = http_json(
                    "POST",
                    f"{base_url}/xrpc/com.atproto.repo.deleteRecord",
                    bearer=bearer,
                    payload={"repo": verified_bearer_did, "collection": MAILBOX_KEYS_COLLECTION, "rkey": rkey},
                )
                if st not in (200, 204):
                    raise RuntimeError(f"deleteRecord({MAILBOX_KEYS_COLLECTION}/{rkey}) failed with HTTP {st}: {body.get('error')}")
                deleted_rkeys.append(rkey)

            rem_spaces: list[str] = []
            if want_spaces:
                rem_spaces, _, _ = list_authenticated_target_spaces(
                    base_url,
                    bearer,
                    verified_did=verified_bearer_did,
                    space_types=space_types,
                )
            rem_rkeys = list_public_mailbox_keys(base_url, args.did, bearer) if want_mailbox_keys else []
            if rem_spaces or rem_rkeys:
                raise RuntimeError(
                    f"Post-delete verification failed for {args.did}: remaining_spaces={rem_spaces}, remaining_mailbox_keys={rem_rkeys}"
                )

        report["xrpc_result"] = {
            "did": args.did,
            "verified_bearer_did": verified_bearer_did,
            "session_kind": session_kind,
            "targets": targets_mode,
            "space_types_listed": list(space_types) if want_spaces and bearer else [],
            "target_spaces_found": target_spaces,
            "skipped_unowned_catbird_spaces": skipped_unowned_spaces,
            "ignored_non_catbird_spaces": ignored_spaces,
            "mailbox_keys_rkeys_found": rkeys,
            "deleted_spaces": deleted_spaces,
            "deleted_mailbox_keys_rkeys": deleted_rkeys,
        }

    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        raise SystemExit(1)
