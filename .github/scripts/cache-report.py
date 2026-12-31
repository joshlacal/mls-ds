#!/usr/bin/env python3
"""Read-only GitHub Actions cache inventory and usage report.

Inspects active GitHub Actions caches via read-only GET requests, preserves the
newest cache per key prefix on the current branch and default branch, accounts
for active pull requests, handles paginated API responses, and publishes a
Markdown summary to $GITHUB_STEP_SUMMARY without deleting or mutating caches.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass, field
import json
import os
import re
import subprocess
import sys
from typing import Any


GIB = 1024 ** 3
MIB = 1024 ** 2
DEFAULT_HIGH_WATERMARK_BYTES = 8053063680  # 7.5 GiB
DEFAULT_LOW_WATERMARK_BYTES = 7516192768   # 7.0 GiB
DEFAULT_QUOTA_BYTES = 10737418240          # 10.0 GiB

PR_REF_RE = re.compile(r"^refs/pull/(\d+)/(?:merge|head)$")
RUST_CACHE_HASH_RE = re.compile(r"-[0-9a-f]{8}-[0-9a-f]{8}$")
GENERIC_HASH_RE = re.compile(r"-[0-9a-f]{8,}$")


@dataclass(frozen=True)
class CandidateEntry:
    entry: dict[str, Any]
    reason: str


@dataclass
class CacheReport:
    current_ref: str
    default_ref: str
    before_bytes: int
    before_count: int
    projected_bytes: int
    projected_count: int
    quota_bytes: int
    high_watermark_bytes: int
    low_watermark_bytes: int
    inventory_count: int
    open_prs: set[int] | None
    protected_current_branch_ids: set[int] = field(default_factory=set)
    protected_default_branch_ids: set[int] = field(default_factory=set)
    protected_ids: set[int] = field(default_factory=set)
    active_pr_cache_ids: set[int] = field(default_factory=set)
    active_pr_numbers_with_caches: set[int] = field(default_factory=set)
    candidates: list[CandidateEntry] = field(default_factory=list)
    reason_counts: Counter[str] = field(default_factory=Counter)
    candidate_bytes: int = 0


def cache_key_prefix(key: str) -> str:
    if RUST_CACHE_HASH_RE.search(key):
        return RUST_CACHE_HASH_RE.sub("", key)
    if GENERIC_HASH_RE.search(key):
        return GENERIC_HASH_RE.sub("", key)
    return key


def fmt_gib(num_bytes: int) -> str:
    return f"{num_bytes / GIB:.2f} GiB"


def fmt_pct(num_bytes: int, quota_bytes: int = DEFAULT_QUOTA_BYTES) -> str:
    if quota_bytes <= 0:
        return "0.0%"
    return f"{(num_bytes / quota_bytes) * 100:.1f}%"


def _iter_json_documents(raw: str) -> list[Any]:
    """Decode one or more concatenated or newline-delimited JSON documents."""
    decoder = json.JSONDecoder()
    docs: list[Any] = []
    idx = 0
    length = len(raw)
    while idx < length:
        while idx < length and raw[idx].isspace():
            idx += 1
        if idx >= length:
            break
        obj, end = decoder.raw_decode(raw, idx)
        docs.append(obj)
        idx = end
    return docs


def parse_paginated_caches(raw: str) -> list[dict[str, Any]]:
    """Parse paginated `gh api --paginate` cache output and deduplicate by ID."""
    caches: list[dict[str, Any]] = []
    seen: set[int] = set()

    def add_entry(entry: dict[str, Any]) -> None:
        cid = int(entry["id"])
        if cid in seen:
            return
        seen.add(cid)
        caches.append(entry)

    for doc in _iter_json_documents(raw):
        if isinstance(doc, dict) and "actions_caches" in doc:
            for item in doc.get("actions_caches") or []:
                if isinstance(item, dict) and "id" in item:
                    add_entry(item)
        elif isinstance(doc, list):
            for item in doc:
                if isinstance(item, dict) and "id" in item:
                    add_entry(item)
        elif isinstance(doc, dict) and "id" in doc:
            add_entry(doc)

    return caches


def parse_paginated_pr_numbers(raw: str) -> set[int]:
    """Parse paginated `gh api --paginate` open pull request numbers."""
    pr_numbers: set[int] = set()
    for doc in _iter_json_documents(raw):
        if isinstance(doc, int) and not isinstance(doc, bool):
            pr_numbers.add(doc)
        elif isinstance(doc, str) and doc.strip().isdigit():
            pr_numbers.add(int(doc.strip()))
        elif isinstance(doc, list):
            for item in doc:
                if isinstance(item, int) and not isinstance(item, bool):
                    pr_numbers.add(item)
                elif isinstance(item, dict) and "number" in item:
                    pr_numbers.add(int(item["number"]))
        elif isinstance(doc, dict) and "number" in doc:
            pr_numbers.add(int(doc["number"]))
    return pr_numbers


def gh_api_get(endpoint: str, *, paginate: bool = False, jq: str | None = None) -> str:
    """Invoke `gh api` strictly as a read-only GET request."""
    cmd = ["gh", "api"]
    if paginate:
        cmd.append("--paginate")
    cmd.append(endpoint)
    if jq:
        cmd.extend(["--jq", jq])
    proc = subprocess.run(cmd, check=True, text=True, capture_output=True)
    return proc.stdout


def get_usage(repo: str) -> tuple[int, int]:
    data = json.loads(gh_api_get(f"/repos/{repo}/actions/cache/usage"))
    return (
        int(data.get("active_caches_size_in_bytes") or 0),
        int(data.get("active_caches_count") or 0),
    )


def list_caches(repo: str) -> list[dict[str, Any]]:
    out = gh_api_get(
        f"/repos/{repo}/actions/caches?per_page=100&sort=last_accessed_at&direction=asc",
        paginate=True,
        jq=".actions_caches[] | @json",
    )
    return parse_paginated_caches(out)


def list_open_prs(repo: str) -> set[int] | None:
    try:
        out = gh_api_get(
            f"/repos/{repo}/pulls?state=open&per_page=100",
            paginate=True,
            jq=".[].number",
        )
    except subprocess.CalledProcessError as exc:
        detail = (exc.stderr or "").strip() or str(exc)
        print(
            f"::warning::Could not list open pull requests ({detail}); skipping closed-PR classification.",
            file=sys.stderr,
        )
        return None
    return parse_paginated_pr_numbers(out)


def _newest_ids_per_prefix(caches: list[dict[str, Any]], target_ref: str) -> set[int]:
    by_prefix: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for entry in caches:
        key = entry.get("key") or ""
        ref = entry.get("ref") or ""
        if ref == target_ref and not key.startswith("buildkit-blob-1-"):
            by_prefix[cache_key_prefix(key)].append(entry)

    newest_ids: set[int] = set()
    for entries in by_prefix.values():
        entries.sort(
            key=lambda e: (
                e.get("created_at") or "",
                e.get("last_accessed_at") or "",
                int(e["id"]),
            ),
            reverse=True,
        )
        newest_ids.add(int(entries[0]["id"]))
    return newest_ids


def analyze_caches(
    caches: list[dict[str, Any]],
    *,
    usage_bytes: int,
    usage_count: int,
    open_prs: set[int] | None,
    current_ref: str = "refs/heads/main",
    default_ref: str = "refs/heads/main",
    high_watermark_bytes: int = DEFAULT_HIGH_WATERMARK_BYTES,
    low_watermark_bytes: int = DEFAULT_LOW_WATERMARK_BYTES,
    quota_bytes: int = DEFAULT_QUOTA_BYTES,
) -> CacheReport:
    """Classify cache entries into protected, active-PR, and reclaim candidates (read-only)."""
    effective_current_ref = current_ref.strip() or default_ref
    protected_default_ids = _newest_ids_per_prefix(caches, default_ref)
    protected_current_ids = _newest_ids_per_prefix(caches, effective_current_ref)
    protected_ids = protected_default_ids | protected_current_ids

    active_pr_cache_ids: set[int] = set()
    active_pr_numbers_with_caches: set[int] = set()
    candidates: list[CandidateEntry] = []
    candidate_ids: set[int] = set()

    def mark_candidate(entry: dict[str, Any], reason: str) -> None:
        cid = int(entry["id"])
        if cid in candidate_ids or cid in protected_ids:
            return
        candidate_ids.add(cid)
        candidates.append(CandidateEntry(entry=entry, reason=reason))

    for entry in caches:
        cid = int(entry["id"])
        key = entry.get("key") or ""
        ref = entry.get("ref") or ""
        if key.startswith("buildkit-blob-1-"):
            mark_candidate(entry, "legacy-buildkit")
            continue

        pr_match = PR_REF_RE.match(ref)
        if pr_match:
            pr_num = int(pr_match.group(1))
            if open_prs is not None:
                if pr_num in open_prs:
                    active_pr_cache_ids.add(cid)
                    active_pr_numbers_with_caches.add(pr_num)
                else:
                    mark_candidate(entry, "closed-pr")
            continue

        if ref == default_ref and cid not in protected_default_ids:
            mark_candidate(entry, "superseded-main")
            continue

        if ref == effective_current_ref and cid not in protected_current_ids:
            mark_candidate(entry, "superseded-current-branch")

    candidate_bytes = sum(int(c.entry.get("size_in_bytes") or 0) for c in candidates)
    projected_bytes = max(0, usage_bytes - candidate_bytes)

    if projected_bytes > high_watermark_bytes:
        evictable = [
            entry
            for entry in caches
            if int(entry["id"]) not in candidate_ids and int(entry["id"]) not in protected_ids
        ]
        # Prefer evicting non-active-PR caches before active-PR caches, ordered oldest-accessed first.
        evictable.sort(
            key=lambda e: (
                int(e["id"]) in active_pr_cache_ids,
                e.get("last_accessed_at") or e.get("created_at") or "",
                e.get("created_at") or "",
                int(e["id"]),
            )
        )
        for entry in evictable:
            if projected_bytes < low_watermark_bytes:
                break
            mark_candidate(entry, "quota-eviction")
            size = int(entry.get("size_in_bytes") or 0)
            candidate_bytes += size
            projected_bytes = max(0, projected_bytes - size)

    reason_counts = Counter(c.reason for c in candidates)
    projected_count = max(0, usage_count - len(candidates))

    return CacheReport(
        current_ref=effective_current_ref,
        default_ref=default_ref,
        before_bytes=usage_bytes,
        before_count=usage_count,
        projected_bytes=projected_bytes,
        projected_count=projected_count,
        quota_bytes=quota_bytes,
        high_watermark_bytes=high_watermark_bytes,
        low_watermark_bytes=low_watermark_bytes,
        inventory_count=len(caches),
        open_prs=open_prs,
        protected_current_branch_ids=protected_current_ids,
        protected_default_branch_ids=protected_default_ids,
        protected_ids=protected_ids,
        active_pr_cache_ids=active_pr_cache_ids,
        active_pr_numbers_with_caches=active_pr_numbers_with_caches,
        candidates=candidates,
        reason_counts=reason_counts,
        candidate_bytes=candidate_bytes,
    )


def render_text_report(report: CacheReport, repo: str) -> str:
    lines = [
        f"Repository: {repo} (mode=read-only-report)",
        f"Current ref: {report.current_ref} (default ref: {report.default_ref})",
        (
            f"Current usage: {fmt_gib(report.before_bytes)} "
            f"({fmt_pct(report.before_bytes, report.quota_bytes)} of {fmt_gib(report.quota_bytes)}), "
            f"{report.before_count} cache(s) ({report.inventory_count} inventoried)"
        ),
        (
            f"Protected caches: {len(report.protected_ids)} total "
            f"(current branch: {len(report.protected_current_branch_ids)}, "
            f"default branch: {len(report.protected_default_branch_ids)})"
        ),
    ]
    if report.open_prs is None:
        lines.append("Active pull requests: unavailable (skipped closed-PR classification)")
    else:
        lines.append(
            f"Active pull requests: {len(report.open_prs)} open PR(s), "
            f"{len(report.active_pr_cache_ids)} cache(s) across "
            f"{len(report.active_pr_numbers_with_caches)} PR(s) with caches"
        )
    lines.append(
        f"Reclaim candidates (report only, no deletions): "
        f"{len(report.candidates)} cache(s), {fmt_gib(report.candidate_bytes)}"
    )
    for item in report.candidates:
        cid = int(item.entry["id"])
        size_mib = int(item.entry.get("size_in_bytes") or 0) / MIB
        ref = item.entry.get("ref") or "<unknown>"
        key = item.entry.get("key") or "<unknown>"
        lines.append(
            f"[report-only] Candidate cache {cid} "
            f"({size_mib:.1f} MiB, reason={item.reason}, ref={ref}, key={key})"
        )
    lines.append(
        f"Projected if reclaimed: {fmt_gib(report.projected_bytes)} "
        f"({fmt_pct(report.projected_bytes, report.quota_bytes)} of {fmt_gib(report.quota_bytes)}), "
        f"{report.projected_count} cache(s)"
    )
    return "\n".join(lines)


def render_markdown_summary(report: CacheReport, repo: str) -> str:
    open_pr_summary = (
        "unavailable"
        if report.open_prs is None
        else f"{len(report.active_pr_cache_ids)} cache(s) across {len(report.active_pr_numbers_with_caches)}/{len(report.open_prs)} open PR(s)"
    )
    lines = [
        "### GitHub Actions Cache Report (Read-Only)",
        "",
        f"- **Repository:** `{repo}`",
        f"- **Current branch ref:** `{report.current_ref}` (default: `{report.default_ref}`)",
        "- **Mode:** Read-only report (no caches deleted)",
        "",
        "| Stage | Usage | Quota % | Cache Count |",
        "| --- | ---: | ---: | ---: |",
        (
            f"| Current | {fmt_gib(report.before_bytes)} | "
            f"{fmt_pct(report.before_bytes, report.quota_bytes)} | {report.before_count} |"
        ),
        (
            f"| Projected if candidates reclaimed | {fmt_gib(report.projected_bytes)} | "
            f"{fmt_pct(report.projected_bytes, report.quota_bytes)} | {report.projected_count} |"
        ),
        "",
        "| Category | Count |",
        "| --- | ---: |",
        f"| Inventoried caches (paginated) | {report.inventory_count} |",
        f"| Protected newest current-branch caches (`{report.current_ref}`) | {len(report.protected_current_branch_ids)} |",
        f"| Protected newest default-branch caches (`{report.default_ref}`) | {len(report.protected_default_branch_ids)} |",
        f"| Active PR caches accounted for | {open_pr_summary} |",
        f"| Closed PR reclaim candidates | {report.reason_counts['closed-pr']} |",
        f"| Legacy `buildkit-blob-1-*` reclaim candidates | {report.reason_counts['legacy-buildkit']} |",
        f"| Superseded default-branch reclaim candidates | {report.reason_counts['superseded-main']} |",
        f"| Superseded current-branch reclaim candidates | {report.reason_counts['superseded-current-branch']} |",
        f"| Quota-eviction candidates (> 7.5 GiB -> < 7.0 GiB) | {report.reason_counts['quota-eviction']} |",
        "",
    ]
    return "\n".join(lines) + "\n"


def main() -> int:
    repo = os.environ["GITHUB_REPOSITORY"]
    default_branch = os.environ.get("DEFAULT_BRANCH", "main").strip() or "main"
    default_ref = f"refs/heads/{default_branch}"
    current_ref = (
        os.environ.get("CURRENT_REF")
        or os.environ.get("GITHUB_REF")
        or default_ref
    ).strip() or default_ref
    high_watermark = int(os.environ.get("HIGH_WATERMARK_BYTES", str(DEFAULT_HIGH_WATERMARK_BYTES)))
    low_watermark = int(os.environ.get("LOW_WATERMARK_BYTES", str(DEFAULT_LOW_WATERMARK_BYTES)))
    quota_bytes = int(os.environ.get("QUOTA_BYTES", str(DEFAULT_QUOTA_BYTES)))
    summary_path = os.environ.get("GITHUB_STEP_SUMMARY", "")

    before_bytes, before_count = get_usage(repo)
    caches = list_caches(repo)
    open_prs = list_open_prs(repo)

    report = analyze_caches(
        caches,
        usage_bytes=before_bytes,
        usage_count=before_count,
        open_prs=open_prs,
        current_ref=current_ref,
        default_ref=default_ref,
        high_watermark_bytes=high_watermark,
        low_watermark_bytes=low_watermark,
        quota_bytes=quota_bytes,
    )

    print(render_text_report(report, repo))

    if summary_path:
        with open(summary_path, "a", encoding="utf-8") as fh:
            fh.write(render_markdown_summary(report, repo))

    return 0


if __name__ == "__main__":
    sys.exit(main())
