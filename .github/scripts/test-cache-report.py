#!/usr/bin/env python3
"""Offline fixture tests for .github/scripts/cache-report.py and .github/workflows/cache-report.yml."""

from __future__ import annotations

import importlib.util
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import unittest


REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPT_PATH = REPO_ROOT / ".github" / "scripts" / "cache-report.py"
WORKFLOW_PATH = REPO_ROOT / ".github" / "workflows" / "cache-report.yml"
OLD_CLEANUP_WORKFLOW_PATH = REPO_ROOT / ".github" / "workflows" / "cache-cleanup.yml"

GIB = 1024 ** 3


def load_cache_report_module():
    spec = importlib.util.spec_from_file_location("cache_report", SCRIPT_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["cache_report"] = module
    spec.loader.exec_module(module)
    return module


cache_report = load_cache_report_module()


def make_cache(
    cid: int,
    *,
    key: str,
    ref: str,
    size_bytes: int,
    created_at: str,
    last_accessed_at: str | None = None,
) -> dict:
    return {
        "id": cid,
        "key": key,
        "ref": ref,
        "size_in_bytes": size_bytes,
        "created_at": created_at,
        "last_accessed_at": last_accessed_at or created_at,
    }


def write_mock_gh(bin_dir: Path, responses: dict[str, str], log_path: Path) -> Path:
    """Create an executable mock `gh` CLI that serves offline paginated fixtures and records calls."""
    fixture_file = bin_dir / "mock_gh_fixtures.json"
    fixture_file.write_text(json.dumps(responses), encoding="utf-8")

    gh_path = bin_dir / "gh"
    gh_path.write_text(
        f"""#!{sys.executable}
import json
import sys
from pathlib import Path

args = sys.argv[1:]
with open({str(log_path)!r}, "a", encoding="utf-8") as fh:
    fh.write(json.dumps(args) + "\\n")

if "--method" in args or "DELETE" in args or "POST" in args or "PATCH" in args or "PUT" in args:
    sys.stderr.write(f"mutating gh invocation forbidden: {{args}}\\n")
    sys.exit(99)

fixtures = json.loads(Path({str(fixture_file)!r}).read_text(encoding="utf-8"))
endpoint = next((arg for arg in args if arg.startswith("/repos/")), "")
if endpoint not in fixtures:
    sys.stderr.write(f"unexpected endpoint: {{endpoint}}\\n")
    sys.exit(2)

sys.stdout.write(fixtures[endpoint])
""",
        encoding="utf-8",
    )
    gh_path.chmod(gh_path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return gh_path


class CacheReportFixtureTests(unittest.TestCase):
    def test_preserves_current_branch_under_quota_pressure(self) -> None:
        """Current non-main branch newest caches are preserved even above the 7.5 GiB high watermark."""
        current_branch = "refs/heads/feature/cache-report"
        caches = [
            # Current branch: newest should be preserved, older superseded on current branch reported.
            make_cache(
                10,
                key="v0-rust-server-aaaaaaaa-bbbbbbbb",
                ref=current_branch,
                size_bytes=3 * GIB,
                created_at="2026-12-29T10:00:00Z",
                last_accessed_at="2026-12-29T10:00:00Z",
            ),
            make_cache(
                11,
                key="v0-rust-server-cccccccc-dddddddd",
                ref=current_branch,
                size_bytes=3 * GIB,
                created_at="2026-12-30T10:00:00Z",
                last_accessed_at="2026-12-30T10:00:00Z",
            ),
            # Default branch main: newest should also be preserved.
            make_cache(
                20,
                key="v0-rust-server-11111111-22222222",
                ref="refs/heads/main",
                size_bytes=3 * GIB,
                created_at="2026-12-30T09:00:00Z",
                last_accessed_at="2026-12-30T09:00:00Z",
            ),
            # Unrelated stale branch pushing projected usage above 7.5 GiB.
            make_cache(
                30,
                key="v0-rust-server-33333333-44444444",
                ref="refs/heads/stale-experiment",
                size_bytes=3 * GIB,
                created_at="2026-12-20T09:00:00Z",
                last_accessed_at="2026-12-20T09:00:00Z",
            ),
        ]
        total_bytes = sum(c["size_in_bytes"] for c in caches)

        report = cache_report.analyze_caches(
            caches,
            usage_bytes=total_bytes,
            usage_count=len(caches),
            open_prs=set(),
            current_ref=current_branch,
            default_ref="refs/heads/main",
        )

        self.assertEqual(report.protected_current_branch_ids, {11})
        self.assertEqual(report.protected_default_branch_ids, {20})
        self.assertEqual(report.protected_ids, {11, 20})

        candidate_reasons = {int(c.entry["id"]): c.reason for c in report.candidates}
        self.assertNotIn(11, candidate_reasons)
        self.assertNotIn(20, candidate_reasons)
        self.assertEqual(candidate_reasons[10], "superseded-current-branch")
        self.assertEqual(candidate_reasons[30], "quota-eviction")
        self.assertLess(report.projected_bytes, cache_report.DEFAULT_LOW_WATERMARK_BYTES)

    def test_accounts_for_active_pull_requests(self) -> None:
        """Open PR caches are retained and reported as active; closed PR caches are flagged."""
        caches = [
            make_cache(
                101,
                key="v0-rust-server-aaaa1111-bbbb2222",
                ref="refs/heads/main",
                size_bytes=2 * GIB,
                created_at="2026-12-30T08:00:00Z",
            ),
            make_cache(
                102,
                key="v0-rust-server-cccc3333-dddd4444",
                ref="refs/pull/201/merge",
                size_bytes=2 * GIB,
                created_at="2026-12-30T09:00:00Z",
            ),
            make_cache(
                103,
                key="v0-rust-server-eeee5555-ffff6666",
                ref="refs/pull/205/head",
                size_bytes=1 * GIB,
                created_at="2026-12-30T09:30:00Z",
            ),
            make_cache(
                104,
                key="v0-rust-server-12345678-87654321",
                ref="refs/pull/180/merge",
                size_bytes=2 * GIB,
                created_at="2026-12-25T09:00:00Z",
            ),
            make_cache(
                105,
                key="buildkit-blob-1-abcdef012345",
                ref="refs/heads/main",
                size_bytes=1 * GIB,
                created_at="2026-12-20T09:00:00Z",
            ),
        ]
        total_bytes = sum(c["size_in_bytes"] for c in caches)

        report = cache_report.analyze_caches(
            caches,
            usage_bytes=total_bytes,
            usage_count=len(caches),
            open_prs={201, 205, 210},
            current_ref="refs/heads/main",
            default_ref="refs/heads/main",
        )

        self.assertEqual(report.active_pr_cache_ids, {102, 103})
        self.assertEqual(report.active_pr_numbers_with_caches, {201, 205})

        candidate_reasons = {int(c.entry["id"]): c.reason for c in report.candidates}
        self.assertNotIn(101, candidate_reasons)
        self.assertNotIn(102, candidate_reasons)
        self.assertNotIn(103, candidate_reasons)
        self.assertEqual(candidate_reasons[104], "closed-pr")
        self.assertEqual(candidate_reasons[105], "legacy-buildkit")

        summary = cache_report.render_markdown_summary(report, "joshlacal/mls-ds")
        self.assertIn("Read-Only", summary)
        self.assertIn("2 cache(s) across 2/3 open PR(s)", summary)
        self.assertIn("| Closed PR reclaim candidates | 1 |", summary)

        # When open PR listing is unavailable, closed-PR classification must be skipped safely.
        fallback_report = cache_report.analyze_caches(
            caches,
            usage_bytes=total_bytes,
            usage_count=len(caches),
            open_prs=None,
            current_ref="refs/heads/main",
            default_ref="refs/heads/main",
        )
        fallback_reasons = {int(c.entry["id"]): c.reason for c in fallback_report.candidates}
        self.assertNotIn(102, fallback_reasons)
        self.assertNotIn(103, fallback_reasons)
        self.assertNotIn(104, fallback_reasons)
        self.assertEqual(fallback_reasons[105], "legacy-buildkit")

    def test_handles_paginated_inventories_end_to_end_via_mock_gh(self) -> None:
        """End-to-end offline fixture with multi-page caches and multi-page open PRs."""
        # Simulate two paginated pages of caches (including a duplicate ID across page boundary)
        # and two paginated pages of open PR numbers.
        page1_caches = [
            make_cache(
                1001,
                key="v0-rust-server-00000001-00000001",
                ref="refs/heads/main",
                size_bytes=1 * GIB,
                created_at="2026-12-28T01:00:00Z",
            ),
            make_cache(
                1002,
                key="v0-rust-server-00000002-00000002",
                ref="refs/pull/301/merge",
                size_bytes=1 * GIB,
                created_at="2026-12-29T01:00:00Z",
            ),
            make_cache(
                1003,
                key="v0-rust-server-00000003-00000003",
                ref="refs/pull/150/merge",
                size_bytes=1 * GIB,
                created_at="2026-12-27T01:00:00Z",
            ),
        ]
        page2_caches = [
            # Duplicate of 1003 across pagination boundary should be deduplicated.
            page1_caches[2],
            make_cache(
                1004,
                key="v0-rust-server-00000004-00000004",
                ref="refs/heads/main",
                size_bytes=2 * GIB,
                created_at="2026-12-30T01:00:00Z",
            ),
            make_cache(
                1005,
                key="v0-rust-server-00000005-00000005",
                ref="refs/heads/release/2026-12",
                size_bytes=2 * GIB,
                created_at="2026-12-30T02:00:00Z",
            ),
            make_cache(
                1006,
                key="v0-rust-server-00000006-00000006",
                ref="refs/pull/402/merge",
                size_bytes=1 * GIB,
                created_at="2026-12-30T03:00:00Z",
            ),
        ]

        # Test both raw concatenated page JSON objects (parse_paginated_caches) and
        # newline-delimited jq output served by mock `gh api --paginate`.
        raw_concatenated_pages = (
            json.dumps({"total_count": 6, "actions_caches": page1_caches})
            + "\n"
            + json.dumps({"total_count": 6, "actions_caches": page2_caches})
        )
        parsed_raw = cache_report.parse_paginated_caches(raw_concatenated_pages)
        self.assertEqual([int(c["id"]) for c in parsed_raw], [1001, 1002, 1003, 1004, 1005, 1006])

        # Also test multi-page open PR parsing across raw page arrays.
        raw_pr_pages = json.dumps([{"number": 301}]) + "\n" + json.dumps([{"number": 402}, {"number": 403}])
        self.assertEqual(cache_report.parse_paginated_pr_numbers(raw_pr_pages), {301, 402, 403})

        # Now run cache-report.py as a subprocess against the mock `gh` CLI.
        paginated_jq_caches = "\n".join(json.dumps(c) for c in (page1_caches + page2_caches)) + "\n"
        paginated_jq_prs = "301\n402\n403\n"
        usage_payload = json.dumps(
            {
                "active_caches_size_in_bytes": 8 * GIB,
                "active_caches_count": 6,
            }
        )

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            bin_dir = tmp_path / "bin"
            bin_dir.mkdir()
            log_path = tmp_path / "gh_calls.jsonl"
            summary_path = tmp_path / "step_summary.md"

            write_mock_gh(
                bin_dir,
                {
                    "/repos/joshlacal/mls-ds/actions/cache/usage": usage_payload,
                    "/repos/joshlacal/mls-ds/actions/caches?per_page=100&sort=last_accessed_at&direction=asc": paginated_jq_caches,
                    "/repos/joshlacal/mls-ds/pulls?state=open&per_page=100": paginated_jq_prs,
                },
                log_path,
            )

            env = os.environ.copy()
            env["PATH"] = f"{bin_dir}{os.pathsep}{env.get('PATH', '')}"
            env["GITHUB_REPOSITORY"] = "joshlacal/mls-ds"
            env["CURRENT_REF"] = "refs/heads/release/2026-12"
            env["DEFAULT_BRANCH"] = "main"
            env["GITHUB_STEP_SUMMARY"] = str(summary_path)

            proc = subprocess.run(
                [sys.executable, str(SCRIPT_PATH)],
                env=env,
                text=True,
                capture_output=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, msg=f"stderr={proc.stderr}\nstdout={proc.stdout}")

            # Verify strictly read-only GET calls and --paginate usage.
            calls = [json.loads(line) for line in log_path.read_text(encoding="utf-8").splitlines()]
            self.assertEqual(len(calls), 3)
            for call in calls:
                self.assertNotIn("--method", call)
                self.assertNotIn("DELETE", call)
            self.assertTrue(any("--paginate" in c and "/actions/caches" in " ".join(c) for c in calls))
            self.assertTrue(any("--paginate" in c and "/pulls?state=open" in " ".join(c) for c in calls))

            # Verify stdout and step summary reflect deduplicated inventory, preserved current branch,
            # active PRs from both pages (301 and 402), and closed PR 150 + superseded main 1001.
            self.assertIn("6 inventoried", proc.stdout)
            self.assertIn("refs/heads/release/2026-12", proc.stdout)
            self.assertIn("Candidate cache 1001", proc.stdout)
            self.assertIn("Candidate cache 1003", proc.stdout)
            self.assertNotIn("Candidate cache 1002", proc.stdout)
            self.assertNotIn("Candidate cache 1004", proc.stdout)
            self.assertNotIn("Candidate cache 1005", proc.stdout)
            self.assertNotIn("Candidate cache 1006", proc.stdout)

            summary = summary_path.read_text(encoding="utf-8")
            self.assertIn("| Inventoried caches (paginated) | 6 |", summary)
            self.assertIn("| Protected newest current-branch caches (`refs/heads/release/2026-12`) | 1 |", summary)
            self.assertIn("| Protected newest default-branch caches (`refs/heads/main`) | 1 |", summary)
            self.assertIn("2 cache(s) across 2/3 open PR(s)", summary)
            self.assertIn("| Closed PR reclaim candidates | 1 |", summary)
            self.assertIn("| Superseded default-branch reclaim candidates | 1 |", summary)

    def test_workflow_is_strictly_read_only_and_has_no_automated_cleanup(self) -> None:
        """Verify cache-report.yml grants read-only Actions access and removes deletion/cleanup."""
        self.assertFalse(
            OLD_CLEANUP_WORKFLOW_PATH.exists(),
            "cache-cleanup.yml must be removed from this PR",
        )
        self.assertTrue(WORKFLOW_PATH.is_file(), "cache-report.yml must exist")

        text = WORKFLOW_PATH.read_text(encoding="utf-8")
        self.assertIn("permissions: {}", text)
        self.assertIn("actions: read", text)
        self.assertNotIn("actions: write", text)
        self.assertNotRegex(text, r":\s*write\b")
        self.assertNotIn("pull_request:", text)
        self.assertNotIn("DELETE", text)
        self.assertNotIn("dry_run", text)

        script_text = SCRIPT_PATH.read_text(encoding="utf-8")
        self.assertNotIn("--method", script_text)
        self.assertNotRegex(script_text, r"\bDELETE\b")


if __name__ == "__main__":
    unittest.main(verbosity=2)
