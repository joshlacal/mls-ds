#!/usr/bin/env python3
"""Offline unit tests and workflow fixtures for check-changed-paths.py and mls-deploy.yml."""

from __future__ import annotations

import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import textwrap
import unittest


SCRIPTS_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPTS_DIR.parent.parent
MLS_DEPLOY_WORKFLOW = REPO_ROOT / ".github" / "workflows" / "mls-deploy.yml"
MAIN_RULESET = REPO_ROOT / ".github" / "rulesets" / "main-protection.json"


def _load_module(name: str, filename: str):
    spec = importlib.util.spec_from_file_location(name, SCRIPTS_DIR / filename)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


check_paths = _load_module("check_changed_paths", "check-changed-paths.py")


def _extract_top_level_block(text: str, key: str) -> str:
    match = re.search(rf"(?m)^{re.escape(key)}:\s*$", text)
    if match is None:
        raise AssertionError(f"Top-level key '{key}:' not found")
    start = match.end()
    next_top = re.search(r"(?m)^[a-zA-Z0-9_-]+:", text[start:])
    return text[start : start + next_top.start()] if next_top else text[start:]


def _extract_job_block(workflow_text: str, job_id: str) -> str:
    jobs_block = _extract_top_level_block(workflow_text, "jobs")
    match = re.search(rf"(?m)^  {re.escape(job_id)}:\s*$", jobs_block)
    if match is None:
        raise AssertionError(f"Job '{job_id}' not found in jobs block")
    start = match.end()
    next_job = re.search(r"(?m)^  [a-zA-Z0-9_-]+:\s*$", jobs_block[start:])
    return jobs_block[start : start + next_job.start()] if next_job else jobs_block[start:]


def _extract_job_field(job_block: str, field: str) -> str:
    match = re.search(rf"(?m)^    {re.escape(field)}:\s*(.+?)\s*$", job_block)
    if match is None:
        raise AssertionError(f"Field '{field}' not found in job block")
    return match.group(1)


def _extract_single_run_script(job_block: str) -> str:
    match = re.search(r"(?m)^        run:\s*\|\s*\n((?:(?:          .*)?\n)+)", job_block + "\n")
    if match is None:
        raise AssertionError("Could not extract `run: |` script from job block")
    return textwrap.dedent(match.group(1))


def _extract_push_paths(workflow_text: str) -> list[str]:
    on_block = _extract_top_level_block(workflow_text, "on")
    push_match = re.search(r"(?m)^  push:\s*$", on_block)
    if push_match is None:
        raise AssertionError("`on.push` block not found")
    rest = on_block[push_match.end() :]
    next_event = re.search(r"(?m)^  [a-zA-Z0-9_-]+:", rest)
    push_block = rest[: next_event.start()] if next_event else rest
    return re.findall(r"(?m)^      -\s*'([^']+)'\s*$", push_block)


def _extract_pull_request_block(workflow_text: str) -> str:
    on_block = _extract_top_level_block(workflow_text, "on")
    pr_match = re.search(r"(?m)^  pull_request:\s*$", on_block)
    if pr_match is None:
        raise AssertionError("`on.pull_request` block not found")
    rest = on_block[pr_match.end() :]
    next_event = re.search(r"(?m)^  [a-zA-Z0-9_-]+:", rest)
    return rest[: next_event.start()] if next_event else rest


def _extract_changes_include_patterns(workflow_text: str) -> list[str]:
    changes_block = _extract_job_block(workflow_text, "changes")
    return re.findall(r"--include\s+'([^']+)'", changes_block)


def _git_env() -> dict[str, str]:
    return {
        **os.environ,
        "GIT_AUTHOR_NAME": "Test",
        "GIT_AUTHOR_EMAIL": "test@example.com",
        "GIT_COMMITTER_NAME": "Test",
        "GIT_COMMITTER_EMAIL": "test@example.com",
    }


class PathFilterUnitTests(unittest.TestCase):
    def setUp(self) -> None:
        self.workflow_text = MLS_DEPLOY_WORKFLOW.read_text(encoding="utf-8")
        self.include_patterns = _extract_changes_include_patterns(self.workflow_text)

    def test_include_mode_skips_documentation_only_prs(self) -> None:
        changed, triggers = check_paths.evaluate_changed_files(
            ["README.md", "docs/ARCHITECTURE.md", "docs/runbooks/deploy.md", "LICENSE"],
            include=self.include_patterns,
        )
        self.assertFalse(changed)
        self.assertEqual(triggers, [])

    def test_include_mode_triggers_on_mixed_code_and_docs_pr(self) -> None:
        changed, triggers = check_paths.evaluate_changed_files(
            ["README.md", "docs/notes.md", "server/src/main.rs"],
            include=self.include_patterns,
        )
        self.assertTrue(changed)
        self.assertEqual(triggers, ["server/src/main.rs"])

    def test_include_mode_matches_all_mls_deploy_patterns(self) -> None:
        matching_paths = [
            "Cargo.toml",
            "Cargo.lock",
            "rust-toolchain.toml",
            "rustfmt.toml",
            "clippy.toml",
            "deny.toml",
            "server/src/lib.rs",
            "e2e-tests/tests/smoke.rs",
            "e2e-birdaemon/src/main.rs",
            "lexicon/blue.catbird.mls.json",
            "scripts/check.sh",
            ".github/sibling-pins.json",
            ".github/scripts/check-changed-paths.py",
            ".github/workflows/mls-deploy.yml",
            "docker-compose.federation.yml",
        ]
        for path in matching_paths:
            with self.subTest(path=path):
                changed, triggers = check_paths.evaluate_changed_files(
                    [path], include=self.include_patterns
                )
                self.assertTrue(changed)
                self.assertEqual(triggers, [path])

        for non_matching in [
            "sub/Cargo.toml",
            "docs/server/README.md",
            ".github/workflows/claude.yml",
            ".github/rulesets/main-protection.json",
        ]:
            with self.subTest(non_matching=non_matching):
                changed, triggers = check_paths.evaluate_changed_files(
                    [non_matching], include=self.include_patterns
                )
                self.assertFalse(changed)
                self.assertEqual(triggers, [])

    def test_ignore_mode_skips_docs_and_markdown_only_prs(self) -> None:
        changed, triggers = check_paths.evaluate_changed_files(
            ["README.md", "docs/ARCHITECTURE.md", "docs/diagrams/flow.svg"],
            ignore=["docs/**", "**/*.md"],
        )
        self.assertFalse(changed)
        self.assertEqual(triggers, [])

    def test_ignore_mode_triggers_on_mixed_code_and_docs_pr(self) -> None:
        changed, triggers = check_paths.evaluate_changed_files(
            ["README.md", "server/src/lib.rs", "docs/guide.md"],
            ignore=["docs/**", "**/*.md"],
        )
        self.assertTrue(changed)
        self.assertEqual(triggers, ["server/src/lib.rs"])

    def test_empty_paths_behavior_in_include_and_ignore_modes(self) -> None:
        for files in ([], ["", "   ", "\t"]):
            with self.subTest(mode="include", files=files):
                changed, triggers = check_paths.evaluate_changed_files(
                    files, include=self.include_patterns
                )
                self.assertFalse(changed)
                self.assertEqual(triggers, [])

            with self.subTest(mode="ignore", files=files):
                changed, triggers = check_paths.evaluate_changed_files(
                    files, ignore=["docs/**", "**/*.md"]
                )
                self.assertFalse(changed)
                self.assertEqual(triggers, [])

    def test_cli_empty_files_writes_code_false_to_github_output(self) -> None:
        with tempfile.TemporaryDirectory(prefix="mls-empty-paths-") as tmp:
            out_include = Path(tmp) / "out-include.txt"
            rc = check_paths.main(
                [
                    "--include",
                    "server/**",
                    "--files",
                    "--github-output",
                    str(out_include),
                ]
            )
            self.assertEqual(rc, 0)
            self.assertEqual(out_include.read_text(encoding="utf-8"), "code=false\n")

            out_ignore = Path(tmp) / "out-ignore.txt"
            rc = check_paths.main(
                [
                    "--ignore",
                    "docs/**",
                    "--files",
                    "--github-output",
                    str(out_ignore),
                ]
            )
            self.assertEqual(rc, 0)
            self.assertEqual(out_ignore.read_text(encoding="utf-8"), "code=false\n")

    def test_git_empty_diff_returns_empty_list_and_code_false(self) -> None:
        with tempfile.TemporaryDirectory(prefix="mls-git-empty-") as tmp:
            repo = Path(tmp)
            env = _git_env()
            subprocess.run(["git", "init", "-q", "-b", "main", str(repo)], check=True)
            (repo / "README.md").write_text("hello\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(repo), "add", "README.md"], check=True)
            subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", "init"], env=env, check=True)
            subprocess.run(["git", "-C", str(repo), "checkout", "-q", "-b", "empty-pr"], check=True)
            subprocess.run(
                ["git", "-C", str(repo), "commit", "-q", "--allow-empty", "-m", "empty"],
                env=env,
                check=True,
            )

            files = check_paths.git_changed_files("main", "HEAD", repo=repo)
            self.assertEqual(files, [])
            changed, triggers = check_paths.evaluate_changed_files(
                files, include=self.include_patterns
            )
            self.assertFalse(changed)
            self.assertEqual(triggers, [])

    def test_git_rename_from_code_to_docs_still_triggers_code_ci(self) -> None:
        with tempfile.TemporaryDirectory(prefix="mls-git-rename-") as tmp:
            repo = Path(tmp)
            env = _git_env()
            subprocess.run(["git", "init", "-q", "-b", "main", str(repo)], check=True)
            src_file = repo / "server" / "src" / "moved.rs"
            src_file.parent.mkdir(parents=True)
            src_file.write_text("pub fn keep() {}\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(repo), "add", "server/src/moved.rs"], check=True)
            subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", "init"], env=env, check=True)

            subprocess.run(["git", "-C", str(repo), "checkout", "-q", "-b", "rename-to-docs"], check=True)
            (repo / "docs").mkdir(parents=True)
            subprocess.run(
                ["git", "-C", str(repo), "mv", "server/src/moved.rs", "docs/moved.md"],
                check=True,
            )
            subprocess.run(
                ["git", "-C", str(repo), "commit", "-q", "-m", "move code to docs"],
                env=env,
                check=True,
            )

            files = check_paths.git_changed_files("main", "HEAD", repo=repo)
            self.assertIn("server/src/moved.rs", files)
            self.assertIn("docs/moved.md", files)
            changed, triggers = check_paths.evaluate_changed_files(
                files, include=self.include_patterns
            )
            self.assertTrue(changed)
            self.assertEqual(triggers, ["server/src/moved.rs"])

    def test_git_unicode_source_paths_trigger_code_ci_and_preserve_filenames(self) -> None:
        for rel_path in ("server/src/café.rs", "server/src/échantillon.rs"):
            with self.subTest(path=rel_path):
                with tempfile.TemporaryDirectory(prefix="mls-git-unicode-") as tmp:
                    repo = Path(tmp)
                    env = _git_env()
                    subprocess.run(["git", "init", "-q", "-b", "main", str(repo)], check=True)
                    subprocess.run(
                        ["git", "-C", str(repo), "config", "core.quotePath", "true"],
                        check=True,
                    )
                    (repo / "README.md").write_text("hello\n", encoding="utf-8")
                    subprocess.run(["git", "-C", str(repo), "add", "README.md"], check=True)
                    subprocess.run(
                        ["git", "-C", str(repo), "commit", "-q", "-m", "init"],
                        env=env,
                        check=True,
                    )

                    subprocess.run(
                        ["git", "-C", str(repo), "checkout", "-q", "-b", "unicode-src"],
                        check=True,
                    )
                    src_file = repo / rel_path
                    src_file.parent.mkdir(parents=True, exist_ok=True)
                    src_file.write_text("pub fn unicode_ok() {}\n", encoding="utf-8")
                    subprocess.run(["git", "-C", str(repo), "add", rel_path], check=True)
                    subprocess.run(
                        ["git", "-C", str(repo), "commit", "-q", "-m", f"add {rel_path}"],
                        env=env,
                        check=True,
                    )

                    files = check_paths.git_changed_files("main", "HEAD", repo=repo)
                    self.assertEqual(files, [rel_path])
                    changed, triggers = check_paths.evaluate_changed_files(
                        files, include=self.include_patterns
                    )
                    self.assertTrue(changed)
                    self.assertEqual(triggers, [rel_path])

    def test_evaluate_preserves_filenames_with_whitespace_through_matching(self) -> None:
        spaced = "server/src/spaced file.rs "
        changed, triggers = check_paths.evaluate_changed_files(
            [spaced], include=self.include_patterns
        )
        self.assertTrue(changed)
        self.assertEqual(triggers, [spaced])


class WorkflowRequiredJobsFixtureTests(unittest.TestCase):
    def setUp(self) -> None:
        self.workflow_text = MLS_DEPLOY_WORKFLOW.read_text(encoding="utf-8")
        self.ruleset = json.loads(MAIN_RULESET.read_text(encoding="utf-8"))

    def _required_status_check_contexts(self) -> list[str]:
        for rule in self.ruleset.get("rules", []):
            if rule.get("type") == "required_status_checks":
                checks = rule.get("parameters", {}).get("required_status_checks", [])
                return [item["context"] for item in checks]
        raise AssertionError("required_status_checks rule not found in main-protection.json")

    def test_pull_request_trigger_has_no_path_filter_and_changes_matches_push_paths(self) -> None:
        pr_block = _extract_pull_request_block(self.workflow_text)
        self.assertNotIn("paths:", pr_block)
        self.assertNotIn("paths-ignore:", pr_block)

        push_paths = _extract_push_paths(self.workflow_text)
        include_patterns = _extract_changes_include_patterns(self.workflow_text)
        self.assertGreater(len(push_paths), 0)
        self.assertEqual(include_patterns, push_paths)

    def test_both_required_jobs_report_unconditionally_with_exact_ruleset_names(self) -> None:
        required_contexts = self._required_status_check_contexts()
        self.assertEqual(
            required_contexts,
            ["Run Tests", "DB-gated regression suites (--include-ignored)"],
        )

        expected_gates = {
            "test": {
                "name": "Run Tests",
                "worker_id": "test-run",
                "worker_name": "Run Tests (code changes)",
            },
            "db-integration-tests": {
                "name": "DB-gated regression suites (--include-ignored)",
                "worker_id": "db-integration-tests-run",
                "worker_name": "DB-gated regression suites (code changes, ${{ matrix.suite }})",
            },
        }

        for gate_id, cfg in expected_gates.items():
            with self.subTest(gate_id=gate_id):
                gate_block = _extract_job_block(self.workflow_text, gate_id)
                self.assertEqual(_extract_job_field(gate_block, "name"), cfg["name"])
                self.assertEqual(_extract_job_field(gate_block, "if"), "always()")
                self.assertEqual(
                    _extract_job_field(gate_block, "needs"),
                    f"[changes, {cfg['worker_id']}]",
                )

                worker_block = _extract_job_block(self.workflow_text, cfg["worker_id"])
                self.assertEqual(_extract_job_field(worker_block, "name"), cfg["worker_name"])
                self.assertNotEqual(cfg["worker_name"], cfg["name"])
                self.assertEqual(_extract_job_field(worker_block, "needs"), "[changes]")
                self.assertEqual(
                    _extract_job_field(worker_block, "if"),
                    "needs.changes.outputs.code == 'true'",
                )

    def test_no_ruleset_sync_or_token_setup_artifacts_exist(self) -> None:
        self.assertFalse((REPO_ROOT / ".github" / "workflows" / "ruleset-sync.yml").exists())
        self.assertFalse((REPO_ROOT / ".github" / "scripts" / "sync-rulesets.py").exists())
        self.assertFalse((REPO_ROOT / ".github" / "scripts" / "test-ruleset-and-path-helpers.py").exists())
        for wf in (REPO_ROOT / ".github" / "workflows").glob("*.yml"):
            self.assertNotIn("RULESET_SYNC_TOKEN", wf.read_text(encoding="utf-8"), wf.name)

    def _run_gate_script(self, job_id: str, env_vars: dict[str, str]) -> subprocess.CompletedProcess[str]:
        job_block = _extract_job_block(self.workflow_text, job_id)
        script = _extract_single_run_script(job_block)
        return subprocess.run(
            ["bash", "-c", script],
            env={"PATH": os.environ.get("PATH", ""), **env_vars},
            capture_output=True,
            text=True,
            check=False,
        )

    def test_both_required_gate_scripts_behavior(self) -> None:
        gates = [
            ("test", "TEST_RUN_RESULT"),
            ("db-integration-tests", "DB_RUN_RESULT"),
        ]
        cases = [
            ("code_true_worker_success", "success", "true", "success", 0),
            ("code_true_worker_failure", "success", "true", "failure", 1),
            ("code_true_worker_cancelled", "success", "true", "cancelled", 1),
            ("code_true_worker_skipped", "success", "true", "skipped", 1),
            ("code_true_worker_empty", "success", "true", "", 1),
            ("code_false_docs_or_empty_worker_skipped", "success", "false", "skipped", 0),
            ("code_false_worker_success", "success", "false", "success", 0),
            ("code_false_worker_failure", "success", "false", "failure", 1),
            ("code_false_worker_cancelled", "success", "false", "cancelled", 1),
            ("code_false_worker_empty", "success", "false", "", 1),
            ("code_empty_fails", "success", "", "skipped", 1),
            ("code_unknown_fails", "success", "maybe", "skipped", 1),
            ("changes_failed", "failure", "false", "skipped", 1),
            ("changes_cancelled", "cancelled", "false", "skipped", 1),
            ("changes_skipped", "skipped", "false", "skipped", 1),
        ]

        for job_id, worker_env_key in gates:
            for label, changes_res, code_flag, worker_res, expected_rc in cases:
                with self.subTest(job_id=job_id, case=label):
                    proc = self._run_gate_script(
                        job_id,
                        {
                            "CHANGES_RESULT": changes_res,
                            "CODE_CHANGED": code_flag,
                            worker_env_key: worker_res,
                        },
                    )
                    self.assertEqual(
                        proc.returncode,
                        expected_rc,
                        f"{job_id}/{label}: stdout={proc.stdout!r} stderr={proc.stderr!r}",
                    )

            with self.subTest(job_id=job_id, case="code_missing_env_fails"):
                proc = self._run_gate_script(
                    job_id,
                    {
                        "CHANGES_RESULT": "success",
                        worker_env_key: "skipped",
                    },
                )
                self.assertNotEqual(proc.returncode, 0)


if __name__ == "__main__":
    unittest.main()
