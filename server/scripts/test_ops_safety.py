#!/usr/bin/env python3
"""Regressions for the operations scripts and configuration that CI relies on.

The shell scripts run against stub `psql`, `sqlx`, and `docker` binaries that
only log their arguments, so no database or container is ever touched.
"""

import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import tempfile
import unittest


SERVER = Path(__file__).resolve().parents[1]
REPO = SERVER.parent
SCRIPTS = SERVER / "scripts"
FIXTURES = REPO / "e2e-tests" / "fixtures"
WORKFLOW = REPO / ".github" / "workflows" / "mls-deploy.yml"
SIBLING_HEADS_WORKFLOW = REPO / ".github" / "workflows" / "sibling-heads.yml"
SIBLING_REPIN_WORKFLOW = REPO / ".github" / "workflows" / "sibling-repin.yml"
E2E_COMPOSE = REPO / "e2e-tests" / "docker-compose.federation.yml"
HOSTILE_GATE = REPO / "scripts" / "federation-hostile-test-gate.sh"
APPROVAL = "handlers-and-legacy-apis-sealed"
SECRET = "pw-8f3e-not-for-logs"
BASE58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

# Answers the three queries the scripts make: the reset guard's identity check,
# the repair step's table probe, and the activation-gate probe.
STUB_PSQL = """#!/bin/sh
printf 'psql %s\\n' "$*" >> "$STUB_LOG"
case "$*" in
  *"current_database()"*) echo "$STUB_IDENTITY" ;;
  *"IS NOT NULL"*) echo f ;;
  *"WHEN EXISTS"*) echo pending ;;
esac
"""
STUB_SQLX = """#!/bin/sh
printf 'sqlx PGOPTIONS=%s %s\\n' "${PGOPTIONS:-}" "$*" >> "$STUB_LOG"
"""
STUB_DOCKER = """#!/bin/sh
printf 'docker %s\\n' "$*" >> "$STUB_LOG"
"""


def run_script(script, *args, identity="", approved=True):
    """Run SCRIPT with stubbed database tools; return (result, logged calls).

    IDENTITY is what the stub server answers to the reset guard's identity query.
    """
    with tempfile.TemporaryDirectory(prefix="mls-ops-safety-") as tmp:
        stubs = Path(tmp)
        for name, body in (
            ("psql", STUB_PSQL),
            ("sqlx", STUB_SQLX),
            ("docker", STUB_DOCKER),
        ):
            (stubs / name).write_text(body)
            (stubs / name).chmod(0o755)
        log = stubs / "calls.log"
        log.touch()
        env = {
            "PATH": f"{stubs}{os.pathsep}/usr/bin{os.pathsep}/bin",
            "STUB_LOG": str(log),
            "STUB_IDENTITY": identity,
        }
        if approved:
            env["CHAT_OPERATION_CLAIM_ACTIVATION_APPROVED"] = APPROVAL
        result = subprocess.run(["bash", str(script), *args], env=env,
                                capture_output=True, text=True, timeout=60)
        return result, log.read_text()


def required_features(cargo_toml):
    """Map each explicit [[test]] target to its required features."""
    targets = {}
    for block in cargo_toml.read_text().split("[[test]]")[1:]:
        block = block.split("\n[", 1)[0]
        name = re.search(r'^name\s*=\s*"([^"]+)"', block, re.M)
        features = re.search(r"^required-features\s*=\s*\[([^\]]*)\]", block, re.M)
        if name:
            targets[name.group(1)] = set(re.findall(r'"([^"]+)"', features.group(1))) if features else set()
    return targets


def cargo_tests(text):
    """Yield (line, features, targets, filters, lib) for each `cargo test` command in TEXT."""
    for line in text.replace("\\\n", " ").splitlines():
        if "cargo test" not in line or line.lstrip().startswith("#"):
            continue
        tokens = shlex.split(line.split("cargo test", 1)[1].split(" -- ", 1)[0])
        features, targets, filters, index = set(), [], [], 0
        while index < len(tokens):
            token = tokens[index]
            if token in ("--features", "--test", "--manifest-path", "-p", "--package"):
                if token == "--features":
                    features.update(tokens[index + 1].split(","))
                elif token == "--test":
                    targets.append(tokens[index + 1])
                index += 2
                continue
            if not token.startswith("-"):
                filters.append(token)
            index += 1
        yield line.strip(), features, targets, filters, "--lib" in tokens


def multikey(pem_path):
    """The P-256 Multikey (`zDn...`) of the private key in PEM_PATH."""
    der = subprocess.run(["openssl", "pkey", "-in", str(pem_path), "-pubout", "-outform", "DER"],
                         check=True, capture_output=True).stdout
    point = der[-65:]
    number = int.from_bytes(bytes([0x80, 0x24, 2 + (point[64] & 1)]) + point[1:33], "big")
    encoded = ""
    while number:
        number, digit = divmod(number, 58)
        encoded = BASE58[digit] + encoded
    return "z" + encoded


class ResetDevDbTests(unittest.TestCase):
    script = SCRIPTS / "reset-dev-db.sh"
    # port -> the identity (database, cluster_name) that port's compose container reports
    stack = {5433: "catbird catbird-federation-ds1", 5434: "catbird catbird-federation-ds2"}
    local_url = f"postgresql://catbird:{SECRET}@localhost:5433/catbird"

    def test_refuses_anything_but_a_local_stack_database_before_connecting(self):
        for url in [
            "",
            f"postgresql://catbird:{SECRET}@localhost:5432/catbird",
            f"postgresql://catbird:{SECRET}@localhost/catbird",
            f"postgresql://catbird:{SECRET}@localhost:5433/catbird_mls",
            f"postgresql://catbird:{SECRET}@localhost:5433/mls_ds1",
            f"postgresql://catbird:{SECRET}@db.example.com:5433/catbird",
            f"postgresql://catbird:{SECRET}@localhost:5433/catbird?dbname=catbird",
            f"postgresql://catbird:{SECRET}@localhost,db.example.com:5433/catbird",
            "postgresql:///catbird",
            f"host=localhost port=5433 dbname=catbird password={SECRET}",
        ]:
            with self.subTest(url=url):
                result, calls = run_script(self.script, url, identity=self.stack[5433])
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(calls, "")
                self.assertNotIn(SECRET, result.stdout + result.stderr)

    def test_refuses_without_activation_approval(self):
        result, calls = run_script(self.script, self.local_url, identity=self.stack[5433], approved=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(calls, "")

    def test_refuses_unless_the_live_server_is_that_ports_stack_container(self):
        # Production's database is also catbird: a tunnel to it on a stack port
        # reports catbird with its own (here unset) cluster_name.
        for identity in ("catbird ", self.stack[5434], "catbird_mls catbird-federation-ds1"):
            with self.subTest(identity=identity):
                result, calls = run_script(self.script, self.local_url, identity=identity)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("current_database()", calls)
                self.assertNotIn("DROP DATABASE", calls)

    def test_resets_and_migrates_a_verified_local_database(self):
        for port, identity in self.stack.items():
            with self.subTest(port=port):
                url = f"postgresql://catbird:{SECRET}@localhost:{port}/catbird"
                result, calls = run_script(self.script, url, identity=identity)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                drop = (f"@localhost:{port}/postgres -X -q -v ON_ERROR_STOP=1 "
                        "-c DROP DATABASE IF EXISTS catbird WITH (FORCE) -c CREATE DATABASE catbird")
                migrate = f"sqlx PGOPTIONS=-c chat.operation_claim_activation_approved={APPROVAL} migrate run"
                fixtures = (f"docker compose -f {REPO / 'docker-compose.federation.yml'} "
                            "run --rm --no-deps peer-fixtures")
                self.assertIn(drop, calls)
                self.assertIn(migrate, calls)
                self.assertIn(fixtures, calls)
                self.assertLess(calls.index("current_database()"), calls.index(drop))
                self.assertLess(calls.index(drop), calls.index(migrate))
                self.assertLess(calls.index(migrate), calls.index(fixtures))
                self.assertNotIn("INSERT INTO federation_peers", (self.script).read_text())
                self.assertNotIn(SECRET, result.stdout + result.stderr)


class RunMigrationsTests(unittest.TestCase):
    script = SCRIPTS / "run-migrations.sh"

    def test_never_prints_credentials(self):
        for url, shown in [
            (f"postgresql://catbird:{SECRET}@localhost:5433/catbird?sslmode=disable",
             "Database: localhost:5433/catbird"),
            (f"postgres://localhost/catbird?password={SECRET}", "Database: localhost/catbird"),
            (f"postgresql://catbird:{SECRET}@x@localhost/catbird", "Database: (not shown)"),
            (f"host=localhost dbname=catbird password={SECRET}", "Database: (not shown)"),
        ]:
            for approved in (True, False):
                with self.subTest(url=url, approved=approved):
                    result, _ = run_script(self.script, url, approved=approved)
                    output = result.stdout + result.stderr
                    self.assertIn(shown, output)
                    self.assertNotIn(SECRET, output)
                    self.assertEqual(result.returncode, 0 if approved else 1, output)


class TestGateTests(unittest.TestCase):
    workflow = WORKFLOW.read_text()
    hostile_gate = HOSTILE_GATE.read_text()

    def test_postgres_services_are_version_16_or_newer(self):
        versions = re.findall(r"image:\s*postgres:(\d+)", self.workflow)
        self.assertTrue(versions)
        self.assertTrue(all(int(version) >= 16 for version in versions), versions)

    def test_cargo_test_targets_exist_and_get_their_required_features(self):
        required = {**required_features(SERVER / "Cargo.toml"),
                    **required_features(REPO / "e2e-tests" / "Cargo.toml")}
        commands = [*cargo_tests(self.workflow), *cargo_tests(self.hostile_gate)]
        self.assertTrue(commands)
        for line, features, targets, _, _ in commands:
            for target in targets:
                with self.subTest(target=target):
                    self.assertTrue((SERVER / "tests" / f"{target}.rs").is_file()
                                    or (REPO / "e2e-tests" / "tests" / f"{target}.rs").is_file(),
                                    f"{target} is not a test target")
                    self.assertLessEqual(required.get(target, set()), features, line)

    def test_ci_type_checks_every_target(self):
        # CI runs a chosen list of targets; this step is what compiles the rest.
        self.assertIn(
            "cargo check --locked --all-targets --features test-support,sim",
            self.workflow,
        )

    def test_clock_determinism_is_a_required_ci_step(self):
        self.assertIn("--test deterministic_server_clock_test", self.workflow)
        self.assertNotIn("continue-on-error", self.workflow)

    def test_ci_checks_both_declared_and_mounted_chat_endpoints(self):
        targets = {name for _, _, names, filters, _ in cargo_tests(self.workflow)
                   if not filters for name in names}
        self.assertLessEqual({"chat_protocol_error", "chat_protocol_route_inventory"}, targets)

    def test_ci_verifies_clean_chat_preflight_without_rewriting_the_seal(self):
        checks = [line for line, _, targets, filters, _ in cargo_tests(self.workflow)
                  if "clean_chat_empty_preflight" in targets and not filters]
        self.assertTrue(checks, "CI must exercise the full migration catalog")
        self.assertTrue(any("--include-ignored" in line for line in checks),
                        "reseal_clean_slate_catalog must run in check mode")
        self.assertNotRegex(self.workflow, r"""CLEAN_CHAT_PREFLIGHT_RESEAL\s*[:=]\s*['"]?write""")

    def test_dec1_database_suites_are_required_with_test_support(self):
        commands = list(cargo_tests(self.workflow))
        for target in {
            "w2d_multidevice_pruning_and_spaces_nov12",
            "entry_payload_pruning_and_contiguity",
            "account_deletion",
        }:
            matches = [command for command in commands if target in command[2]]
            with self.subTest(target=target):
                self.assertTrue(matches, f"{target} is not in the CI gate")
                for line, features, _, _, _ in matches:
                    self.assertIn("test-support", features, line)
                    self.assertIn("--test-threads=1", line)

    def test_every_database_suite_step_runs_and_gates_the_merge(self):
        jobs = dict(re.findall(r"^  ([\w-]+):\n((?:    .*\n|\n|  #.*\n)+)", self.workflow, re.M))
        suites = jobs["db-integration-tests-run"]
        parts = set(re.search(r"suite: \[(.+)\]", suites)[1].split(", "))
        steps = suites.split("      - name: ")[1:]
        tests = [step for step in steps if "cargo test" in step]
        self.assertTrue(tests)
        used = set()
        for step in tests:
            with self.subTest(step=step.split("\n", 1)[0]):
                condition = re.findall(r"^        if: matrix\.suite == '(\w+)'$", step, re.M)
                self.assertEqual(len(condition), 1)
                self.assertIn(condition[0], parts)
                used.update(condition)
        self.assertEqual(used, parts)
        # The required check reports the suites' result, including a skip.
        gate = jobs["db-integration-tests"]
        self.assertIn("name: DB-gated regression suites (--include-ignored)\n", gate)
        self.assertIn("needs: [changes, db-integration-tests-run]\n    if: always()\n", gate)
        self.assertIn("DB_RUN_RESULT: ${{ needs.db-integration-tests-run.result }}\n", gate)
        self.assertIn('[ "${DB_RUN_RESULT}" = "success" ] ||', gate)

    def test_hostile_gate_filters_still_select_tests(self):
        sources = [path.read_text() for path in (SERVER / "src").rglob("*.rs")]
        commands = list(cargo_tests(self.hostile_gate))
        self.assertTrue(commands)
        for line, _, targets, filters, lib in commands:
            with self.subTest(command=line):
                self.assertTrue(filters, "an unfiltered gate command is a different gate")
                for name in filters:
                    if lib:
                        segment = name.rsplit("::", 1)[-1]
                        self.assertTrue(any(segment in source for source in sources), name)
                    for target in targets:
                        self.assertIn(name, (SERVER / "tests" / f"{target}.rs").read_text())


class FederationComposeTests(unittest.TestCase):
    compose = (REPO / "docker-compose.federation.yml").read_text()
    # home -> (DID method, PostgreSQL service of the home that records it as a peer)
    homes = {"ds1": ("did:web:", "postgres-ds2"), "ds2": ("did:plc:", "postgres-ds1")}
    documents = {"ds1": "ds1-local-did.json", "ds2": "ds2-plc-did.json"}

    def document(self, home):
        return json.loads((FIXTURES / self.documents[home]).read_text())

    def test_boots_test_mode_with_activation_approval_and_strict_auth(self):
        self.assertNotIn("placeholder", self.compose.lower())
        for line in ("target: federation-test", "APP_ENV: test", "RECEIPT_ISSUANCE_MODE: issue",
                     f"CHAT_OPERATION_CLAIM_ACTIVATION_APPROVED: {APPROVAL}"):
            self.assertIn(line, self.compose)
        for setting in ("ALLOW_UNSAFE_AUTH", "ENFORCE_LXM", "ENFORCE_JTI",
                        "FEDERATION_EMERGENCY_KILL_SWITCH", "TEST_DID_DOCUMENT_PATHS"):
            self.assertNotIn(setting, self.compose)

    def test_both_two_home_stacks_load_real_service_and_receipt_keys(self):
        compose_files = (("root", self.compose), ("lifecycle", E2E_COMPOSE.read_text()))
        for name, compose in compose_files:
            with self.subTest(compose=name):
                for line in (
                    'SIGNING_KEY_PEM="$$(cat "$$SIGNING_KEY_FILE")"',
                    'RECEIPT_SIGNING_KEY_PEM="$$(cat "$$RECEIPT_SIGNING_KEY_FILE")"',
                    'RECEIPT_DID_DOCUMENT_JSON="$$(cat "$$RECEIPT_DID_DOCUMENT_FILE")"',
                    "export SIGNING_KEY_PEM RECEIPT_SIGNING_KEY_PEM RECEIPT_DID_DOCUMENT_JSON",
                    "exec catbird-server",
                ):
                    self.assertIn(line, compose)
                self.assertNotIn("TEST_DID_DOCUMENT_PATHS", compose)

    def test_ignored_lifecycle_uses_https_did_web_and_did_plc_homes(self):
        lifecycle_compose = E2E_COMPOSE.read_text()
        for line in (
            'SERVICE_DID: "${DS1_SERVICE_DID:-did:web:ds1.catbird.blue}"',
            'SERVICE_DID: "${DS2_SERVICE_DID:-did:plc:dsbfederationlocal24char}"',
            "RECEIPT_DID_DOCUMENT_FILE: /app/fixtures/ds1-local-did.json",
            "RECEIPT_DID_DOCUMENT_FILE: /app/fixtures/ds2-plc-did.json",
            'RECEIPT_VERIFICATION_METHOD: "did:web:ds1.catbird.blue#mls-receipt-1"',
            'RECEIPT_VERIFICATION_METHOD: "did:plc:dsbfederationlocal24char#mls-receipt-1"',
            "RECEIPT_ISSUANCE_MODE: issue",
            "REQUEST_FIXTURE_DID_HOSTS: ds1.catbird.blue,alice.catbird.blue,bob.catbird.blue,plc.directory",
            'network_mode: "service:ds1"',
            'network_mode: "service:ds2"',
        ):
            self.assertIn(line, lifecycle_compose)

    def test_user_home_declarations_use_https_pds_resolution(self):
        homes = (
            ("alice", "did:web:ds1.catbird.blue"),
            ("bob", "did:plc:dsbfederationlocal24char"),
        )
        for actor, home in homes:
            with self.subTest(actor=actor):
                did = f"did:web:{actor}.catbird.blue"
                document = json.loads((FIXTURES / f"{actor}-did.json").read_text())
                self.assertEqual(document["service"], [{
                    "id": f"{did}#atproto_pds",
                    "type": "AtprotoPersonalDataServer",
                    "serviceEndpoint": f"https://{actor}.catbird.blue",
                }])
                declaration = json.loads(
                    (FIXTURES / f"{actor}-chat-declaration.json").read_text()
                )
                self.assertEqual(declaration["$type"], "blue.catbird.chat.declaration")
                self.assertEqual(declaration["protocolVersion"], "1")
                self.assertEqual(declaration["deliveryService"], home)

        for compose in (self.compose, E2E_COMPOSE.read_text()):
            self.assertIn("/fixtures/alice-chat-declaration.json", compose)
            self.assertIn("/fixtures/bob-chat-declaration.json", compose)

    def test_every_fixture_exists_and_is_committable(self):
        names = re.findall(r"/(?:app/)?fixtures/([\w./-]+?\.(?:pem|json))", self.compose)
        self.assertTrue(names)
        for name in names:
            fixture = FIXTURES / name
            self.assertTrue(fixture.is_file(), name)
            relative = fixture.relative_to(REPO).as_posix()
            if (REPO / ".git").exists():
                self.assertIsNotNone(shutil.which("git"), "Git checkout without git executable")
                tracked = subprocess.run(
                    ["git", "-C", str(REPO), "ls-files", "--error-unmatch", "--", relative],
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(
                    tracked.returncode,
                    0,
                    f"{name} is not Git-tracked: {tracked.stderr.strip()}",
                )
            elif (REPO / ".jj").exists():
                self.assertIsNotNone(shutil.which("jj"), "Jujutsu workspace without jj executable")
                tracked = subprocess.run(
                    [
                        "jj",
                        "--repository",
                        str(REPO),
                        "--ignore-working-copy",
                        "--no-pager",
                        "file",
                        "list",
                        "-T",
                        'path ++ "\n"',
                        relative,
                    ],
                    cwd=REPO,
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(
                    tracked.returncode,
                    0,
                    f"jj could not inspect {name}: {tracked.stderr.strip()}",
                )
                self.assertEqual(tracked.stdout.splitlines(), [relative], f"{name} is not Jujutsu-tracked")
            else:
                self.fail("repository has neither .git nor .jj metadata")

    def test_each_home_migrates_its_own_catbird_database_that_the_reset_guard_recognizes(self):
        # Migration 20250101000000 grants on this database by name, so a home
        # whose database is named anything else cannot migrate and never boots.
        granted = re.search(r"^GRANT ALL PRIVILEGES ON DATABASE (\w+) TO ",
                            (SERVER / "migrations" / "20250101000000_greenfield_schema.sql").read_text(), re.M)
        self.assertIsNotNone(granted)
        database = granted.group(1)
        reset = (SCRIPTS / "reset-dev-db.sh").read_text()
        for home, port in (("ds1", 5433), ("ds2", 5434)):
            with self.subTest(home=home):
                service = re.search(rf"^  postgres-{home}:\n((?:    .*\n)+)", self.compose, re.M)
                self.assertIsNotNone(service)
                self.assertIn(f"      POSTGRES_DB: {database}\n", service.group(1))
                self.assertIn(f'      - "127.0.0.1:{port}:5432"\n', service.group(1))
                self.assertIn(f'"cluster_name=catbird-federation-{home}"', service.group(1))
                self.assertIn(f"      - {home}_pgsocket:/var/run/postgresql\n", service.group(1))
                app = re.search(rf"^  {home}:\n((?:    .*\n)+)", self.compose, re.M)
                self.assertIsNotNone(app)
                self.assertIn(f"      - {home}_pgsocket:/var/run/postgresql:ro\n", app.group(1))
                self.assertIn("      DATABASE_URL: postgresql://catbird:catbird_dev_password@%2Fvar%2Frun%2Fpostgresql/"
                              f"{database}\n", app.group(1))
                self.assertIn(f"    {port}) cluster=catbird-federation-{home} ;;\n", reset)

    def test_each_home_uses_its_fixture_identity_and_is_the_others_peer(self):
        for home, (method, peer_host) in self.homes.items():
            with self.subTest(home=home):
                document = self.document(home)
                did = document["id"]
                self.assertTrue(did.startswith(method), did)
                endpoint = next(service["serviceEndpoint"] for service in document["service"]
                                if service["id"] == f"{did}#atproto_mls")
                for line in (f"SERVICE_DID: {did}", f"SELF_ENDPOINT: {endpoint}",
                             f"SIGNING_KEY_FILE: /app/fixtures/{home}-key.pem",
                             f"RECEIPT_SIGNING_KEY_FILE: /app/fixtures/{home}-receipt-key.pem",
                             f"RECEIPT_DID_DOCUMENT_FILE: /app/fixtures/{self.documents[home]}",
                             f'RECEIPT_VERIFICATION_METHOD: "{did}#mls-receipt-1"'):
                    self.assertIn(line, self.compose)
                self.assertRegex(self.compose, rf"-h {peer_host} -d catbird .*INSERT INTO federation_peers "
                                               rf"\(ds_did, status\) VALUES \('{re.escape(did)}', 'allow'\)")

    @unittest.skipIf(shutil.which("openssl") is None, "openssl derives the fixture public keys")
    def test_documents_publish_the_service_key_and_a_distinct_receipt_key(self):
        for home in self.homes:
            with self.subTest(home=home):
                document = self.document(home)
                did = document["id"]
                published = {method["id"]: method["publicKeyMultibase"]
                             for method in document["verificationMethod"]}
                self.assertEqual(published[f"{did}#atproto"], multikey(FIXTURES / f"{home}-key.pem"))
                self.assertEqual(published[f"{did}#mls-receipt-1"],
                                 multikey(FIXTURES / f"{home}-receipt-key.pem"))
                self.assertNotEqual(published[f"{did}#atproto"], published[f"{did}#mls-receipt-1"])

    def test_the_did_fixture_serves_every_identity_and_keeps_no_ca_key(self):
        hosts = re.search(r"REQUEST_FIXTURE_DID_HOSTS: &(\S+) (\S+)", self.compose)
        self.assertIsNotNone(hosts)
        self.assertIn(f"DID_RESOLUTION_HOST_ALLOWLIST: *{hosts.group(1)}", self.compose)
        hosts = hosts.group(2).split(",")
        users = re.findall(r"FEDERATION_TEST_LOCAL_USER_DIDS: did:web:(\S+)", self.compose)
        ds1, ds2 = self.document("ds1")["id"], self.document("ds2")["id"]
        self.assertEqual(sorted(hosts), sorted([ds1.removeprefix("did:web:"), *users, "plc.directory"]))
        for host in hosts:
            self.assertIn(f"DNS:{host}", self.compose)
            if host != "plc.directory":
                self.assertIn(f'"$$root/{host}/.well-known/did.json"', self.compose)
        self.assertIn(f'"$$root/plc.directory/{ds2}"', self.compose)
        self.assertIn("rm -f ca-key.pem", self.compose)


class SiblingBuildInputTests(unittest.TestCase):
    """Every build gets the sibling checkouts Cargo.toml's path dependencies need."""

    dockerfile = (SERVER / "Dockerfile").read_text()
    workflow = WORKFLOW.read_text()
    security_audit_workflow = (REPO / ".github" / "workflows" / "security-audit.yml").read_text()
    manifest_path = REPO / ".github" / "sibling-pins.json"
    pin_checker = REPO / ".github" / "scripts" / "check-sibling-pins.py"
    pins = {
        "Petrel": "PETREL_REV",
        "PetrelCatbird": "PETREL_CATBIRD_REV",
        "catbird-atproto": "CATBIRD_ATPROTO_REV",
        "catbird-mls": "CATBIRD_MLS_REV",
        "labyrinth": "LABYRINTH_REV",
    }

    def test_sibling_pins_manifest_is_valid_and_complete(self):
        self.assertTrue(self.manifest_path.is_file(), self.manifest_path)
        manifest = json.loads(self.manifest_path.read_text(encoding="utf-8"))
        self.assertEqual(set(manifest.keys()), set(self.pins.keys()))
        for repo, sha in manifest.items():
            with self.subTest(repo=repo):
                self.assertRegex(sha, r"^[0-9a-f]{40}$")

    def test_sibling_revisions_have_one_explicit_pin_source(self):
        result = subprocess.run(
            ["python3", str(self.pin_checker), "--root", str(REPO)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr or result.stdout)
        workflows_dir = REPO / ".github" / "workflows"
        for wf in sorted(workflows_dir.glob("*.yml")):
            text = wf.read_text(encoding="utf-8")
            for repo, variable in self.pins.items():
                with self.subTest(workflow=wf.name, repo=repo):
                    self.assertNotRegex(
                        text,
                        rf"^\s*{variable}\s*:\s*[\"']?[0-9a-f]{{40}}[\"']?",
                    )
                    self.assertNotRegex(
                        text,
                        rf"git clone[^\n]*github\.com/joshlacal/{re.escape(repo)}(?:\.git)?",
                    )

    def test_pin_checker_rejects_injected_hardcoded_sha_and_unknown_sibling(self):
        with tempfile.TemporaryDirectory(prefix="mls-sibling-pins-") as tmp:
            root = Path(tmp)
            (root / ".github" / "workflows").mkdir(parents=True)
            shutil.copy2(self.manifest_path, root / ".github" / "sibling-pins.json")
            bad_wf = root / ".github" / "workflows" / "bad.yml"

            # Case 1: hardcoded *_REV env var
            bad_wf.write_text(
                'env:\n  CATBIRD_ATPROTO_REV: "e39b06bdb7f8cb139dd7ebf9c47de6049d1c11df"\n',
                encoding="utf-8",
            )
            res = subprocess.run(
                ["python3", str(self.pin_checker), "--root", str(root)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("CATBIRD_ATPROTO_REV", res.stderr)

            # Case 2: unknown sibling passed to checkout-siblings.sh
            bad_wf.write_text(
                "jobs:\n  t:\n    steps:\n      - run: ./.github/scripts/checkout-siblings.sh Petrel unknown-repo\n",
                encoding="utf-8",
            )
            res = subprocess.run(
                ["python3", str(self.pin_checker), "--root", str(root)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("unknown-repo", res.stderr)

    def test_every_image_build_supplies_each_named_context_the_dockerfile_copies(self):
        stages = set(re.findall(r"^FROM \S+ AS (\S+)", self.dockerfile, re.M))
        contexts = set(re.findall(r"^COPY --from=(\S+) ", self.dockerfile, re.M)) - stages
        self.assertNotIn("labyrinth", contexts)

        def expected_layout(prefix: str) -> dict[str, str]:
            return {
                "petrel": f"{prefix}/Petrel/rust",
                "petrel-catbird": f"{prefix}/PetrelCatbird/rust/petrel-catbird",
            }

        builds: list[tuple[str, dict[str, str]]] = []
        for compose in (REPO / "docker-compose.federation.yml", REPO / "e2e-tests" / "docker-compose.federation.yml"):
            for block in re.finditer(r"^( *)additional_contexts:\n((?:\1 +\S.*\n)+)", compose.read_text(), re.M):
                entries = {
                    k: v.strip()
                    for k, v in re.findall(r"^ +([\w-]+):\s+(.+)$", block[2], re.M)
                }
                builds.append((str(compose.relative_to(REPO)), entries))
        for workflow in (WORKFLOW, SIBLING_HEADS_WORKFLOW, SIBLING_REPIN_WORKFLOW):
            for block in re.finditer(r"^( *)build-contexts: \|\n((?:\1 +\S.*\n)+)", workflow.read_text(), re.M):
                entries = {
                    k: v.strip()
                    for k, v in re.findall(r"^ +([\w-]+)=(.+)$", block[2], re.M)
                }
                builds.append((workflow.name, entries))
        # The root compose's shared build anchor, the two e2e homes, the
        # federation-test CI pre-build (job-local), the release image (standard
        # parent-relative), the sibling-heads federation image (job-local), and
        # the scheduled sibling-repin federation image (standard parent-relative).
        job_local = "${{ steps.job_workspace.outputs.parent_rel }}"
        expected_builds = [
            ("docker-compose.federation.yml", expected_layout("..")),
            ("e2e-tests/docker-compose.federation.yml", expected_layout("../..")),
            ("e2e-tests/docker-compose.federation.yml", expected_layout("../..")),
            ("mls-deploy.yml", expected_layout(job_local)),
            ("mls-deploy.yml", expected_layout("..")),
            ("sibling-heads.yml", expected_layout(job_local)),
            ("sibling-repin.yml", expected_layout("..")),
        ]
        self.assertEqual(len(builds), 7, builds)
        for (name, supplied), (expected_name, expected_paths) in zip(builds, expected_builds, strict=True):
            with self.subTest(build=name):
                self.assertEqual(name, expected_name)
                self.assertEqual(set(supplied.keys()), contexts, name)
                self.assertEqual(supplied, expected_paths, name)

    def test_dockerfile_copies_no_labyrinth_and_parameterizes_cargo_locked(self):
        self.assertNotIn("labyrinth", self.dockerfile)

        stages = {}
        current = None
        for line in self.dockerfile.splitlines():
            match = re.match(r"^FROM \S+ AS (\S+)", line)
            if match:
                current = match.group(1)
                stages[current] = []
            elif current is not None:
                stages[current].append(line)

        for stage in ("cacher", "builder", "federation-builder"):
            body = "\n".join(stages[stage])
            with self.subTest(stage=stage):
                self.assertIn("ARG CARGO_LOCKED=--locked", body)
                self.assertIn("${CARGO_LOCKED}", body)
                self.assertNotIn(" --locked ", body)

        for workflow in (SIBLING_HEADS_WORKFLOW, SIBLING_REPIN_WORKFLOW):
            with self.subTest(workflow=workflow.name):
                text = workflow.read_text()
                self.assertIn("CARGO_LOCKED=${{ env.SERVER_LOCKED }}", text)
                self.assertNotRegex(text, r"(?m)^ +labyrinth=")
        self.assertNotIn("CARGO_LOCKED", self.workflow)

    def test_every_ci_job_that_builds_the_server_clones_its_path_dependencies(self):
        repos = set(
            re.findall(
                r'path = "\.\./\.\./(?!\.\./)([^/"]+)',
                (SERVER / "Cargo.toml").read_text(),
            )
        )
        self.assertIn("Petrel", repos)
        self.assertIn("PetrelCatbird", repos)
        jobs = re.split(r"^  (?=[\w-]+:\n)", self.workflow.split("\njobs:\n", 1)[1], flags=re.M)
        builders = [
            job
            for job in jobs
            if re.search(r"working-directory:\s+(?:\./|\$\{\{[^}]+\}\}/)server\b", job)
            or re.search(r"file:\s+(?:\./|\$\{\{[^}]+\}\}/)server/Dockerfile\b", job)
        ]
        self.assertEqual(len(builders), 3, [job.split(":", 1)[0] for job in builders])
        for job in builders:
            match = re.search(r"\./\.github/scripts/checkout-siblings\.sh\s+([^\n]+)", job)
            self.assertIsNotNone(match, job.split(":", 1)[0])
            requested = set(shlex.split(match.group(1)))
            for repo in repos:
                with self.subTest(job=job.split(":", 1)[0], repo=repo):
                    self.assertIn(repo, requested)

    def test_security_audit_workflow_checks_out_all_pinned_siblings_via_helper(self):
        match = re.search(
            r"\./\.github/scripts/checkout-siblings\.sh\s+([^\n]+)",
            self.security_audit_workflow,
        )
        self.assertIsNotNone(match)
        requested = set(shlex.split(match.group(1)))
        self.assertEqual(requested, set(self.pins.keys()))

    def test_sibling_repin_workflow_is_read_only(self):
        repin_wf = SIBLING_REPIN_WORKFLOW.read_text(encoding="utf-8")
        self.assertIn("contents: read", repin_wf)
        self.assertIn("packages: read", repin_wf)
        self.assertNotIn("contents: write", repin_wf)
        self.assertNotIn("packages: write", repin_wf)
        self.assertNotIn("pull-requests: write", repin_wf)
        self.assertNotIn("push --force", repin_wf)
        self.assertNotIn("gh pr create", repin_wf)
        self.assertNotIn("type=gha", repin_wf)
        self.assertNotIn("cache-to:", repin_wf)
        self.assertIn(
            "save-if: ${{ github.event_name == 'schedule' && github.ref == 'refs/heads/main' }}",
            repin_wf,
        )
        heads_wf = SIBLING_HEADS_WORKFLOW.read_text(encoding="utf-8")
        self.assertIn("save-if: false", heads_wf)
        self.assertNotIn("type=gha", heads_wf)

    def test_sibling_helpers_refuse_existing_targets_and_symlinks_without_modifying_them(self):
        checkout_helper = REPO / ".github" / "scripts" / "checkout-siblings.sh"
        clone_heads_helper = REPO / ".github" / "scripts" / "clone-sibling-heads.sh"
        for helper in (checkout_helper, clone_heads_helper):
            text = helper.read_text(encoding="utf-8")
            self.assertNotIn("rm -rf", text, helper.name)
            # macOS ships Bash 3.2.57 which lacks Bash 4+ mapfile/readarray builtins.
            self.assertNotIn("mapfile", text, helper.name)
            self.assertNotIn("readarray", text, helper.name)

        offline_env = {**os.environ, "SIBLING_GIT_BASE_URL": "file:///nonexistent-offline-remote"}

        # Case 1: pre-existing sibling directory with sentinel file
        with tempfile.TemporaryDirectory(prefix="mls-sibling-existing-dir-") as tmp:
            dest = Path(tmp) / "workspace"
            existing = dest / "Petrel"
            existing.mkdir(parents=True)
            sentinel = existing / "SENTINEL.txt"
            sentinel_body = "uncommitted-local-work\n"
            sentinel.write_text(sentinel_body, encoding="utf-8")

            # Request labyrinth BEFORE Petrel (and also test --all) to prove refusal happens before any checkout starts.
            for cmd in (
                [str(checkout_helper), "--dest", str(dest), "labyrinth", "Petrel"],
                [str(checkout_helper), "--dest", str(dest), "--all"],
            ):
                with self.subTest(case="existing-dir", cmd=cmd[1:]):
                    res = subprocess.run(
                        cmd,
                        env=offline_env,
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertNotEqual(res.returncode, 0, res.stdout)
                    self.assertIn("already exists", res.stderr)
                    self.assertEqual(sentinel.read_text(encoding="utf-8"), sentinel_body)
                    self.assertFalse((dest / "labyrinth").exists())

            summary = Path(tmp) / "summary.md"
            res = subprocess.run(
                [str(clone_heads_helper), "--dest", str(dest)],
                env={**offline_env, "GITHUB_STEP_SUMMARY": str(summary)},
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(res.returncode, 0, res.stdout)
            self.assertIn("already exists", res.stderr)
            self.assertEqual(sentinel.read_text(encoding="utf-8"), sentinel_body)
            self.assertEqual(sorted(p.name for p in dest.iterdir()), ["Petrel"])
            self.assertFalse(summary.exists())

        # Case 2: pre-existing valid symlink pointing to a directory with a sentinel file
        with tempfile.TemporaryDirectory(prefix="mls-sibling-valid-symlink-") as tmp:
            dest = Path(tmp) / "workspace"
            dest.mkdir()
            real_sibling = Path(tmp) / "real-petrel"
            real_sibling.mkdir()
            sentinel = real_sibling / "SENTINEL.txt"
            sentinel_body = "symlink-target-work\n"
            sentinel.write_text(sentinel_body, encoding="utf-8")
            link = dest / "Petrel"
            os.symlink(real_sibling, link)

            for cmd in (
                [str(checkout_helper), "--dest", str(dest), "labyrinth", "Petrel"],
                [str(checkout_helper), "--dest", str(dest), "--all"],
                [str(clone_heads_helper), "--dest", str(dest)],
            ):
                with self.subTest(case="valid-symlink", helper=Path(cmd[0]).name, args=cmd[1:]):
                    res = subprocess.run(
                        cmd,
                        env={**offline_env, "GITHUB_STEP_SUMMARY": str(Path(tmp) / "summary.md")},
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertNotEqual(res.returncode, 0, res.stdout)
                    self.assertIn("already exists", res.stderr)
                    self.assertTrue(link.is_symlink())
                    self.assertEqual(sentinel.read_text(encoding="utf-8"), sentinel_body)
                    self.assertFalse((dest / "labyrinth").exists())

        # Case 3: pre-existing dangling symlink
        with tempfile.TemporaryDirectory(prefix="mls-sibling-dangling-symlink-") as tmp:
            dest = Path(tmp) / "workspace"
            dest.mkdir()
            dangling = dest / "Petrel"
            os.symlink(Path(tmp) / "missing-target", dangling)

            for cmd in (
                [str(checkout_helper), "--dest", str(dest), "labyrinth", "Petrel"],
                [str(checkout_helper), "--dest", str(dest), "--all"],
                [str(clone_heads_helper), "--dest", str(dest)],
            ):
                with self.subTest(case="dangling-symlink", helper=Path(cmd[0]).name, args=cmd[1:]):
                    res = subprocess.run(
                        cmd,
                        env={**offline_env, "GITHUB_STEP_SUMMARY": str(Path(tmp) / "summary.md")},
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertNotEqual(res.returncode, 0, res.stdout)
                    self.assertIn("already exists", res.stderr)
                    self.assertTrue(os.path.islink(dangling))
                    self.assertFalse((dest / "labyrinth").exists())

    def test_sibling_helpers_refuse_default_parent_and_succeed_in_fresh_destination_offline(self):
        def make_bare_repo(remotes_dir: Path, name: str) -> str:
            work = remotes_dir / f"{name}-work"
            bare = remotes_dir / f"{name}.git"
            work.mkdir(parents=True)
            git_env = {
                **os.environ,
                "GIT_AUTHOR_NAME": "Test",
                "GIT_AUTHOR_EMAIL": "test@example.com",
                "GIT_COMMITTER_NAME": "Test",
                "GIT_COMMITTER_EMAIL": "test@example.com",
            }
            subprocess.run(["git", "init", "-q", "-b", "main", str(work)], check=True)
            (work / "README.md").write_text(f"{name}\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(work), "add", "README.md"], check=True)
            subprocess.run(["git", "-C", str(work), "commit", "-q", "-m", "init"], env=git_env, check=True)
            sha = subprocess.check_output(
                ["git", "-C", str(work), "rev-parse", "HEAD"], text=True
            ).strip()
            subprocess.run(["git", "clone", "-q", "--bare", str(work), str(bare)], check=True)
            return sha

        with tempfile.TemporaryDirectory(prefix="mls-sibling-offline-e2e-") as tmp:
            root = Path(tmp)
            remotes = root / "remotes"
            alpha_sha = make_bare_repo(remotes, "alpha")
            beta_sha = make_bare_repo(remotes, "beta")

            parent = root / "parent"
            fake_repo = parent / "mls-ds"
            scripts_dir = fake_repo / ".github" / "scripts"
            scripts_dir.mkdir(parents=True)
            checkout_copy = scripts_dir / "checkout-siblings.sh"
            clone_copy = scripts_dir / "clone-sibling-heads.sh"
            shutil.copy2(REPO / ".github" / "scripts" / "checkout-siblings.sh", checkout_copy)
            shutil.copy2(REPO / ".github" / "scripts" / "clone-sibling-heads.sh", clone_copy)
            (fake_repo / ".github" / "sibling-pins.json").write_text(
                json.dumps({"alpha": alpha_sha, "beta": beta_sha}, indent=2) + "\n",
                encoding="utf-8",
            )

            # Pre-populate default parent destination with an existing sibling and sentinel file.
            preexisting = parent / "alpha"
            preexisting.mkdir()
            sentinel = preexisting / "SENTINEL.txt"
            sentinel.write_text("keep-me\n", encoding="utf-8")

            env = {**os.environ, "SIBLING_GIT_BASE_URL": f"file://{remotes}"}
            res = subprocess.run(
                [str(checkout_copy), "beta", "alpha"],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(res.returncode, 0, res.stdout)
            self.assertEqual(sentinel.read_text(encoding="utf-8"), "keep-me\n")
            self.assertFalse((parent / "beta").exists())

            res = subprocess.run(
                [str(checkout_copy), "--all"],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(res.returncode, 0, res.stdout)
            self.assertEqual(sentinel.read_text(encoding="utf-8"), "keep-me\n")
            self.assertFalse((parent / "beta").exists())

            res = subprocess.run(
                [str(clone_copy)],
                env={**env, "GITHUB_STEP_SUMMARY": str(root / "refused-summary.md")},
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(res.returncode, 0, res.stdout)
            self.assertEqual(sentinel.read_text(encoding="utf-8"), "keep-me\n")
            self.assertFalse((parent / "beta").exists())

            # Fresh destinations succeed cleanly offline for both helpers (explicit args and --all).
            for fresh_name, args in (
                ("fresh-pinned", ["alpha", "beta"]),
                ("fresh-pinned-all", ["--all"]),
            ):
                fresh_pinned = root / fresh_name
                res = subprocess.run(
                    [str(checkout_copy), "--dest", str(fresh_pinned), *args],
                    env=env,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(res.returncode, 0, res.stderr)
                self.assertEqual(
                    subprocess.check_output(
                        ["git", "-C", str(fresh_pinned / "alpha"), "rev-parse", "HEAD"], text=True
                    ).strip(),
                    alpha_sha,
                )
                self.assertEqual(
                    subprocess.check_output(
                        ["git", "-C", str(fresh_pinned / "beta"), "rev-parse", "HEAD"], text=True
                    ).strip(),
                    beta_sha,
                )

            fresh_heads = root / "fresh-heads"
            heads_json_path = root / "heads.json"
            summary_path = root / "summary.md"
            res = subprocess.run(
                [str(clone_copy), "--dest", str(fresh_heads), "--write-heads", str(heads_json_path)],
                env={**env, "GITHUB_STEP_SUMMARY": str(summary_path)},
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertEqual(
                json.loads(heads_json_path.read_text(encoding="utf-8")),
                {"alpha": alpha_sha, "beta": beta_sha},
            )
            self.assertIn("| alpha |", summary_path.read_text(encoding="utf-8"))
            self.assertEqual(sentinel.read_text(encoding="utf-8"), "keep-me\n")

    def test_sibling_helpers_stop_on_manifest_parse_error_before_any_checkout(self):
        valid_sha = "a" * 40
        cases = (
            ("broken-json", "{not valid json\n"),
            ("empty-object", "{}\n"),
            ("invalid-later-sha", json.dumps({"alpha": valid_sha, "beta": "not-a-sha"}) + "\n"),
            ("invalid-repo-name", json.dumps({"alpha": valid_sha, "../escape": valid_sha}) + "\n"),
        )
        for case_name, manifest_body in cases:
            with tempfile.TemporaryDirectory(prefix=f"mls-sibling-bad-manifest-{case_name}-") as tmp:
                root = Path(tmp)
                fake_repo = root / "mls-ds"
                scripts_dir = fake_repo / ".github" / "scripts"
                scripts_dir.mkdir(parents=True)
                checkout_copy = scripts_dir / "checkout-siblings.sh"
                clone_copy = scripts_dir / "clone-sibling-heads.sh"
                shutil.copy2(REPO / ".github" / "scripts" / "checkout-siblings.sh", checkout_copy)
                shutil.copy2(REPO / ".github" / "scripts" / "clone-sibling-heads.sh", clone_copy)
                (fake_repo / ".github" / "sibling-pins.json").write_text(
                    manifest_body, encoding="utf-8"
                )

                env = {**os.environ, "SIBLING_GIT_BASE_URL": "file:///nonexistent-offline-remote"}
                for label, cmd in (
                    ("checkout-all", [str(checkout_copy), "--dest", str(root / "dest-all"), "--all"]),
                    ("checkout-explicit", [str(checkout_copy), "--dest", str(root / "dest-explicit"), "alpha", "beta"]),
                    ("clone-heads", [str(clone_copy), "--dest", str(root / "dest-heads")]),
                ):
                    dest = Path(cmd[cmd.index("--dest") + 1])
                    summary = root / f"summary-{label}.md"
                    with self.subTest(case=case_name, helper=label):
                        res = subprocess.run(
                            cmd,
                            env={**env, "GITHUB_STEP_SUMMARY": str(summary)},
                            capture_output=True,
                            text=True,
                            check=False,
                        )
                        self.assertNotEqual(res.returncode, 0, res.stdout)
                        self.assertFalse(dest.exists(), f"{dest} should not be created on manifest error")
                        self.assertFalse(summary.exists(), f"{summary} should not be written on manifest error")


class JobIsolationTests(unittest.TestCase):
    """CI jobs isolate sibling checkouts and disposable Postgres containers without touching pre-existing resources."""

    mls_deploy = (REPO / ".github" / "workflows" / "mls-deploy.yml").read_text(encoding="utf-8")
    sibling_heads = (REPO / ".github" / "workflows" / "sibling-heads.yml").read_text(encoding="utf-8")
    job_postgres = REPO / ".github" / "scripts" / "job-postgres.sh"

    # Stateful stub docker: tracks active containers and host-network loopback port bindings in DOCKER_STATE (JSON)
    # and logs every invocation to DOCKER_LOG.
    STUB_DOCKER = """#!/usr/bin/env python3
import json
import os
from pathlib import Path
import sys
import uuid

state_path = Path(os.environ["DOCKER_STATE"])
log_path = Path(os.environ["DOCKER_LOG"])
args = sys.argv[1:]
with log_path.open("a", encoding="utf-8") as log_fh:
    log_fh.write("docker " + " ".join(args) + "\\n")

state = json.loads(state_path.read_text(encoding="utf-8"))
cmd = args[0] if args else ""

if cmd == "run":
    if os.environ.get("DOCKER_FAIL_RUN") == "1":
        sys.stderr.write("Error response from daemon: simulated bind failure\\n")
        sys.exit(125)
    name = args[args.index("--name") + 1]
    if any(c["name"] == name for c in state["containers"]):
        sys.stderr.write(f"Conflict: container name {name!r} is already in use\\n")
        sys.exit(125)

    # Parse postgres -c key=value arguments after the image.
    pg_opts = {}
    i = 0
    while i < len(args):
        if args[i] == "-c" and i + 1 < len(args) and "=" in args[i + 1]:
            k, v = args[i + 1].split("=", 1)
            pg_opts[k] = v
            i += 2
            continue
        i += 1

    listen_address = pg_opts.get("listen_addresses", "*")
    port = int(pg_opts.get("port", "5432"))
    cluster_name = pg_opts.get("cluster_name", "")
    cid = "cid-" + uuid.uuid4().hex[:12]

    # Check if another running container already holds this port on host network.
    port_in_use = any(
        c.get("running", True) and c.get("bound", True) and int(c.get("port", 5432)) == port
        for c in state["containers"]
    )
    # Optionally simulate a container still running during initdb for 1 inspect before exiting on EADDRINUSE.
    delay_exit = int(os.environ.get("DOCKER_DELAY_BIND_EXIT_INSPECTS", "0")) if port_in_use else 0
    container = {
        "id": cid,
        "name": name,
        "listen_addresses": listen_address,
        "port": port,
        "cluster_name": cluster_name,
        "running": (not port_in_use) or (delay_exit > 0),
        "bound": not port_in_use,
        "exit_after_inspects": delay_exit,
        "logs": f"FATAL: could not bind IPv4 address 127.0.0.1:{port}: Address already in use\\n" if port_in_use else "",
    }
    state["containers"].append(container)
    state_path.write_text(json.dumps(state), encoding="utf-8")
    print(cid)
    sys.exit(0)

if cmd == "inspect":
    target = args[-1]
    for c in state["containers"]:
        if c["id"] == target or c["name"] == target:
            is_running = bool(c.get("running", True))
            if c.get("exit_after_inspects", 0) > 0:
                c["exit_after_inspects"] -= 1
                if c["exit_after_inspects"] == 0 and not c.get("bound", True):
                    c["running"] = False
                state_path.write_text(json.dumps(state), encoding="utf-8")
            print("true" if is_running else "false")
            sys.exit(0)
    sys.stderr.write(f"No such container: {target}\\n")
    sys.exit(1)

if cmd == "exec":
    # Skip leading exec flags like `-e KEY=VAL`.
    idx = 1
    while idx < len(args) and args[idx].startswith("-"):
        if args[idx] in ("-e", "--env", "-u", "--user", "-w", "--workdir"):
            idx += 2
        else:
            idx += 1
    target = args[idx]
    exec_cmd = args[idx + 1:]
    container = next((c for c in state["containers"] if c["id"] == target or c["name"] == target), None)
    if container is None or not container.get("running", True):
        sys.stderr.write(f"Container {target} is not running\\n")
        sys.exit(1)

    if exec_cmd and exec_cmd[0] == "psql":
        host = exec_cmd[exec_cmd.index("-h") + 1] if "-h" in exec_cmd else "127.0.0.1"
        port = int(exec_cmd[exec_cmd.index("-p") + 1]) if "-p" in exec_cmd else 5432
        # Over host network, TCP to 127.0.0.1:<port> reaches whichever running server actually bound <port>.
        listener = next(
            (
                c for c in state["containers"]
                if c.get("running", True)
                and c.get("bound", True)
                and int(c.get("port", 5432)) == port
                and (c.get("listen_addresses", "*") in ("*", "127.0.0.1", host))
            ),
            None,
        )
        if listener is None:
            sys.stderr.write(f"psql: error: connection to server at {host}, port {port} failed: Connection refused\\n")
            sys.exit(2)
        if "SHOW cluster_name;" in exec_cmd:
            print(listener.get("cluster_name", ""))
            sys.exit(0)
        sys.exit(0)

    sys.exit(0)

if cmd == "logs":
    target = args[-1]
    for c in state["containers"]:
        if c["id"] == target or c["name"] == target:
            if c.get("logs"):
                sys.stderr.write(c["logs"])
            sys.exit(0)
    sys.exit(0)

if cmd == "rm":
    targets = [a for a in args[1:] if a not in ("-f", "--force", "--")]
    remaining = [
        c for c in state["containers"]
        if c["id"] not in targets and c["name"] not in targets
    ]
    state["containers"] = remaining
    state_path.write_text(json.dumps(state), encoding="utf-8")
    sys.exit(0)

sys.stderr.write(f"Unsupported stub docker command: {args!r}\\n")
sys.exit(2)
"""

    def _install_stub_docker(self, root: Path, containers: list[dict]) -> tuple[Path, Path, Path]:
        stubs_dir = root / "stubs"
        stubs_dir.mkdir(exist_ok=True)
        docker_bin = stubs_dir / "docker"
        docker_bin.write_text(self.STUB_DOCKER, encoding="utf-8")
        docker_bin.chmod(0o755)
        docker_state = root / "docker-state.json"
        docker_log = root / "docker.log"
        docker_state.write_text(json.dumps({"containers": containers}), encoding="utf-8")
        docker_log.write_text("", encoding="utf-8")
        return stubs_dir, docker_state, docker_log

    def test_ci_workflows_keep_ubuntu_latest_and_never_delete_preexisting_siblings_or_postgres(self):
        for name, text in (
            ("mls-deploy.yml", self.mls_deploy),
            ("sibling-heads.yml", self.sibling_heads),
        ):
            with self.subTest(workflow=name):
                self.assertNotIn("runs-on: self-hosted", text)
                self.assertNotRegex(text, r"rm\s+-rf\s+\.\./")
                self.assertNotIn("docker rm -f postgres", text)
                self.assertNotIn("--name postgres", text)
                self.assertIn('mktemp -d "${ws}/.ci-jobs/', text)
                self.assertIn("path: ${{ steps.job_workspace.outputs.repo_rel }}", text)
                self.assertIn('--dest "$JOB_PARENT_DIR"', text)
                self.assertIn('"${GITHUB_WORKSPACE%/}/.ci-jobs/"?*)', text)
                # The server image needs no Labyrinth build context; keep the live reset/recovery E2E steps.
                self.assertNotIn("labyrinth=${{ steps.job_workspace.outputs.parent_rel }}/labyrinth", text)
                self.assertIn("--features labyrinth --test leaf_recovery_reset_live", text)

        self.assertIn('./.github/scripts/job-postgres.sh start --state-file "$PG_STATE_FILE"', self.mls_deploy)
        self.assertIn('job-postgres.sh" cleanup --state-file "$PG_STATE_FILE"', self.mls_deploy)
        self.assertIn("cargo build --locked --features test-support --bin clean_slate_federation_fixture", self.mls_deploy)
        self.assertIn("cargo test --locked --features labyrinth --test leaf_recovery_reset_live", self.mls_deploy)

    def test_dry_run_preexisting_siblings_and_postgres_container_survive_job_lifecycle(self):
        siblings = ("Petrel", "PetrelCatbird", "catbird-atproto", "catbird-mls", "labyrinth")

        def make_bare_repo(remotes_dir: Path, name: str) -> str:
            work = remotes_dir / f"{name}-work"
            bare = remotes_dir / f"{name}.git"
            work.mkdir(parents=True)
            git_env = {
                **os.environ,
                "GIT_AUTHOR_NAME": "Test",
                "GIT_AUTHOR_EMAIL": "test@example.com",
                "GIT_COMMITTER_NAME": "Test",
                "GIT_COMMITTER_EMAIL": "test@example.com",
            }
            subprocess.run(["git", "init", "-q", "-b", "main", str(work)], check=True)
            (work / "README.md").write_text(f"{name}\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(work), "add", "README.md"], check=True)
            subprocess.run(["git", "-C", str(work), "commit", "-q", "-m", "init"], env=git_env, check=True)
            sha = subprocess.check_output(
                ["git", "-C", str(work), "rev-parse", "HEAD"], text=True
            ).strip()
            subprocess.run(["git", "clone", "-q", "--bare", str(work), str(bare)], check=True)
            return sha

        with tempfile.TemporaryDirectory(prefix="mls-job-isolation-dry-run-") as tmp:
            root = Path(tmp)
            remotes = root / "remotes"
            pins = {name: make_bare_repo(remotes, name) for name in siblings}

            # Simulate a shared host parent with pre-existing sibling checkouts outside GITHUB_WORKSPACE.
            host_parent = root / "shared-host"
            github_workspace = host_parent / "mls-ds"
            github_workspace.mkdir(parents=True)

            preexisting_sentinels = {}
            for name in siblings:
                sib_dir = host_parent / name
                sib_dir.mkdir(parents=True)
                sentinel = sib_dir / "SENTINEL.txt"
                body = f"preexisting-{name}-do-not-delete\n"
                sentinel.write_text(body, encoding="utf-8")
                preexisting_sentinels[name] = (sentinel, body)

            # Simulate another concurrent job's directory under .ci-jobs/.
            other_job_sentinel = github_workspace / ".ci-jobs" / "other-run-999-test-keep" / "Petrel" / "OTHER.txt"
            other_job_sentinel.parent.mkdir(parents=True)
            other_job_sentinel.write_text("other-job-work\n", encoding="utf-8")

            # Install stub docker with a pre-existing container named `postgres` bound to a different port (5433).
            preexisting_pg = {
                "id": "preexisting-postgres-0001",
                "name": "postgres",
                "listen_addresses": "127.0.0.1",
                "port": 5433,
                "cluster_name": "preexisting-host-postgres",
                "running": True,
                "bound": True,
            }
            stubs_dir, docker_state, docker_log = self._install_stub_docker(root, [preexisting_pg])

            base_env = {
                **os.environ,
                "PATH": f"{stubs_dir}{os.pathsep}{os.environ.get('PATH', '')}",
                "GITHUB_WORKSPACE": str(github_workspace),
                "GITHUB_RUN_ID": "424242",
                "GITHUB_RUN_ATTEMPT": "1",
                "GITHUB_JOB": "db-integration-tests",
                "SIBLING_GIT_BASE_URL": f"file://{remotes}",
                "DOCKER_STATE": str(docker_state),
                "DOCKER_LOG": str(docker_log),
            }

            def setup_job_checkout(job_label: str) -> tuple[Path, Path]:
                job_parent = Path(
                    tempfile.mkdtemp(
                        prefix=f"424242-1-{job_label}-",
                        dir=github_workspace / ".ci-jobs",
                    )
                )
                repo_dir = job_parent / "mls-ds"
                scripts_dir = repo_dir / ".github" / "scripts"
                scripts_dir.mkdir(parents=True)
                for script_name in ("checkout-siblings.sh", "clone-sibling-heads.sh", "job-postgres.sh"):
                    shutil.copy2(REPO / ".github" / "scripts" / script_name, scripts_dir / script_name)
                (repo_dir / ".github" / "sibling-pins.json").write_text(
                    json.dumps(pins, indent=2) + "\n", encoding="utf-8"
                )
                return job_parent, repo_dir

            # 1. Dry-run pinned sibling checkout + disposable postgres start & cleanup.
            job_parent, repo_dir = setup_job_checkout("db-integration-tests")
            res = subprocess.run(
                [str(repo_dir / ".github" / "scripts" / "checkout-siblings.sh"), "--dest", str(job_parent), *siblings],
                env=base_env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            for name, expected_sha in pins.items():
                actual_sha = subprocess.check_output(
                    ["git", "-C", str(job_parent / name), "rev-parse", "HEAD"], text=True
                ).strip()
                self.assertEqual(actual_sha, expected_sha)

            state_file = root / "runner-temp" / "job-postgres.env"
            pg_helper = repo_dir / ".github" / "scripts" / "job-postgres.sh"
            res = subprocess.run(
                [str(pg_helper), "start", "--state-file", str(state_file), "--wait-attempts", "2", "--wait-sleep", "0"],
                env=base_env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertTrue(state_file.is_file())
            state_lines = dict(
                line.split("=", 1) for line in state_file.read_text(encoding="utf-8").splitlines() if "=" in line
            )
            created_id = state_lines["CONTAINER_ID"]
            created_name = state_lines["CONTAINER_NAME"]
            self.assertNotEqual(created_name, "postgres")
            self.assertNotEqual(created_id, preexisting_pg["id"])
            self.assertEqual(state_lines["PG_HOST"], "127.0.0.1")
            self.assertEqual(state_lines["PG_PORT"], "5432")

            active = json.loads(docker_state.read_text(encoding="utf-8"))["containers"]
            self.assertEqual({c["id"] for c in active}, {preexisting_pg["id"], created_id})

            # Cleanup must remove ONLY the job-created container ID.
            res = subprocess.run(
                [str(pg_helper), "cleanup", "--state-file", str(state_file)],
                env=base_env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertFalse(state_file.exists())
            active = json.loads(docker_state.read_text(encoding="utf-8"))["containers"]
            self.assertEqual(active, [preexisting_pg])

            def run_workspace_cleanup(target_dir: Path) -> subprocess.CompletedProcess[str]:
                cleanup_script = """set -euo pipefail
if [ -n "${JOB_PARENT_DIR:-}" ] && [ -d "${JOB_PARENT_DIR}" ]; then
  case "${JOB_PARENT_DIR}" in
    *"/.."|*"/../"*|"../"*|"..")
      echo "Refusing to remove unsafe path: ${JOB_PARENT_DIR}" >&2
      exit 1
      ;;
    "${GITHUB_WORKSPACE%/}/.ci-jobs/"?*)
      rm -rf -- "${JOB_PARENT_DIR}"
      ;;
    *)
      echo "Refusing to remove non-job-owned path: ${JOB_PARENT_DIR}" >&2
      exit 1
      ;;
  esac
fi
"""
                return subprocess.run(
                    ["bash", "-c", cleanup_script],
                    env={**base_env, "JOB_PARENT_DIR": str(target_dir)},
                    capture_output=True,
                    text=True,
                    check=False,
                )

            # Cleanup guard must refuse pre-existing sibling dirs or the shared .ci-jobs root.
            for forbidden in (host_parent / "Petrel", github_workspace / ".ci-jobs", host_parent):
                res = run_workspace_cleanup(forbidden)
                self.assertNotEqual(res.returncode, 0, f"cleanup should refuse {forbidden}")
                self.assertTrue(forbidden.is_dir())

            # Job-owned workspace cleanup removes ONLY job_parent.
            res = run_workspace_cleanup(job_parent)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertFalse(job_parent.exists())

            # 2. Dry-run sibling-heads checkout in a second fresh job-owned parent directory.
            heads_parent, heads_repo = setup_job_checkout("heads")
            summary = root / "heads-summary.md"
            res = subprocess.run(
                [str(heads_repo / ".github" / "scripts" / "clone-sibling-heads.sh"), "--dest", str(heads_parent)],
                env={**base_env, "GITHUB_STEP_SUMMARY": str(summary)},
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            for name in siblings:
                self.assertTrue((heads_parent / name / "README.md").is_file())
            res = run_workspace_cleanup(heads_parent)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertFalse(heads_parent.exists())

            # 3. Failure path: if `docker run` fails, cleanup touches nothing.
            fail_state_file = root / "runner-temp" / "job-postgres-failed.env"
            res = subprocess.run(
                [
                    str(self.job_postgres),
                    "start",
                    "--state-file",
                    str(fail_state_file),
                    "--wait-attempts",
                    "1",
                    "--wait-sleep",
                    "0",
                ],
                env={**base_env, "DOCKER_FAIL_RUN": "1"},
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(res.returncode, 0)
            self.assertFalse(fail_state_file.exists())

            res = subprocess.run(
                [str(self.job_postgres), "cleanup", "--state-file", str(fail_state_file)],
                env=base_env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 0, res.stderr)

            # Verify every pre-existing sibling, the other job's directory, and the pre-existing `postgres` container survived.
            for name, (sentinel, body) in preexisting_sentinels.items():
                with self.subTest(preexisting_sibling=name):
                    self.assertTrue(sentinel.is_file())
                    self.assertEqual(sentinel.read_text(encoding="utf-8"), body)
            self.assertEqual(other_job_sentinel.read_text(encoding="utf-8"), "other-job-work\n")

            active = json.loads(docker_state.read_text(encoding="utf-8"))["containers"]
            self.assertEqual(active, [preexisting_pg])
            calls = docker_log.read_text(encoding="utf-8")
            self.assertNotIn("docker rm -f postgres", calls)
            self.assertNotIn(f"docker rm -f -- {preexisting_pg['id']}", calls)
            self.assertIn(f"docker rm -f -- {created_id}", calls)

    def test_job_postgres_non_default_port_configures_loopback_and_verifies_identity(self):
        with tempfile.TemporaryDirectory(prefix="mls-job-pg-port-") as tmp:
            root = Path(tmp)
            # Pre-existing server occupies default port 5432.
            preexisting_pg = {
                "id": "preexisting-default-5432",
                "name": "postgres",
                "listen_addresses": "127.0.0.1",
                "port": 5432,
                "cluster_name": "unrelated-default-server",
                "running": True,
                "bound": True,
            }
            stubs_dir, docker_state, docker_log = self._install_stub_docker(root, [preexisting_pg])
            env = {
                **os.environ,
                "PATH": f"{stubs_dir}{os.pathsep}{os.environ.get('PATH', '')}",
                "GITHUB_RUN_ID": "777",
                "GITHUB_RUN_ATTEMPT": "2",
                "GITHUB_JOB": "db-integration-tests",
                "DOCKER_STATE": str(docker_state),
                "DOCKER_LOG": str(docker_log),
            }
            state_file = root / "state" / "pg-15432.env"
            res = subprocess.run(
                [
                    str(self.job_postgres),
                    "start",
                    "--state-file",
                    str(state_file),
                    "--port",
                    "15432",
                    "--wait-attempts",
                    "2",
                    "--wait-sleep",
                    "0",
                ],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            state_lines = dict(
                line.split("=", 1) for line in state_file.read_text(encoding="utf-8").splitlines() if "=" in line
            )
            self.assertEqual(state_lines["PG_HOST"], "127.0.0.1")
            self.assertEqual(state_lines["PG_PORT"], "15432")
            cluster_name = state_lines["CLUSTER_NAME"]
            self.assertLessEqual(len(cluster_name), 63)

            active = json.loads(docker_state.read_text(encoding="utf-8"))["containers"]
            created = next(c for c in active if c["id"] == state_lines["CONTAINER_ID"])
            self.assertEqual(created["listen_addresses"], "127.0.0.1")
            self.assertEqual(created["port"], 15432)
            self.assertEqual(created["cluster_name"], cluster_name)

            calls = docker_log.read_text(encoding="utf-8")
            self.assertIn("-c listen_addresses=127.0.0.1 -c port=15432 -c cluster_name=" + cluster_name, calls)
            self.assertIn("psql -h 127.0.0.1 -p 15432", calls)
            self.assertIn("SHOW cluster_name;", calls)

            # Cleanup removes only the job-owned container; the 5432 server survives intact.
            res = subprocess.run(
                [str(self.job_postgres), "cleanup", "--state-file", str(state_file)],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertFalse(state_file.exists())
            active = json.loads(docker_state.read_text(encoding="utf-8"))["containers"]
            self.assertEqual(active, [preexisting_pg])

    def test_job_postgres_preoccupied_port_fails_and_leaves_existing_server_untouched(self):
        with tempfile.TemporaryDirectory(prefix="mls-job-pg-occupied-") as tmp:
            root = Path(tmp)
            # Pre-existing server already occupies the requested port 15432.
            existing_pg = {
                "id": "existing-15432-server",
                "name": "existing-pg-15432",
                "listen_addresses": "127.0.0.1",
                "port": 15432,
                "cluster_name": "unrelated-existing-cluster",
                "running": True,
                "bound": True,
            }
            stubs_dir, docker_state, docker_log = self._install_stub_docker(root, [existing_pg])
            env = {
                **os.environ,
                "PATH": f"{stubs_dir}{os.pathsep}{os.environ.get('PATH', '')}",
                "GITHUB_RUN_ID": "888",
                "GITHUB_RUN_ATTEMPT": "1",
                "GITHUB_JOB": "db-integration-tests",
                "DOCKER_STATE": str(docker_state),
                "DOCKER_LOG": str(docker_log),
                # Simulate the initdb race: new container is briefly still Running=true on the first inspect,
                # so the probe actually connects to 127.0.0.1:15432 and sees the unrelated server's cluster_name,
                # MUST NOT treat it as ready, and then observes the new container exit on bind failure.
                "DOCKER_DELAY_BIND_EXIT_INSPECTS": "1",
            }
            state_file = root / "state" / "pg-occupied.env"
            res = subprocess.run(
                [
                    str(self.job_postgres),
                    "start",
                    "--state-file",
                    str(state_file),
                    "--port",
                    "15432",
                    "--wait-attempts",
                    "3",
                    "--wait-sleep",
                    "0",
                ],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(res.returncode, 0, "start must fail when port is already occupied by another server")
            self.assertFalse(state_file.exists(), "failed start should clean up its own state file")

            # Existing server on 15432 must remain running and untouched; the failed job container must be removed.
            active = json.loads(docker_state.read_text(encoding="utf-8"))["containers"]
            self.assertEqual(active, [existing_pg])

            # Subsequent cleanup call is a safe no-op and still leaves the existing server untouched.
            res = subprocess.run(
                [str(self.job_postgres), "cleanup", "--state-file", str(state_file)],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            active = json.loads(docker_state.read_text(encoding="utf-8"))["containers"]
            self.assertEqual(active, [existing_pg])

            calls = docker_log.read_text(encoding="utf-8")
            self.assertNotIn(existing_pg["id"], calls)
            self.assertNotIn(existing_pg["name"], calls)
            self.assertIn("psql -h 127.0.0.1 -p 15432", calls)


class DestructiveRouteTests(unittest.TestCase):
    def test_no_script_runs_destructive_sql_through_doppler(self):
        cutover_dir = REPO / "scripts" / "pq0010-cutover"
        for script in [
            *REPO.glob("*.sh"),
            *SERVER.glob("*.sh"),
            *SCRIPTS.glob("*.sh"),
            *cutover_dir.glob("*.sh"),
            *cutover_dir.glob("*.py"),
        ]:
            text = script.read_text()
            if "doppler run" in text:
                for statement in ("TRUNCATE", "DROP DATABASE", "DROP SCHEMA", "reset-dev-db"):
                    self.assertNotIn(statement, text, script)

    def test_make_targets_exist_and_none_wipes_production(self):
        server_makefile = (SERVER / "Makefile").read_text()
        for target in ("deploy-fresh:", "clear-db:", "clear-db-fast:"):
            self.assertNotIn(target, server_makefile)
        self.assertNotIn("mls-ffi", (REPO / "Makefile").read_text())


class Pq0010CutoverSafetyTests(unittest.TestCase):
    cutover_dir = REPO / "scripts" / "pq0010-cutover"
    runner_sh = cutover_dir / "run-pq0010-cutover.sh"
    runner_py = cutover_dir / "run_pq0010_cutover.py"
    purge_py = cutover_dir / "purge_test_pds_spaces.py"

    def test_workflow_triggers_on_scripts_directory(self):
        workflow = WORKFLOW.read_text()
        self.assertIn("- 'scripts/**'", workflow)
        self.assertIn("--include 'scripts/**'", workflow)

    def test_sql_scripts_default_to_rollback_and_protect_sessions(self):
        sql_files = sorted(self.cutover_dir.glob("*.sql"))
        self.assertEqual(
            [p.name for p in sql_files],
            [
                "00-apply-pq0010-migration.sql",
                "01-mlsds-clean-slate-wipe.sql",
                "02-circle-appview-clean-slate-wipe.sql",
                "03-nest-push-clean-slate-wipe.sql",
                "04-assert-pq0010-post-cutover.sql",
                "05-apply-invite-link-migrations.sql",
                "06-apply-security-hardening-migrations.sql",
                "07-apply-pending-device-expiry-migration.sql",
                "08-apply-partridge-cutover-migration.sql",
                "09-apply-pair-coordinator-pinning-migration.sql",
                "10-apply-reset-sequencer-migration.sql",
                "11-apply-import-invitation-quota-migration.sql",
                "11b-apply-account-deletion-records-migration.sql",
                "12-apply-space-write-grant-locks-migration.sql",
                "13-apply-channel-migrations.sql",
                "14-apply-drop-labyrinth-and-space-host-migration.sql",
            ],
        )
        for sql_file in sql_files:
            text = sql_file.read_text()
            self.assertIn(r"\set ON_ERROR_STOP on", text, sql_file.name)
            self.assertIn("REPEATABLE READ", text, sql_file.name)
            self.assertIn("ROLLBACK;", text, sql_file.name)
            self.assertIn("SET LOCAL plpgsql.check_asserts = on;", text, sql_file.name)
            self.assertIn("BEGIN TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY;", text, sql_file.name)
            if sql_file.name != "04-assert-pq0010-post-cutover.sql":
                self.assertIn(r"\set pq0010_commit 0", text, sql_file.name)
            else:
                self.assertIn("READ ONLY", text, sql_file.name)
                self.assertNotIn("COMMIT;", text, sql_file.name)

        # The hand-run migration steps run as an administrative role, so they must hand
        # the objects they create to the application role (2026-12-04 cutover: 42501).
        handoff = (self.cutover_dir / "handoff-migration-object-ownership.inc.psql").read_text()
        self.assertIn("relname = '_sqlx_migrations'", handoff)
        self.assertIn("OWNER TO %I", handoff)
        self.assertNotIn("OWNER TO catbird", handoff)
        self.assertIn("ASSERT v_left = 0", handoff)
        for name in (
            "05-apply-invite-link-migrations.sql",
            "06-apply-security-hardening-migrations.sql",
            "07-apply-pending-device-expiry-migration.sql",
            "08-apply-partridge-cutover-migration.sql",
            "09-apply-pair-coordinator-pinning-migration.sql",
            "10-apply-reset-sequencer-migration.sql",
        ):
            text = (self.cutover_dir / name).read_text()
            include = r"\ir handoff-migration-object-ownership.inc.psql"
            self.assertEqual(text.count(include), 1, name)
            commit_branch = text.split(r"\if :pq0010_commit")[-1].split(r"\else")[0]
            self.assertIn(include, commit_branch, name)
            self.assertLess(commit_branch.index(include), commit_branch.index("COMMIT;"), name)

        # Swan serves Space deletion as com.atproto.space.deleteSpace; com.atproto.simplespace.*
        # is a retired 404 guard (Swan SwanHTTP.swift registerUnknownPermissionedEndpointGuards).
        purge = self.purge_py.read_text()
        self.assertIn('DELETE_SPACE_NSID = "com.atproto.space.deleteSpace"', purge)
        self.assertNotIn('"com.atproto.simplespace.', purge)

        # Audit Gaps 1-3 in 01-mlsds-clean-slate-wipe.sql
        mls_sql = (self.cutover_dir / "01-mlsds-clean-slate-wipe.sql").read_text()
        preflight = mls_sql.split("$pq0010_mls_pre_guards$;", 1)[0]
        self.assertIn("FROM chat.operation_claim_completeness_cutover WHERE singleton IS TRUE", preflight)
        self.assertIn("IF v_legacy_receipt_count IS DISTINCT FROM 0 THEN", preflight)
        self.assertIn("RESTART IDENTITY;", mls_sql)
        self.assertIn("ALTER SEQUENCE chat.relationship_projection_revision_seq RESTART WITH 1;", mls_sql)
        self.assertIn("UPDATE chat.direct_request_budget", mls_sql)
        self.assertIn("DELETE FROM public.federation_outbox", mls_sql)
        self.assertIn("DELETE FROM public.outbound_queue", mls_sql)
        self.assertIn("DELETE FROM public.federation_sync_state", mls_sql)

        # Audit Gap 4 in 03-nest-push-clean-slate-wipe.sql: strictly push_gateway_keys ONLY
        nest_sql = (self.cutover_dir / "03-nest-push-clean-slate-wipe.sql").read_text()
        self.assertNotIn("TRUNCATE", nest_sql)
        self.assertNotIn("DROP TABLE", nest_sql)
        deletes = re.findall(r"^\s*DELETE\s+FROM\s+(\S+)", nest_sql, re.M | re.I)
        self.assertEqual(deletes, ["public.push_gateway_keys"])
        self.assertIn("WHERE allowed_mls_service_did = current_setting('pq0010.mls_service_did');", nest_sql)
        for protected in (
            "push_accounts",
            "user_devices",
            "chat_muted_convos",
            "chat_notified_watermarks",
            "chat_poll_state",
            "chat_mute_sync_generations",
            "_sqlx_migrations",
        ):
            self.assertIn(protected, nest_sql)

    def test_invite_link_migration_step_pins_real_checksums_and_stays_out_of_the_runner(self):
        step = (self.cutover_dir / "05-apply-invite-link-migrations.sql").read_text()
        migrations = {
            "20261201000001": "20261201000001_pq0010_protocol_capabilities.sql",
            "20261202000001": "20261202000001_invite_links_and_join_requests.sql",
            "20261202000003": "20261202000003_preserve_invite_delivery_receipts.sql",
        }
        for version, name in migrations.items():
            # sqlx records the SHA-384 of the migration file's bytes.
            checksum = hashlib.sha384((SERVER / "migrations" / name).read_bytes()).hexdigest()
            self.assertIn(checksum, step, name)
            self.assertIn(version, step, name)
        applied_here = list(migrations.values())[1:]
        for name in applied_here:
            self.assertIn("\\ir ../../server/migrations/" + name, step)
            # sqlx derives the description from the file name.
            description = name.split("_", 1)[1].removesuffix(".sql").replace("_", " ")
            self.assertIn(f"'{description}'", step)
        # The step must name every migration newer than the pq0010 one, so a
        # later migration cannot be left out of the manual production path.
        newer = sorted(
            path.name
            for path in (SERVER / "migrations").glob("*.sql")
            if path.name.split("_", 1)[0] > "20261201000001"
        )
        # Later migrations get their own hand-run step; together the steps
        # must cover every migration newer than the pq0010 one.
        self.assertEqual(
            newer,
            applied_here
            + list(self.HARDENING_MIGRATIONS.values())
            + list(self.EXPIRY_MIGRATIONS.values())
            + list(self.PARTRIDGE_MIGRATIONS.values())
            + list(self.PAIR_PIN_MIGRATIONS.values())
            + list(self.RESET_MIGRATION_MIGRATIONS.values())
            + list(self.IMPORT_QUOTA_MIGRATIONS.values())
            + list(self.DELETION_RECORDS_MIGRATIONS.values())
            + list(self.SPACE_WRITE_GRANT_LOCKS_MIGRATIONS.values())
            + list(self.CHANNEL_MIGRATIONS.values())
            + list(self.DECOUPLING_MIGRATIONS.values()),
        )
        # 04 pins 159 migrations, so the runner must finish before this step.
        self.assertNotIn("05-apply-invite-link-migrations", self.runner_py.read_text())
        self.assertNotIn("05-apply-invite-link-migrations", self.runner_sh.read_text())

    HARDENING_MIGRATIONS = {
        "20261203000001": "20261203000001_space_grants.sql",
        "20261203000002": "20261203000002_chat_device_origin.sql",
        "20261203000003": "20261203000003_push_recipient_settlement.sql",
    }

    def test_security_hardening_migration_step_pins_real_checksums_and_stays_out_of_the_runner(self):
        name = "06-apply-security-hardening-migrations.sql"
        step = (self.cutover_dir / name).read_text()
        # The step starts from the state step 05 leaves, verified by checksum.
        previous = SERVER / "migrations" / "20261202000003_preserve_invite_delivery_receipts.sql"
        self.assertIn(hashlib.sha384(previous.read_bytes()).hexdigest(), step)
        self.assertIn("161 AND v_max_version = 20261202000003", step)
        self.assertIn("164 AND v_max_version = 20261203000003", step)
        includes = []
        for version, migration in self.HARDENING_MIGRATIONS.items():
            # sqlx records the SHA-384 of the migration file's bytes.
            checksum = hashlib.sha384((SERVER / "migrations" / migration).read_bytes()).hexdigest()
            self.assertIn(checksum, step, migration)
            self.assertIn(version, step, migration)
            include = "\\ir ../../server/migrations/" + migration
            self.assertIn(include, step)
            includes.append(step.index(include))
            # sqlx derives the description from the file name.
            description = migration.split("_", 1)[1].removesuffix(".sql").replace("_", " ")
            self.assertIn(f"'{description}'", step)
        self.assertEqual(includes, sorted(includes), "migrations must be applied in version order")
        # Step 07 starts from the state this step leaves.
        expiry_step = (self.cutover_dir / "07-apply-pending-device-expiry-migration.sql").read_text()
        newest_here = list(self.HARDENING_MIGRATIONS.values())[-1]
        checksum = hashlib.sha384((SERVER / "migrations" / newest_here).read_bytes()).hexdigest()
        self.assertIn(checksum, expiry_step)
        # The backfill disables two triggers; the step must prove they are back.
        self.assertIn("tgenabled = 'D'", step)
        self.assertNotIn("06-apply-security-hardening", self.runner_py.read_text())
        self.assertNotIn("06-apply-security-hardening", self.runner_sh.read_text())

    EXPIRY_MIGRATIONS = {
        "20261210000001": "20261210000001_pending_device_expiry.sql",
    }

    def test_pending_device_expiry_migration_step_pins_real_checksums_and_stays_out_of_the_runner(self):
        name = "07-apply-pending-device-expiry-migration.sql"
        step = (self.cutover_dir / name).read_text()
        self.assertIn("164 AND v_max_version = 20261203000003", step)
        self.assertIn("165 AND v_max_version = 20261210000001", step)
        for version, migration in self.EXPIRY_MIGRATIONS.items():
            # sqlx records the SHA-384 of the migration file's bytes.
            checksum = hashlib.sha384((SERVER / "migrations" / migration).read_bytes()).hexdigest()
            self.assertIn(checksum, step, migration)
            self.assertIn(version, step, migration)
            self.assertIn("\\ir ../../server/migrations/" + migration, step)
            # sqlx derives the description from the file name.
            description = migration.split("_", 1)[1].removesuffix(".sql").replace("_", " ")
            self.assertIn(f"'{description}'", step)
        # Step 08 starts from the state this step leaves.
        partridge_step = (self.cutover_dir / "08-apply-partridge-cutover-migration.sql").read_text()
        newest_here = list(self.EXPIRY_MIGRATIONS.values())[-1]
        checksum = hashlib.sha384((SERVER / "migrations" / newest_here).read_bytes()).hexdigest()
        self.assertIn(checksum, partridge_step)
        self.assertNotIn("07-apply-pending-device-expiry", self.runner_py.read_text())
        self.assertNotIn("07-apply-pending-device-expiry", self.runner_sh.read_text())

    PARTRIDGE_MIGRATIONS = {
        "20261214000001": "20261214000001_partridge_cutover_and_trust_tiers.sql",
    }

    def test_partridge_cutover_migration_step_pins_real_checksums_and_stays_out_of_the_runner(self):
        name = "08-apply-partridge-cutover-migration.sql"
        step = (self.cutover_dir / name).read_text()
        self.assertIn("165 AND v_max_version = 20261210000001", step)
        self.assertIn("166 AND v_max_version = 20261214000001", step)
        for version, migration in self.PARTRIDGE_MIGRATIONS.items():
            # sqlx records the SHA-384 of the migration file's bytes.
            checksum = hashlib.sha384((SERVER / "migrations" / migration).read_bytes()).hexdigest()
            self.assertIn(checksum, step, migration)
            self.assertIn(version, step, migration)
            self.assertIn("\\ir ../../server/migrations/" + migration, step)
            # sqlx derives the description from the file name.
            description = migration.split("_", 1)[1].removesuffix(".sql").replace("_", " ")
            self.assertIn(f"'{description}'", step)
        # The backfill disables triggers; the step must prove they are back.
        self.assertIn("tgenabled = 'D'", step)
        # Step 09 starts from the state this step leaves.
        pair_pin_step = (self.cutover_dir / "09-apply-pair-coordinator-pinning-migration.sql").read_text()
        newest_here = list(self.PARTRIDGE_MIGRATIONS.values())[-1]
        checksum = hashlib.sha384((SERVER / "migrations" / newest_here).read_bytes()).hexdigest()
        self.assertIn(checksum, pair_pin_step)
        self.assertNotIn("08-apply-partridge-cutover", self.runner_py.read_text())
        self.assertNotIn("08-apply-partridge-cutover", self.runner_sh.read_text())

    PAIR_PIN_MIGRATIONS = {
        "20261215000001": "20261215000001_pin_pair_coordinator_per_generation.sql",
    }

    def test_pair_coordinator_pinning_migration_step_pins_real_checksums_and_stays_out_of_the_runner(self):
        name = "09-apply-pair-coordinator-pinning-migration.sql"
        step = (self.cutover_dir / name).read_text()
        self.assertIn("166 AND v_max_version = 20261214000001", step)
        self.assertIn("167 AND v_max_version = 20261215000001", step)
        for version, migration in self.PAIR_PIN_MIGRATIONS.items():
            # sqlx records the SHA-384 of the migration file's bytes.
            checksum = hashlib.sha384((SERVER / "migrations" / migration).read_bytes()).hexdigest()
            self.assertIn(checksum, step, migration)
            self.assertIn(version, step, migration)
            self.assertIn("\\ir ../../server/migrations/" + migration, step)
            # sqlx derives the description from the file name.
            description = migration.split("_", 1)[1].removesuffix(".sql").replace("_", " ")
            self.assertIn(f"'{description}'", step)
        # The backfill disables triggers; the step must prove they are back.
        self.assertIn("tgenabled = 'D'", step)
        # Step 10 starts from the state this step leaves.
        reset_mig_step = (self.cutover_dir / "10-apply-reset-sequencer-migration.sql").read_text()
        newest_here = list(self.PAIR_PIN_MIGRATIONS.values())[-1]
        checksum = hashlib.sha384((SERVER / "migrations" / newest_here).read_bytes()).hexdigest()
        self.assertIn(checksum, reset_mig_step)
        self.assertNotIn("09-apply-pair-coordinator-pinning", self.runner_py.read_text())
        self.assertNotIn("09-apply-pair-coordinator-pinning", self.runner_sh.read_text())

    RESET_MIGRATION_MIGRATIONS = {
        "20261215000002": "20261215000002_reset_request_sequencer_migration.sql",
    }

    def test_reset_sequencer_migration_step_pins_real_checksums_and_stays_out_of_the_runner(self):
        name = "10-apply-reset-sequencer-migration.sql"
        step = (self.cutover_dir / name).read_text()
        self.assertIn("167 AND v_max_version = 20261215000001", step)
        self.assertIn("168 AND v_max_version = 20261215000002", step)
        for version, migration in self.RESET_MIGRATION_MIGRATIONS.items():
            checksum = hashlib.sha384((SERVER / "migrations" / migration).read_bytes()).hexdigest()
            self.assertIn(checksum, step, migration)
            self.assertIn(version, step, migration)
            self.assertIn("\\ir ../../server/migrations/" + migration, step)
            description = migration.split("_", 1)[1].removesuffix(".sql").replace("_", " ")
            self.assertIn(f"'{description}'", step)
        self.assertIn("tgenabled = 'D'", step)
        # Step 11 starts from the state this step leaves.
        quota_step = (
            self.cutover_dir / "11-apply-import-invitation-quota-migration.sql"
        ).read_text()
        newest_here = list(self.RESET_MIGRATION_MIGRATIONS.values())[-1]
        checksum = hashlib.sha384((SERVER / "migrations" / newest_here).read_bytes()).hexdigest()
        self.assertIn(checksum, quota_step)
        self.assertNotIn("10-apply-reset-sequencer-migration", self.runner_py.read_text())
        self.assertNotIn("10-apply-reset-sequencer-migration", self.runner_sh.read_text())

    IMPORT_QUOTA_MIGRATIONS = {
        "20261224000001": "20261224000001_restore_historical_bootstrap_invitation_quota.sql",
    }

    def test_import_quota_migration_step_pins_real_checksums_and_stays_out_of_the_runner(self):
        name = "11-apply-import-invitation-quota-migration.sql"
        step = (self.cutover_dir / name).read_text()
        self.assertIn("168 AND v_max_version = 20261215000002", step)
        self.assertIn("169 AND v_max_version = 20261224000001", step)
        for version, migration in self.IMPORT_QUOTA_MIGRATIONS.items():
            checksum = hashlib.sha384((SERVER / "migrations" / migration).read_bytes()).hexdigest()
            self.assertIn(checksum, step, migration)
            self.assertIn(version, step, migration)
            self.assertIn("\\ir ../../server/migrations/" + migration, step)
            description = migration.split("_", 1)[1].removesuffix(".sql").replace("_", " ")
            self.assertIn(f"'{description}'", step)
        self.assertIn("tgenabled = 'D'", step)
        # Step 11b starts from the state this step leaves.
        records_step = (
            self.cutover_dir / "11b-apply-account-deletion-records-migration.sql"
        ).read_text()
        newest_here = list(self.IMPORT_QUOTA_MIGRATIONS.values())[-1]
        checksum = hashlib.sha384((SERVER / "migrations" / newest_here).read_bytes()).hexdigest()
        self.assertIn(checksum, records_step)
        self.assertNotIn("11-apply-import-invitation-quota", self.runner_py.read_text())
        self.assertNotIn("11-apply-import-invitation-quota", self.runner_sh.read_text())

    DELETION_RECORDS_MIGRATIONS = {
        "20261225000001": "20261225000001_chat_account_deletion_records.sql",
    }

    def test_deletion_records_migration_step_pins_real_checksums_and_stays_out_of_the_runner(self):
        name = "11b-apply-account-deletion-records-migration.sql"
        step = (self.cutover_dir / name).read_text()
        self.assertIn("169 AND v_max_version = 20261224000001", step)
        self.assertIn("170 AND v_max_version = 20261225000001", step)
        for version, migration in self.DELETION_RECORDS_MIGRATIONS.items():
            checksum = hashlib.sha384((SERVER / "migrations" / migration).read_bytes()).hexdigest()
            self.assertIn(checksum, step, migration)
            self.assertIn(version, step, migration)
            self.assertIn("\\ir ../../server/migrations/" + migration, step)
            description = migration.split("_", 1)[1].removesuffix(".sql").replace("_", " ")
            self.assertIn(f"'{description}'", step)
        self.assertIn("tgenabled = 'D'", step)
        self.assertNotIn("11b-apply-account-deletion-records", self.runner_py.read_text())
        self.assertNotIn("11b-apply-account-deletion-records", self.runner_sh.read_text())

    SPACE_WRITE_GRANT_LOCKS_MIGRATIONS = {
        "20261229000001": "20261229000001_space_write_grant_locks.sql",
    }

    def test_space_write_grant_locks_migration_step_pins_real_checksums_and_stays_out_of_the_runner(
        self,
    ):
        name = "12-apply-space-write-grant-locks-migration.sql"
        step = (self.cutover_dir / name).read_text()
        self.assertIn("170 AND v_max_version = 20261225000001", step)
        self.assertIn("171 AND v_max_version = 20261229000001", step)
        for version, migration in self.SPACE_WRITE_GRANT_LOCKS_MIGRATIONS.items():
            checksum = hashlib.sha384((SERVER / "migrations" / migration).read_bytes()).hexdigest()
            self.assertIn(checksum, step, migration)
            self.assertIn(version, step, migration)
            self.assertIn("\\ir ../../server/migrations/" + migration, step)
            description = migration.split("_", 1)[1].removesuffix(".sql").replace("_", " ")
            self.assertIn(f"'{description}'", step)
        self.assertIn("tgenabled = 'D'", step)
        self.assertNotIn("12-apply-space-write-grant-locks", self.runner_py.read_text())
        self.assertNotIn("12-apply-space-write-grant-locks", self.runner_sh.read_text())

    CHANNEL_MIGRATIONS = {
        "20261231000001": "20261231000001_channel_kind_and_moderator_role.sql",
        "20261231000002": "20261231000002_channel_events.sql",
        "20261231000003": "20261231000003_channel_scaling_v4.sql",
        "20261231000004": "20261231000004_channel_od1c_workspace_binding.sql",
        "20261231000005": "20261231000005_channel_validate_constraints.sql",
    }

    def test_channel_migrations_step_pins_real_checksums_and_stays_out_of_the_runner(self):
        name = "13-apply-channel-migrations.sql"
        step = (self.cutover_dir / name).read_text()
        self.assertIn("v_mig_count BETWEEN 171 AND 176", step)
        self.assertIn("v_mig_count = 176 AND v_max_version = 20261231000005", step)
        includes = []
        for version, migration in self.CHANNEL_MIGRATIONS.items():
            checksum = hashlib.sha384((SERVER / "migrations" / migration).read_bytes()).hexdigest()
            # Once in the preflight and once where the ledger row is written.
            self.assertEqual(step.count(checksum), 2, migration)
            self.assertIn(version, step, migration)
            description = migration.split("_", 1)[1].removesuffix(".sql").replace("_", " ")
            self.assertIn(f"'{description}'", step)
            includes.append(step.index("\\ir ../../server/migrations/" + migration))
        self.assertEqual(includes, sorted(includes))
        # Each migration commits alone, so the last one can validate the
        # constraints without holding the locks that added them.
        self.assertEqual(step.count("\nBEGIN;\n"), len(self.CHANNEL_MIGRATIONS))
        self.assertEqual(
            step.count("\\ir handoff-migration-object-ownership.inc.psql\nCOMMIT;"),
            len(self.CHANNEL_MIGRATIONS),
        )
        self.assertIn("tgenabled = 'D'", step)
        # Step 14 starts from the state this step leaves.
        decoupling_step = (
            self.cutover_dir / "14-apply-drop-labyrinth-and-space-host-migration.sql"
        ).read_text()
        newest_here = list(self.CHANNEL_MIGRATIONS.values())[-1]
        checksum = hashlib.sha384((SERVER / "migrations" / newest_here).read_bytes()).hexdigest()
        self.assertIn(checksum, decoupling_step)
        self.assertNotIn("13-apply-channel-migrations", self.runner_py.read_text())
        self.assertNotIn("13-apply-channel-migrations", self.runner_sh.read_text())

    DECOUPLING_MIGRATIONS = {
        "20261231000006": "20261231000006_drop_labyrinth_and_space_host.sql",
    }

    def test_decoupling_migration_step_pins_real_checksums_and_stays_out_of_the_runner(self):
        name = "14-apply-drop-labyrinth-and-space-host-migration.sql"
        step = (self.cutover_dir / name).read_text()
        self.assertIn("176 AND v_max_version = 20261231000005", step)
        self.assertIn("177 AND v_max_version = 20261231000006", step)
        for version, migration in self.DECOUPLING_MIGRATIONS.items():
            checksum = hashlib.sha384((SERVER / "migrations" / migration).read_bytes()).hexdigest()
            self.assertIn(checksum, step, migration)
            self.assertIn(version, step, migration)
            self.assertIn("\\ir ../../server/migrations/" + migration, step)
            description = migration.split("_", 1)[1].removesuffix(".sql").replace("_", " ")
            self.assertIn(f"'{description}'", step)
        rollback = self.cutover_dir / "14-restore-dropped-tables.sh"
        self.assertEqual(subprocess.run(["bash", "-n", str(rollback)]).returncode, 0)
        self.assertIn("--single-transaction", rollback.read_text())
        self.assertNotIn(rollback.name, self.runner_py.read_text())
        # Rows must be moved, or knowingly discarded, before a commit may delete them.
        self.assertIn(r"\set pq0010_data_moved 0", step)
        self.assertLess(step.index("Refusing to delete"), step.index(r"\ir ../../server/migrations/"))
        newest = max(path.name for path in (SERVER / "migrations").glob("*.sql"))
        self.assertEqual(newest, list(self.DECOUPLING_MIGRATIONS.values())[-1])
        self.assertNotIn("14-apply-drop-labyrinth-and-space-host", self.runner_py.read_text())
        self.assertNotIn("14-apply-drop-labyrinth-and-space-host", self.runner_sh.read_text())

    def _run_cutover_with_stubs(
        self,
        *args,
        systemd_map=None,
        post_session_drop=False,
        post_session_replacement=False,
        post_v3_drop=False,
        post_dm_drop=False,
    ):
        systemd_map = systemd_map or {
            "valkey-server.service": "active",
            "catbird-nest-prod.service": "active",
            "catbird-mls-server.service": "inactive",
            "catbird-circle-appview.service": "inactive",
        }
        with tempfile.TemporaryDirectory(prefix="pq0010-cutover-test-") as tmp:
            root = Path(tmp)
            stubs = root / "stubs"
            stubs.mkdir()
            calls_log = root / "calls.log"
            calls_log.touch()
            state_file = root / "state.json"
            state_file.write_text(
                json.dumps(
                    {
                        "committed": False,
                        "valkey_scans": 0,
                        "valkey_v3_scans": 0,
                        "nest_queries": 0,
                        "systemd": systemd_map,
                        "post_session_drop": post_session_drop,
                        "post_session_replacement": post_session_replacement,
                        "post_v3_drop": post_v3_drop,
                        "post_dm_drop": post_dm_drop,
                    }
                )
            )

            stub_psql = f"""#!{shutil.which('python3')}
import json, sys
from pathlib import Path

log = Path({str(calls_log)!r})
state_path = Path({str(state_file)!r})
import os
state = json.loads(state_path.read_text())
db = os.environ.get("PGDATABASE", "")
with log.open("a") as fh:
    fh.write(f"psql db={{db}} args={{sys.argv[1:]}}\\n")

args = sys.argv[1:]
if "-f" in args:
    if "pq0010_commit=1" in args:
        state["committed"] = True
        state_path.write_text(json.dumps(state))
    sys.exit(0)

sql = args[args.index("-c") + 1] if "-c" in args else ""
committed = state["committed"]
if db == "catbird_push_prod":
    if "encode(push_key_sha256" in sql:
        print("aa" * 32 + "\\tblue.catbird\\tapns")
    else:
        state["nest_queries"] += 1
        state_path.write_text(json.dumps(state))
        wm = 49 if (state["post_dm_drop"] and state["nest_queries"] > 1) else 50
        mls_keys = 0 if committed else 7
        for k, v in [
            ("_sqlx_migrations", 17),
            ("chat_mute_sync_generations", 0),
            ("chat_muted_convos", 3),
            ("chat_notified_watermarks", wm),
            ("chat_poll_state", 22),
            ("push_accounts", 225),
            ("push_accounts_unrevoked", 31),
            ("push_gateway_keys_mls", mls_keys),
            ("push_gateway_keys_non_mls", 0),
            ("user_devices_active", 165),
            ("user_devices_total", 229),
        ]:
            print(f"{{k}}\\t{{v}}")
elif db == "circle_appview":
    if "authority_did" in sql:
        print("at-space://did:plc:test/blue.catbird.circle/1\\tdid:plc:test\\tblue.catbird.circle")
    else:
        circles = 0 if committed else 3
        for k, v in [
            ("_sqlx_migrations", 15),
            ("circle_account_status", 5),
            ("circle_records", 0 if committed else 2),
            ("circles", circles),
            ("oauth_sessions", 3),
        ]:
            print(f"{{k}}\\t{{v}}")
elif db == "catbird_mls":
    if "conversation_spaces" in sql or "labyrinth.epoch_heads" in sql:
        pass
    else:
        for k, v in [
            ("_sqlx_migrations", 159 if committed else 158),
            ("budget_pending_bytes", 0),
            ("budget_retained_bytes", 0 if committed else 11220620),
            ("chat_conversations", 0 if committed else 6),
            ("chat_devices", 0 if committed else 58),
            ("chat_key_packages", 0 if committed else 2692),
            ("direct_request_receipt_keys", 1),
            ("labyrinth_epoch_heads", 0 if committed else 7),
            ("labyrinth_recovery_shares", 0),
            ("max_migration", "20261201000001" if committed else "20261125000001"),
            ("retention_floor", 0),
            ("service_auth_admissions", 810926),
        ]:
            print(f"{{k}}\\t{{v}}")
"""
            stub_pg_dump = f"""#!{shutil.which('python3')}
import os, sys
from pathlib import Path
with Path({str(calls_log)!r}).open("a") as fh:
    fh.write(f"pg_dump db={{os.environ.get('PGDATABASE')}} args={{sys.argv[1:]}}\\n")
sys.stdout.buffer.write(b"PGDMP-MOCK-ARCHIVE")
"""
            stub_pg_restore = f"""#!{shutil.which('python3')}
import sys
from pathlib import Path
data = sys.stdin.buffer.read()
with Path({str(calls_log)!r}).open("a") as fh:
    fh.write(f"pg_restore bytes={{len(data)}} args={{sys.argv[1:]}}\\n")
sys.exit(0 if data.startswith(b"PGDMP-") else 1)
"""
            stub_valkey = f"""#!{shutil.which('python3')}
import json, sys
from pathlib import Path
state_path = Path({str(state_file)!r})
state = json.loads(state_path.read_text())
with Path({str(calls_log)!r}).open("a") as fh:
    fh.write(f"valkey args={{sys.argv[1:]}}\\n")
cmd = sys.argv[7]
if cmd == "PING":
    print("PONG")
elif cmd == "DBSIZE":
    print("306")
elif cmd == "LASTSAVE":
    print("1796175000")
elif cmd == "BGSAVE":
    print("Background saving started")
elif cmd == "INFO":
    print("rdb_bgsave_in_progress:0\\nrdb_last_bgsave_status:ok\\nrdb_last_save_time:1796175005")
elif cmd == "SCAN":
    pat = sys.argv[10]
    if pat.endswith(":session:*"):
        state["valkey_scans"] += 1
        state_path.write_text(json.dumps(state))
        n = 49 if (state["post_session_drop"] and state["valkey_scans"] > 1) else 50
    elif pat.endswith(":session_index:*") or pat.endswith(":session_fp_index:*"):
        n = 50
    elif pat.endswith(":did_index:*"):
        n = 31
    elif pat.endswith(":upgrade_retired:*"):
        n = 66
    elif pat.endswith(":v3:ps:*"):
        state["valkey_v3_scans"] += 1
        state_path.write_text(json.dumps(state))
        n = 0 if (state["post_v3_drop"] and state["valkey_v3_scans"] > 1) else 10
    else:
        n = 21
    print("0")
    for i in range(n):
        replaced = (
            pat.endswith(":session:*") and state["post_session_replacement"]
            and state["valkey_scans"] > 1 and i == 0
        )
        print("replacement-session-key" if replaced else f"k{{i}}")
"""
            stub_systemctl = f"""#!{shutil.which('python3')}
import json, sys
from pathlib import Path
state = json.loads(Path({str(state_file)!r}).read_text())
unit = sys.argv[2]
st = state["systemd"].get(unit, "inactive")
print(st)
sys.exit(0 if st == "active" else 3)
"""
            for name, content in (
                ("psql", stub_psql),
                ("pg_dump", stub_pg_dump),
                ("pg_restore", stub_pg_restore),
                ("valkey-cli", stub_valkey),
                ("systemctl", stub_systemctl),
            ):
                p = stubs / name
                p.write_text(content)
                p.chmod(0o755)

            backup_dir = root / "backups"
            resolved_args = [str(backup_dir) if a == "{BACKUP_DIR}" else a for a in args]
            env = {
                "PATH": f"{stubs}{os.pathsep}/usr/bin{os.pathsep}/bin",
                "STUB_LOG": str(calls_log),
                "STUB_STATE": str(state_file),
            }
            url_args = [
                "--mls-db-url",
                f"postgresql://catbird:{SECRET}@127.0.0.1:15432/catbird_mls",
                "--circle-db-url",
                f"postgresql://catbird:{SECRET}@127.0.0.1:15432/circle_appview",
                "--nest-db-url",
                f"postgresql://catbird:{SECRET}@127.0.0.1:15432/catbird_push_prod",
            ]
            cp = subprocess.run(
                ["bash", str(self.runner_sh), *url_args, *resolved_args],
                env=env,
                text=True,
                capture_output=True,
                timeout=30,
            )
            receipt_exists = (backup_dir / "cutover-receipt.json").is_file()
            receipt_text = (backup_dir / "cutover-receipt.json").read_text() if receipt_exists else ""
            return cp, calls_log.read_text(), receipt_text

    def test_runner_defaults_to_dry_run_rollback_and_redacts_secrets(self):
        cp, calls, _ = self._run_cutover_with_stubs()
        self.assertEqual(cp.returncode, 0, cp.stdout + cp.stderr)
        out = json.loads(cp.stdout)
        self.assertEqual(out["mode"], "DRY_RUN_ROLLBACK")
        self.assertIn("pq0010_commit=0", calls)
        self.assertNotIn("pq0010_commit=1", calls)
        self.assertNotIn("pg_dump", calls)
        self.assertNotIn(SECRET, cp.stdout + cp.stderr + calls)

    def test_dry_run_detects_a_session_replaced_without_a_count_drop(self):
        cp, calls, _ = self._run_cutover_with_stubs(post_session_replacement=True)
        self.assertNotEqual(cp.returncode, 0)
        self.assertIn("CRITICAL VALKEY SESSION LOSS on session", cp.stderr)
        self.assertNotIn("pq0010_commit=1", calls)
        self.assertNotIn("replacement-session-key", cp.stdout + cp.stderr)

    def test_runner_refuses_execute_without_backup_dir_or_with_active_writers(self):
        cp_no_bak, calls_no_bak, _ = self._run_cutover_with_stubs("--execute-pq0010-cutover")
        self.assertNotEqual(cp_no_bak.returncode, 0)
        self.assertEqual(calls_no_bak, "")

        cp_active_mls, calls_active, _ = self._run_cutover_with_stubs(
            "--execute-pq0010-cutover",
            "--backup-dir",
            "{BACKUP_DIR}",
            systemd_map={
                "valkey-server.service": "active",
                "catbird-nest-prod.service": "active",
                "catbird-mls-server.service": "active",
                "catbird-circle-appview.service": "inactive",
            },
        )
        self.assertNotEqual(cp_active_mls.returncode, 0)
        self.assertNotIn("pq0010_commit=1", calls_active)

        cp_stopped_valkey, calls_valkey, _ = self._run_cutover_with_stubs(
            "--execute-pq0010-cutover",
            "--backup-dir",
            "{BACKUP_DIR}",
            systemd_map={
                "valkey-server.service": "inactive",
                "catbird-nest-prod.service": "active",
                "catbird-mls-server.service": "inactive",
                "catbird-circle-appview.service": "inactive",
            },
        )
        self.assertNotEqual(cp_stopped_valkey.returncode, 0)
        self.assertNotIn("pq0010_commit=1", calls_valkey)

    def test_runner_aborts_if_valkey_sessions_or_bluesky_dms_decrease(self):
        cp_sess, _, _ = self._run_cutover_with_stubs(
            "--execute-pq0010-cutover",
            "--backup-dir",
            "{BACKUP_DIR}",
            post_session_drop=True,
        )
        self.assertNotEqual(cp_sess.returncode, 0)
        self.assertIn("CRITICAL VALKEY SESSION LOSS", cp_sess.stderr)

        cp_v3, _, _ = self._run_cutover_with_stubs(
            "--execute-pq0010-cutover",
            "--backup-dir",
            "{BACKUP_DIR}",
            post_v3_drop=True,
        )
        self.assertNotEqual(cp_v3.returncode, 0)
        self.assertIn("CRITICAL VALKEY SESSION LOSS on v3_ps", cp_v3.stderr)

        cp_dm, _, _ = self._run_cutover_with_stubs(
            "--execute-pq0010-cutover",
            "--backup-dir",
            "{BACKUP_DIR}",
            post_dm_drop=True,
        )
        self.assertNotEqual(cp_dm.returncode, 0)
        self.assertIn("chat_notified_watermarks", cp_dm.stderr)

    def test_runner_executes_clean_cutover_with_backups_and_receipt(self):
        cp, calls, receipt_text = self._run_cutover_with_stubs(
            "--execute-pq0010-cutover",
            "--backup-dir",
            "{BACKUP_DIR}",
        )
        self.assertEqual(cp.returncode, 0, cp.stdout + cp.stderr)
        out = json.loads(cp.stdout)
        self.assertEqual(out["mode"], "EXECUTE_COMMIT")
        self.assertEqual(out["nest_post"]["push_gateway_keys_mls"], 0)
        self.assertEqual(out["valkey_post"]["session"], 50)
        self.assertIn("BGSAVE", calls)
        self.assertEqual(calls.count("pg_dump "), 4)
        self.assertEqual(calls.count("pg_restore "), 4)
        self.assertIn("04-assert-pq0010-post-cutover.sql", calls)
        self.assertTrue(receipt_text)
        self.assertNotIn(SECRET, cp.stdout + cp.stderr + calls + receipt_text)

    def test_purge_helper_matches_only_catbird_circle_and_labyrinth_spaces(self):
        import importlib.util
        import sys

        old_dwb = sys.dont_write_bytecode
        sys.dont_write_bytecode = True
        try:
            spec = importlib.util.spec_from_file_location("purge_test_pds_spaces", self.purge_py)
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
        finally:
            sys.dont_write_bytecode = old_dwb

        for target in (
            "at-space://did:plc:abc/blue.catbird.circle/3muzcqxsahsiq",
            "at:space/did:plc:abc/blue.catbird.circle/3muzcqxsahsiq",
            "at-space://did:plc:abc/blue.catbird.circle.encrypted/3muzcqxsahsiq",
            "at-space://did:plc:abc/blue.catbird.labyrinth.mailbox/self",
            "at:space/did:web:chat.catbird.blue/blue.catbird.labyrinth.conversation/conv-0",
        ):
            self.assertTrue(mod.is_target_catbird_space_uri(target), target)

        for non_target in (
            "",
            "at://did:plc:abc/app.bsky.feed.post/3k",
            "at:space/did:plc:abc/app.bulleted.space/self",
            "at-space://did:plc:abc/my.bulletin.board/self",
            "at-space://did:plc:abc/blue.catbird.other/self",
        ):
            self.assertFalse(mod.is_target_catbird_space_uri(non_target), non_target)

    def test_purge_helper_verifies_bearer_did_and_space_authority(self):
        import http.server
        import sys
        import threading
        import urllib.parse

        test_did = "did:plc:testuser000001"
        prod_did = "did:plc:produser999999"
        server_state = {
            "session_mode": "nest",
            "token_to_did": {
                "tok-test": test_did,
                "tok-prod": prod_did,
            },
            "spaces": [
                f"at-space://{test_did}/blue.catbird.circle/3ktestcircle",
                f"at-space://{test_did}/blue.catbird.labyrinth.mailbox/self",
                "at:space/did:web:chat.catbird.blue/blue.catbird.labyrinth.conversation/conv-1",
                f"at-space://{prod_did}/blue.catbird.circle/3kprodcircle",
                f"at-space://{prod_did}/blue.catbird.labyrinth.conversation/3kprodconv",
                f"at:space/{test_did}/app.bulleted.space/self",
            ],
            "records": [f"at://{test_did}/blue.catbird.labyrinth.mailboxKeys/self"],
            "requests": [],
        }

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, _fmt, *_args):
                return

            def _auth_did(self):
                hdr = self.headers.get("Authorization", "")
                if not hdr.startswith("Bearer "):
                    return None
                return server_state["token_to_did"].get(hdr[len("Bearer ") :])

            def _send(self, code, obj):
                raw = json.dumps(obj).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self):
                parsed = urllib.parse.urlparse(self.path)
                server_state["requests"].append(("GET", parsed.path))
                if parsed.path == "/auth/session":
                    if server_state["session_mode"] == "pds":
                        return self._send(404, {"error": "NotFound"})
                    did = self._auth_did()
                    return self._send(200, {"did": did}) if did else self._send(401, {"error": "Unauthorized"})
                if parsed.path == "/xrpc/com.atproto.server.getSession":
                    did = self._auth_did()
                    return self._send(200, {"did": did}) if did else self._send(401, {"error": "Unauthorized"})
                if parsed.path == "/xrpc/com.atproto.space.listSpaces":
                    if not self._auth_did():
                        return self._send(401, {"error": "Unauthorized"})
                    return self._send(200, {"spaces": [
                        {"space": u, "repoRev": "3lw6wr2k7xk2l", **(
                            {"spaceRev": "3lw6wr2k7xk2l"}
                            if "did:web:chat.catbird.blue" not in u else {}
                        )}
                        for u in server_state["spaces"]
                    ]})
                if parsed.path == "/xrpc/com.atproto.repo.listRecords":
                    return self._send(200, {"records": [{"uri": u} for u in server_state["records"]]})
                return self._send(404, {"error": "NotFound"})

        httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        port = httpd.server_address[1]
        thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        thread.start()
        try:
            base_test_env = {
                **os.environ,
                "PYTHONDONTWRITEBYTECODE": "1",
                "NO_PROXY": "127.0.0.1,localhost",
                "no_proxy": "127.0.0.1,localhost",
            }
            # A mismatched bearer must fail before the helper lists any Spaces.
            env_mismatch = {**base_test_env, "TEST_BEARER": "tok-prod"}
            cp_bad = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(self.purge_py),
                    "--dry-run",
                    "--allow-did",
                    test_did,
                    "--did",
                    test_did,
                    "--nest-url",
                    f"http://127.0.0.1:{port}",
                    "--session-bearer-env",
                    "TEST_BEARER",
                ],
                env=env_mismatch,
                text=True,
                capture_output=True,
                timeout=15,
            )
            self.assertNotEqual(cp_bad.returncode, 0)
            self.assertIn("does not match --did", cp_bad.stderr)
            self.assertEqual(server_state["requests"], [("GET", "/auth/session")])

            # 2. Authority guard with a nest session: targets only the authenticated account's
            #    authority views and mailbox keys. (The password-session path is covered by
            #    PurgeHelperSessionRoutingTests.)
            server_state["requests"].clear()
            server_state["session_mode"] = "nest"
            env_ok = {**base_test_env, "TEST_BEARER": "tok-test"}
            cp_ok = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(self.purge_py),
                    "--dry-run",
                    "--allow-did",
                    test_did,
                    "--did",
                    test_did,
                    "--nest-url",
                    f"http://127.0.0.1:{port}",
                    "--session-bearer-env",
                    "TEST_BEARER",
                ],
                env=env_ok,
                text=True,
                capture_output=True,
                timeout=15,
            )
            self.assertEqual(cp_ok.returncode, 0, cp_ok.stdout + cp_ok.stderr)
            res = json.loads(cp_ok.stdout)["xrpc_result"]
            self.assertEqual(res["verified_bearer_did"], test_did)
            self.assertEqual(
                res["target_spaces_found"],
                sorted(
                    [
                        f"at-space://{test_did}/blue.catbird.circle/3ktestcircle",
                        f"at-space://{test_did}/blue.catbird.labyrinth.mailbox/self",
                    ]
                ),
            )
            self.assertEqual(
                res["skipped_unowned_catbird_spaces"],
                sorted([
                    f"at-space://{prod_did}/blue.catbird.circle/3kprodcircle",
                    f"at-space://{prod_did}/blue.catbird.labyrinth.conversation/3kprodconv",
                    "at:space/did:web:chat.catbird.blue/blue.catbird.labyrinth.conversation/conv-1",
                ]),
            )
            self.assertEqual(
                res["ignored_non_catbird_spaces"],
                [f"at:space/{test_did}/app.bulleted.space/self"],
            )
            self.assertEqual(res["mailbox_keys_rkeys_found"], ["self"])
            self.assertEqual(res["deleted_spaces"], [])
            self.assertEqual(res["deleted_mailbox_keys_rkeys"], [])
            self.assertTrue(all(method == "GET" for method, *_ in server_state["requests"]))
        finally:
            httpd.shutdown()
            httpd.server_close()


    def test_pg_url_parsing_preserves_tls_options_and_enforces_remote_tls(self):
        import importlib.util
        import sys
        from unittest import mock

        runner_py = REPO / "scripts" / "pq0010-cutover" / "run_pq0010_cutover.py"
        old_dwb = sys.dont_write_bytecode
        sys.dont_write_bytecode = True
        try:
            spec = importlib.util.spec_from_file_location("run_pq0010_cutover", runner_py)
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
        finally:
            sys.dont_write_bytecode = old_dwb

        # 1. Explicit URL TLS + channel_binding parameters reach both psql and pg_dump subprocesses
        #    and override weaker inherited environment variables, while display redacts secrets/query.
        remote_url = (
            f"postgresql://cutover_role:{SECRET}@pg.internal.catbird.blue:5432/catbird_mls"
            "?sslmode=verify-full&sslrootcert=/etc/ssl/pg+ca.pem"
            "&sslcert=/etc/ssl/client%2Bcert.crt&sslkey=/etc/ssl/client.key"
            "&channel_binding=require"
        )
        with tempfile.TemporaryDirectory(prefix="pq0010-tls-") as tmp:
            root = Path(tmp)
            stubs = root / "stubs"
            stubs.mkdir()
            env_log = root / "env.jsonl"
            for tool, out in (("psql", b"ok\t1\n"), ("pg_dump", b"PGDMP-TLS"), ("pg_restore", b"")):
                script = stubs / tool
                script.write_text(
                    f"#!{shutil.which('python3')}\n"
                    "import json, os, sys\n"
                    "from pathlib import Path\n"
                    "if sys.argv[0].endswith('pg_restore'):\n"
                    "    data = sys.stdin.buffer.read()\n"
                    "    sys.exit(0 if data.startswith(b'PGDMP-') else 1)\n"
                    f"with Path({str(env_log)!r}).open('a') as fh:\n"
                    "    fh.write(json.dumps({\n"
                    "        'tool': Path(sys.argv[0]).name,\n"
                    "        'PGHOST': os.environ.get('PGHOST'),\n"
                    "        'PGSSLMODE': os.environ.get('PGSSLMODE'),\n"
                    "        'PGSSLROOTCERT': os.environ.get('PGSSLROOTCERT'),\n"
                    "        'PGSSLCERT': os.environ.get('PGSSLCERT'),\n"
                    "        'PGSSLKEY': os.environ.get('PGSSLKEY'),\n"
                    "        'PGDATABASE': os.environ.get('PGDATABASE'),\n"
                    "        'PGGSSENCMODE': os.environ.get('PGGSSENCMODE'),\n"
                    "        'PGCHANNELBINDING': os.environ.get('PGCHANNELBINDING'),\n"
                    "    }) + '\\n')\n"
                    f"sys.stdout.buffer.write({out!r})\n"
                )
                script.chmod(0o755)

            sql_file = root / "probe.sql"
            sql_file.write_text("SELECT 1;\n")
            dump_file = root / "dump.fc"
            test_path = f"{stubs}{os.pathsep}{os.environ.get('PATH', '/usr/bin:/bin')}"
            with mock.patch.dict(
                os.environ,
                {
                    "PATH": test_path,
                    "PGSSLMODE": "prefer",
                    "PGSSLROOTCERT": "/tmp/stale-ca.pem",
                },
                clear=True,
            ):
                target = mod.PgTarget("mls", "catbird_mls", remote_url)
                self.assertEqual(target.display, "postgresql://pg.internal.catbird.blue:5432/catbird_mls")
                self.assertNotIn(SECRET, target.display)
                self.assertEqual(target.query_tsv("SELECT 'ok', 1"), [["ok", "1"]])
                target.run_sql_file(sql_file, {"pq0010_commit": "0"})
                target.pg_dump_custom(dump_file)

            records = [json.loads(line) for line in env_log.read_text().splitlines()]
            self.assertEqual([r["tool"] for r in records], ["psql", "psql", "pg_dump"])
            for rec in records:
                self.assertEqual(rec["PGHOST"], "pg.internal.catbird.blue")
                self.assertEqual(rec["PGSSLMODE"], "verify-full")
                self.assertEqual(rec["PGSSLROOTCERT"], "/etc/ssl/pg+ca.pem")
                self.assertEqual(rec["PGSSLCERT"], "/etc/ssl/client+cert.crt")
                self.assertEqual(rec["PGSSLKEY"], "/etc/ssl/client.key")
                self.assertEqual(rec["PGDATABASE"], "catbird_mls")
                self.assertEqual(rec["PGGSSENCMODE"], "disable")
                self.assertEqual(rec["PGCHANNELBINDING"], "require")

        # 2. Inherited PGSSL* settings are preserved when absent from the URL, and bare remote URLs
        #    default to verify-full rather than libpq's insecure prefer.
        bare_remote = f"postgresql://cutover_role:{SECRET}@pg.internal.catbird.blue:5432/catbird_mls"
        with mock.patch.dict(
            os.environ,
            {"PGSSLMODE": "verify-ca", "PGSSLROOTCERT": "/etc/ssl/env-ca.pem"},
            clear=True,
        ):
            env_inherited = mod.PgTarget("mls", "catbird_mls", bare_remote)._base_env()
            self.assertEqual(env_inherited["PGSSLMODE"], "verify-ca")
            self.assertEqual(env_inherited["PGSSLROOTCERT"], "/etc/ssl/env-ca.pem")

        with mock.patch.dict(os.environ, {}, clear=True):
            env_default = mod.PgTarget("mls", "catbird_mls", bare_remote)._base_env()
            self.assertEqual(env_default["PGSSLMODE"], "verify-full")

        # 3. Plaintext/downgraded remote sslmode, inherited PGSSLMODE=prefer on remote hosts,
        #    unknown query parameters, and duplicate query parameters fail closed.
        for bad_url in (
            f"{bare_remote}?sslmode=prefer",
            f"{bare_remote}?sslmode=allow",
            f"{bare_remote}?sslmode=disable",
            f"{bare_remote}?sslmode=bogus",
            f"{bare_remote}?unknown_tls_flag=1",
            f"{bare_remote}?sslpassword={SECRET}",
            f"{bare_remote}?service=staging",
            f"{bare_remote}?sslmode=verify-full&sslmode=require",
            f"{bare_remote}?sslrootcert=",
            f"{bare_remote}?sslrootcert=/etc/ssl/pg%bad-path.pem",
            f"{bare_remote}#frag",
        ):
            with self.subTest(bad_url=bad_url):
                with self.assertRaises(mod.CutoverError):
                    mod.parse_pg_url_env(bad_url)

        with mock.patch.dict(os.environ, {"PGSSLMODE": "prefer"}, clear=True):
            with self.assertRaises(mod.CutoverError):
                mod.PgTarget("mls", "catbird_mls", bare_remote)._base_env()

        with mock.patch.dict(os.environ, {"PGGSSENCMODE": "prefer"}, clear=True):
            with self.assertRaises(mod.CutoverError):
                mod.PgTarget("mls", "catbird_mls", bare_remote)._base_env()

        with mock.patch.dict(os.environ, {}, clear=True):
            explicit_address = "postgresql://localhost/catbird_mls?hostaddr=192.0.2.10"
            self.assertEqual(mod.PgTarget("mls", "catbird_mls", explicit_address)._base_env()["PGSSLMODE"], "verify-full")


PURGE_TEST_DID = "did:plc:testuser000001"
PURGE_PROD_DID = "did:plc:produser999999"
PURGE_CIRCLE = "blue.catbird.circle"
PURGE_MAILBOX = "blue.catbird.labyrinth.mailbox"
PURGE_CONVERSATION = "blue.catbird.labyrinth.conversation"


class _SwanAndNestMock:
    """In-process stand-ins for nest and a Swan PDS, modelled on their authorization code.

    nest (`role="nest"`):
      * `/auth/session` answers for a nest session bearer (nest `handlers/atproto.rs::get_session`).
      * `com.atproto.space.*` is forwarded with the session's OAuth grant, so Swan's listing fence
        applies: a listing is allowed only when a granted space type covers `spaceType` and its
        authority covers `spaceDid`; an absent filter is `*`, which only a `*` grant covers
        (Swan `ScopePermissions.allowsSpaceListing`). Refusal is `401 Unauthorized`.
      * `deleteSpace` needs `manage=delete` on the type and the session DID as authority.
      * `deleteRecord` on `blue.catbird.labyrinth.mailboxKeys` is `403 Forbidden`
        (nest `validate_create_only_repo_mutation`).
    Swan PDS (`role="pds"`), password session bearer:
      * no `/auth/session` route (404); `com.atproto.server.getSession` answers.
      * `listSpaces` refuses a password session with `401 Unauthorized` (hardened, no open interop).
      * `deleteSpace` maps a legacy session to `400 SpaceNotFound` (`requireLifecycleAuthority`).
      * `deleteRecord` on mailboxKeys succeeds.
    Both: `com.atproto.simplespace.*` is `404 permissioned_endpoint_unavailable`.
    """

    def __init__(self, role, *, page_size=None):
        import http.server
        import threading
        import urllib.parse

        self.role = role
        self.page_size = page_size
        self.requests = []
        # space uri -> authority DID; only the authority sees spaceRev.
        self.spaces = {
            f"at-space://{PURGE_TEST_DID}/{PURGE_CIRCLE}/3ktestcircle": PURGE_TEST_DID,
            f"at-space://{PURGE_TEST_DID}/{PURGE_CIRCLE}/3ktestcircle2": PURGE_TEST_DID,
            f"at-space://{PURGE_TEST_DID}/{PURGE_MAILBOX}/self": PURGE_TEST_DID,
            f"at-space://{PURGE_PROD_DID}/{PURGE_CIRCLE}/3kprodcircle": PURGE_PROD_DID,
            f"at:space/did:web:chat.catbird.blue/{PURGE_CONVERSATION}/conv-1": "did:web:chat.catbird.blue",
            f"at:space/{PURGE_TEST_DID}/app.bulleted.space/self": PURGE_TEST_DID,
        }
        # Spaces the test account can see but does not own (member views).
        self.member_views = {
            f"at-space://{PURGE_PROD_DID}/{PURGE_CIRCLE}/3kprodcircle",
            f"at:space/did:web:chat.catbird.blue/{PURGE_CONVERSATION}/conv-1",
        }
        self.records = {
            PURGE_TEST_DID: ["000000000001", "self"],
            PURGE_PROD_DID: ["self"],
        }
        # token -> (did, {space_type: (authority_grant, can_manage_delete)})
        full = {
            PURGE_CIRCLE: ("*", True),
            "blue.catbird.circle.encrypted": ("*", True),
            PURGE_MAILBOX: ("self", True),
            PURGE_CONVERSATION: ("*", False),
        }
        no_circle = {k: v for k, v in full.items() if not k.startswith(PURGE_CIRCLE)}
        self.nest_sessions = {
            "nest-test": (PURGE_TEST_DID, full),
            "nest-test-nocircle": (PURGE_TEST_DID, no_circle),
            "nest-prod": (PURGE_PROD_DID, full),
        }
        self.password_sessions = {"pw-test": PURGE_TEST_DID, "pw-prod": PURGE_PROD_DID}

        mock = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, _fmt, *_args):
                return

            def _bearer(self):
                hdr = self.headers.get("Authorization", "")
                return hdr[len("Bearer ") :] if hdr.startswith("Bearer ") else None

            def _send(self, code, obj):
                raw = json.dumps(obj).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def _record(self, method):
                parsed = urllib.parse.urlparse(self.path)
                query = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
                body = None
                if method == "POST":
                    length = int(self.headers.get("Content-Length") or 0)
                    body = json.loads(self.rfile.read(length) or b"{}")
                mock.requests.append((method, parsed.path, query, body))
                return parsed.path, query, body

            def do_GET(self):
                path, query, _ = self._record("GET")
                return mock._get(self, path, query)

            def do_POST(self):
                path, _, body = self._record("POST")
                return mock._post(self, path, body)

        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.httpd.server_address[1]}"
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()

    # -- routing -----------------------------------------------------------------------------

    def _nest_session(self, handler):
        return self.nest_sessions.get(handler._bearer() or "") if self.role == "nest" else None

    def _password_did(self, handler):
        return self.password_sessions.get(handler._bearer() or "") if self.role == "pds" else None

    def _get(self, h, path, query):
        if path.startswith("/xrpc/com.atproto.simplespace."):
            return h._send(404, {"error": "permissioned_endpoint_unavailable"})
        if path == "/auth/session":
            if self.role != "nest":
                return h._send(404, {"error": "NotFound"})
            session = self._nest_session(h)
            if not session:
                return h._send(401, {"error": "AuthenticationRequired"})
            return h._send(200, {"did": session[0], "granted_scopes": sorted(session[1])})
        if path == "/xrpc/com.atproto.server.getSession":
            did = self._password_did(h)
            return h._send(200, {"did": did}) if did else h._send(401, {"error": "AuthenticationRequired"})
        if path == "/xrpc/com.atproto.space.listSpaces":
            return self._list_spaces(h, query)
        if path == "/xrpc/com.atproto.repo.listRecords":
            repo = query.get("repo", [""])[0]
            collection = query.get("collection", [""])[0]
            rkeys = self.records.get(repo, []) if collection == "blue.catbird.labyrinth.mailboxKeys" else []
            return h._send(200, {"records": [{"uri": f"at://{repo}/{collection}/{r}"} for r in rkeys]})
        return h._send(404, {"error": "NotFound"})

    def _list_spaces(self, h, query):
        session = self._nest_session(h)
        if session is None:
            # A password session (or no session) never reaches an account OAuth grant.
            return h._send(401, {"error": "Unauthorized"})
        did, grants = session
        space_type = query.get("spaceType", ["*"])[0]
        authority = query.get("spaceDid", ["*"])[0]
        grant = grants.get(space_type)
        if grant is None:
            return h._send(401, {"error": "Unauthorized"})
        grant_authority = did if grant[0] == "self" else grant[0]
        if not (grant_authority == "*" or (authority != "*" and grant_authority == authority)):
            return h._send(401, {"error": "Unauthorized"})
        rows = []
        for uri in sorted(self.spaces):
            auth = self.spaces[uri]
            parts = uri.replace("at-space://", "").replace("at:space/", "").split("/")
            if parts[1] != space_type or (authority != "*" and auth != authority):
                continue
            if auth != did and uri not in self.member_views:
                continue
            row = {"space": uri, "repoRev": "3lw6wr2k7xk2l"}
            if auth == did:
                row["spaceRev"] = "3lw6wr2k7xk2l"
            rows.append(row)
        cursor = query.get("cursor", [None])[0]
        if cursor is not None:
            rows = [r for r in rows if r["space"] > cursor]
        out = {"spaces": rows}
        if self.page_size and len(rows) > self.page_size:
            out = {"spaces": rows[: self.page_size], "cursor": rows[self.page_size - 1]["space"]}
        return h._send(200, out)

    def _post(self, h, path, body):
        if path.startswith("/xrpc/com.atproto.simplespace."):
            return h._send(404, {"error": "permissioned_endpoint_unavailable"})
        if path == "/xrpc/com.atproto.space.deleteSpace":
            session = self._nest_session(h)
            uri = (body or {}).get("space", "")
            if session is None or self.spaces.get(uri) != session[0]:
                return h._send(400, {"error": "SpaceNotFound"})
            space_type = uri.replace("at-space://", "").replace("at:space/", "").split("/")[1]
            grant = session[1].get(space_type)
            if not grant or not grant[1]:
                return h._send(400, {"error": "NotAuthorized"})
            del self.spaces[uri]
            return h._send(200, {})
        if path == "/xrpc/com.atproto.repo.deleteRecord":
            if (body or {}).get("collection") == "blue.catbird.labyrinth.mailboxKeys" and self.role == "nest":
                return h._send(403, {"error": "Forbidden"})
            did = self._password_did(h)
            if did is None or body.get("repo") != did:
                return h._send(401, {"error": "AuthenticationRequired"})
            rkeys = self.records.get(did, [])
            if body.get("rkey") in rkeys:
                rkeys.remove(body["rkey"])
            return h._send(200, {})
        return h._send(404, {"error": "NotFound"})


class PurgeHelperSessionRoutingTests(unittest.TestCase):
    """The purge helper against mocks of nest and a Swan PDS. No network or real deletion."""

    purge_py = REPO / "scripts" / "pq0010-cutover" / "purge_test_pds_spaces.py"

    def setUp(self):
        self.mocks = []

    def tearDown(self):
        for mock in self.mocks:
            mock.close()

    def _mock(self, role, **kwargs):
        mock = _SwanAndNestMock(role, **kwargs)
        self.mocks.append(mock)
        return mock

    def _run(self, mock, token, *args, allow=(PURGE_TEST_DID,), did=PURGE_TEST_DID):
        import sys

        env = {
            **os.environ,
            "PYTHONDONTWRITEBYTECODE": "1",
            "NO_PROXY": "127.0.0.1,localhost",
            "no_proxy": "127.0.0.1,localhost",
        }
        cmd = [sys.executable, "-B", str(self.purge_py)]
        for d in allow:
            cmd += ["--allow-did", d]
        cmd += ["--did", did, "--nest-url", mock.url]
        if token is not None:
            env["PURGE_TEST_BEARER"] = token
            cmd += ["--session-bearer-env", "PURGE_TEST_BEARER"]
        cmd += list(args)
        return subprocess.run(cmd, env=env, text=True, capture_output=True, timeout=30)

    def _writes(self, mock):
        return [(m, p, b) for m, p, _q, b in mock.requests if m != "GET"]

    def _list_queries(self, mock):
        return [q for _m, p, q, _b in mock.requests if p == "/xrpc/com.atproto.space.listSpaces"]

    def _assert_every_listing_is_filtered_to_self(self, mock, expected_types):
        queries = self._list_queries(mock)
        self.assertTrue(queries)
        for q in queries:
            self.assertEqual(q.get("spaceDid"), [PURGE_TEST_DID], q)
            self.assertEqual(len(q.get("spaceType", [])), 1, q)
            self.assertIn(q["spaceType"][0], expected_types)
        self.assertEqual({q["spaceType"][0] for q in queries}, set(expected_types))

    def test_nest_session_dry_run_lists_each_type_for_its_own_did_and_writes_nothing(self):
        nest = self._mock("nest")
        cp = self._run(nest, "nest-test", "--dry-run", "--targets", "spaces")
        self.assertEqual(cp.returncode, 0, cp.stdout + cp.stderr)
        res = json.loads(cp.stdout)["xrpc_result"]
        self.assertEqual(res["session_kind"], "nest")
        self.assertEqual(
            res["target_spaces_found"],
            sorted([
                f"at-space://{PURGE_TEST_DID}/{PURGE_CIRCLE}/3ktestcircle",
                f"at-space://{PURGE_TEST_DID}/{PURGE_CIRCLE}/3ktestcircle2",
                f"at-space://{PURGE_TEST_DID}/{PURGE_MAILBOX}/self",
            ]),
        )
        self.assertEqual(res["mailbox_keys_rkeys_found"], [])
        self.assertEqual(self._writes(nest), [])
        self._assert_every_listing_is_filtered_to_self(
            nest,
            (PURGE_CIRCLE, "blue.catbird.circle.encrypted", PURGE_MAILBOX),
        )

    def test_conversation_spaces_are_skipped_by_default_and_mailbox_is_still_purged(self):
        nest = self._mock("nest")
        own_conv = f"at-space://{PURGE_TEST_DID}/{PURGE_CONVERSATION}/own-conv"
        nest.spaces[own_conv] = PURGE_TEST_DID
        cp = self._run(nest, "nest-test", "--execute", "--targets", "spaces")
        self.assertEqual(cp.returncode, 0, cp.stdout + cp.stderr)
        res = json.loads(cp.stdout)["xrpc_result"]
        self.assertNotIn(PURGE_CONVERSATION, res["space_types_listed"])
        self.assertIn(f"at-space://{PURGE_TEST_DID}/{PURGE_MAILBOX}/self", res["deleted_spaces"])
        self.assertNotIn(own_conv, res["deleted_spaces"])
        self.assertIn(own_conv, nest.spaces)
        self.assertNotIn(f"at-space://{PURGE_TEST_DID}/{PURGE_MAILBOX}/self", nest.spaces)
        self.assertTrue(all(q["spaceType"][0] != PURGE_CONVERSATION for q in self._list_queries(nest)))

    def test_include_conversation_spaces_flag_lists_them(self):
        nest = self._mock("nest")
        own_conv = f"at-space://{PURGE_TEST_DID}/{PURGE_CONVERSATION}/own-conv"
        nest.spaces[own_conv] = PURGE_TEST_DID
        cp = self._run(nest, "nest-test", "--dry-run", "--targets", "spaces", "--include-conversation-spaces")
        self.assertEqual(cp.returncode, 0, cp.stdout + cp.stderr)
        res = json.loads(cp.stdout)["xrpc_result"]
        self.assertIn(PURGE_CONVERSATION, res["space_types_listed"])
        self.assertIn(own_conv, res["target_spaces_found"])
        self.assertEqual(self._writes(nest), [])
        # Explicit --space-type for conversation Spaces needs the flag too.
        cp = self._run(nest, "nest-test", "--dry-run", "--targets", "spaces", "--space-type", PURGE_CONVERSATION)
        self.assertNotEqual(cp.returncode, 0)
        self.assertIn("--include-conversation-spaces", cp.stderr)

    def test_unfiltered_listing_is_what_swan_refuses(self):
        # Guards the mock itself: the pre-fix helper's unfiltered listing is denied.
        import urllib.request

        nest = self._mock("nest")
        req = urllib.request.Request(
            f"{nest.url}/xrpc/com.atproto.space.listSpaces",
            headers={"Authorization": "Bearer nest-test"},
        )
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            opener.open(req, timeout=10)
        self.assertEqual(ctx.exception.code, 401)

    def test_nest_session_execute_deletes_only_own_spaces_via_space_delete_space(self):
        nest = self._mock("nest", page_size=1)
        cp = self._run(nest, "nest-test", "--execute", "--targets", "spaces")
        self.assertEqual(cp.returncode, 0, cp.stdout + cp.stderr)
        res = json.loads(cp.stdout)["xrpc_result"]
        own = sorted([
            f"at-space://{PURGE_TEST_DID}/{PURGE_CIRCLE}/3ktestcircle",
            f"at-space://{PURGE_TEST_DID}/{PURGE_CIRCLE}/3ktestcircle2",
            f"at-space://{PURGE_TEST_DID}/{PURGE_MAILBOX}/self",
        ])
        self.assertEqual(res["deleted_spaces"], own)
        self.assertEqual(res["deleted_mailbox_keys_rkeys"], [])
        writes = self._writes(nest)
        self.assertEqual(sorted(b["space"] for _m, _p, b in writes), own)
        self.assertTrue(all(p == "/xrpc/com.atproto.space.deleteSpace" for _m, p, _b in writes))
        # Everything not owned by the test account survives, as do its mailboxKeys records.
        self.assertIn(f"at-space://{PURGE_PROD_DID}/{PURGE_CIRCLE}/3kprodcircle", nest.spaces)
        self.assertIn(f"at:space/{PURGE_TEST_DID}/app.bulleted.space/self", nest.spaces)
        self.assertEqual(nest.records[PURGE_TEST_DID], ["000000000001", "self"])
        # Pagination kept the filters on every page (Swan rejects a cursor outside them).
        paged = [q for q in self._list_queries(nest) if "cursor" in q]
        self.assertTrue(paged)
        for q in paged:
            self.assertEqual(q["spaceDid"], [PURGE_TEST_DID])
            self.assertTrue(q["cursor"][0].split("/")[-2] == q["spaceType"][0] or q["cursor"][0].endswith(q["spaceType"][0]))

    def test_nest_session_without_a_types_scope_fails_before_writes_unless_narrowed(self):
        nest = self._mock("nest")
        cp = self._run(nest, "nest-test-nocircle", "--execute", "--targets", "spaces")
        self.assertNotEqual(cp.returncode, 0)
        self.assertIn("spaceType=blue.catbird.circle", cp.stderr)
        self.assertIn("--space-type", cp.stderr)
        self.assertEqual(self._writes(nest), [])

        nest.requests.clear()
        cp = self._run(
            nest,
            "nest-test-nocircle",
            "--execute",
            "--targets",
            "spaces",
            "--space-type",
            PURGE_MAILBOX,
        )
        self.assertEqual(cp.returncode, 0, cp.stdout + cp.stderr)
        res = json.loads(cp.stdout)["xrpc_result"]
        self.assertEqual(res["deleted_spaces"], [f"at-space://{PURGE_TEST_DID}/{PURGE_MAILBOX}/self"])
        self._assert_every_listing_is_filtered_to_self(nest, (PURGE_MAILBOX,))
        self.assertIn(f"at-space://{PURGE_TEST_DID}/{PURGE_CIRCLE}/3ktestcircle", nest.spaces)

    def test_password_session_at_the_pds_deletes_mailbox_keys_without_listing_spaces(self):
        pds = self._mock("pds")
        cp = self._run(pds, "pw-test", "--dry-run", "--targets", "mailbox-keys")
        self.assertEqual(cp.returncode, 0, cp.stdout + cp.stderr)
        res = json.loads(cp.stdout)["xrpc_result"]
        self.assertEqual(res["session_kind"], "pds-password")
        self.assertEqual(res["mailbox_keys_rkeys_found"], ["000000000001", "self"])
        self.assertEqual(self._writes(pds), [])

        pds.requests.clear()
        cp = self._run(pds, "pw-test", "--execute", "--targets", "mailbox-keys")
        self.assertEqual(cp.returncode, 0, cp.stdout + cp.stderr)
        res = json.loads(cp.stdout)["xrpc_result"]
        self.assertEqual(res["deleted_mailbox_keys_rkeys"], ["000000000001", "self"])
        self.assertEqual(res["deleted_spaces"], [])
        self.assertEqual(self._list_queries(pds), [])
        writes = self._writes(pds)
        self.assertEqual(
            [(p, b["repo"], b["collection"], b["rkey"]) for _m, p, b in writes],
            [
                ("/xrpc/com.atproto.repo.deleteRecord", PURGE_TEST_DID, "blue.catbird.labyrinth.mailboxKeys", "000000000001"),
                ("/xrpc/com.atproto.repo.deleteRecord", PURGE_TEST_DID, "blue.catbird.labyrinth.mailboxKeys", "self"),
            ],
        )
        self.assertEqual(pds.records[PURGE_TEST_DID], [])
        self.assertEqual(pds.records[PURGE_PROD_DID], ["self"])
        self.assertEqual(len(pds.spaces), 6)

    def test_refuses_combinations_the_services_reject_before_any_write(self):
        nest = self._mock("nest")
        pds = self._mock("pds")

        # No --targets with --execute: argparse refuses before any request.
        cp = self._run(nest, "nest-test", "--execute")
        self.assertEqual(cp.returncode, 2)
        self.assertIn("--targets", cp.stderr)
        cp = self._run(nest, "nest-test", "--execute", "--targets", "both")
        self.assertEqual(cp.returncode, 2)
        self.assertEqual(nest.requests, [])

        # Spaces with a password session at the PDS: only the identity check runs.
        cp = self._run(pds, "pw-test", "--execute", "--targets", "spaces")
        self.assertNotEqual(cp.returncode, 0)
        self.assertIn("nest session", cp.stderr)
        self.assertEqual(
            [p for _m, p, _q, _b in pds.requests],
            ["/auth/session", "/xrpc/com.atproto.server.getSession"],
        )

        # mailboxKeys with a nest session: nest would answer 403, so stop before writing.
        nest.requests.clear()
        cp = self._run(nest, "nest-test", "--execute", "--targets", "mailbox-keys")
        self.assertNotEqual(cp.returncode, 0)
        self.assertIn("nest refuses deleteRecord", cp.stderr)
        self.assertEqual([p for _m, p, _q, _b in nest.requests], ["/auth/session"])

        # Spaces need a bearer at all.
        cp = self._run(nest, None, "--dry-run", "--targets", "spaces")
        self.assertEqual(cp.returncode, 2)

        # A bearer for another account still fails the identity check first.
        nest.requests.clear()
        cp = self._run(nest, "nest-prod", "--execute", "--targets", "spaces")
        self.assertNotEqual(cp.returncode, 0)
        self.assertIn("does not match --did", cp.stderr)
        self.assertEqual([p for _m, p, _q, _b in nest.requests], ["/auth/session"])

        # Not one write reached either mock, and simplespace was never called.
        for mock in (nest, pds):
            self.assertEqual(self._writes(mock), [])
            self.assertFalse(any("simplespace" in p for _m, p, _q, _b in mock.requests))
        self.assertEqual(len(nest.spaces), 6)
        self.assertEqual(pds.records[PURGE_TEST_DID], ["000000000001", "self"])

    def test_dry_run_with_a_password_session_reports_the_space_denial_read_only(self):
        pds = self._mock("pds")
        cp = self._run(pds, "pw-test", "--dry-run")
        self.assertNotEqual(cp.returncode, 0)
        self.assertIn("HTTP 401", cp.stderr)
        self.assertIn("--targets mailbox-keys", cp.stderr)
        self.assertTrue(all(m == "GET" for m, _p, _q, _b in pds.requests))


class WorkflowRolloutSafetyTests(unittest.TestCase):
    workflows_dir = REPO / ".github" / "workflows"
    workflow_text = WORKFLOW.read_text()

    @staticmethod
    def _extract_top_level_block(text, key):
        match = re.search(rf"^{re.escape(key)}:\s*$", text, re.M)
        if not match:
            return ""
        start = match.end()
        next_top = re.search(r"^\S", text[start:], re.M)
        end = start + next_top.start() if next_top else len(text)
        return text[start:end]

    def test_legacy_conflicting_server_scripts_are_removed_and_rollout_preserved(self):
        for name in ("deploy-update.sh", "deploy.sh", "redeploy.sh", "rebuild.sh"):
            self.assertFalse((SERVER / name).exists(), f"legacy script server/{name} must be removed")
        self.assertTrue((REPO / "deploy.sh").is_file(), "canonical root deploy.sh must be preserved")
        makefile = (SERVER / "Makefile").read_text()
        self.assertRegex(makefile, r"(?m)^deploy:\n\t\.\./deploy\.sh$")

    def test_mls_deploy_workflow_limits_main_pushes_to_validation_and_image_build(self):
        on_block = self._extract_top_level_block(self.workflow_text, "on")
        self.assertRegex(on_block, r"(?m)^  push:$")
        self.assertNotRegex(on_block, r"(?m)^    tags:")

        jobs_block = self._extract_top_level_block(self.workflow_text, "jobs")
        job_names = set(re.findall(r"^  ([a-zA-Z0-9_-]+):\s*$", jobs_block, re.M))
        self.assertEqual(
            job_names,
            {
                "changes",
                "test-run",
                "test",
                "db-integration-tests-run",
                "db-integration-tests",
                "build",
                "security-scan-pr",
                "security-scan",
            },
        )
        for match in re.finditer(r"^\s*-?\s*uses:\s*(\S+)", self.workflow_text, re.M):
            self.assertRegex(match.group(1), r"@[0-9a-f]{40}$", match.group(1))

    def test_ordinary_push_workflows_never_deploy_or_publish_release_assets(self):
        push_workflows = []
        for wf in sorted(self.workflows_dir.glob("*.yml")):
            text = wf.read_text()
            on_block = self._extract_top_level_block(text, "on")
            if not re.search(r"(?m)^  push:", on_block):
                continue
            push_workflows.append(wf.name)
            self.assertNotRegex(
                on_block,
                r"(?m)^    tags:",
                f"{wf.name}: push workflow must not trigger on version tags",
            )
            jobs_block = self._extract_top_level_block(text, "jobs")
            self.assertNotRegex(
                jobs_block,
                r"(?m)^    environment:",
                f"{wf.name}: push workflow must not run environment deployment jobs",
            )
            self.assertNotRegex(
                text,
                r"(?m)^\s*contents:\s*write\b",
                f"{wf.name}: push workflow must not request contents: write",
            )
            self.assertNotRegex(
                text,
                r"\bgh\s+release\b|softprops/action-gh-release|actions/create-release|actions/upload-release-asset",
                f"{wf.name}: push workflow must not publish or replace release assets",
            )
        self.assertIn("mls-deploy.yml", push_workflows)

    def test_workflow_audit_remains_enabled_without_new_exceptions(self):
        lint_wf = (self.workflows_dir / "workflow-lint.yml").read_text()
        self.assertIn("zizmorcore/zizmor-action@", lint_wf)
        self.assertIn("inputs: .github/workflows", lint_wf)
        self.assertNotIn("zizmor: ignore", self.workflow_text)
        for wf in sorted(self.workflows_dir.glob("*.yml")):
            if wf.name == "claude.yml":
                continue
            self.assertNotIn(
                "zizmor: ignore",
                wf.read_text(),
                f"{wf.name} must not add zizmor ignore exceptions",
            )

    @staticmethod
    def _compile_gha_glob(pattern):
        parts = ["^"]
        i = 0
        n = len(pattern)
        while i < n:
            if pattern[i : i + 3] == "**/":
                parts.append("(?:.*/)?")
                i += 3
            elif pattern[i : i + 3] == "/**":
                parts.append("/.*")
                i += 3
            elif pattern[i : i + 2] == "**":
                parts.append(".*")
                i += 2
            elif pattern[i] == "*":
                parts.append("[^/]*")
                i += 1
            elif pattern[i] == "?":
                parts.append("[^/]")
                i += 1
            else:
                parts.append(re.escape(pattern[i]))
                i += 1
        parts.append("$")
        return re.compile("".join(parts))

    @classmethod
    def _parse_pr_trigger(cls, workflow_path):
        on_block = cls._extract_top_level_block(workflow_path.read_text(encoding="utf-8"), "on")
        lines = on_block.splitlines()
        pr = None
        pr_indent = None
        current_key = None
        key_indent = None

        def strip_scalar(raw):
            val = raw.strip()
            if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
                return val[1:-1]
            return val

        for raw_line in lines:
            stripped = raw_line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            indent = len(raw_line) - len(raw_line.lstrip(" "))
            if pr is None:
                if stripped.startswith("pull_request:"):
                    pr = {}
                    pr_indent = indent
                continue
            if indent <= pr_indent:
                break
            if stripped.startswith("- "):
                item = stripped[2:].strip()
                if item and item[0] not in ("'", '"') and " #" in item:
                    item = item.split(" #", 1)[0].strip()
                if current_key is not None and key_indent is not None and indent >= key_indent:
                    pr.setdefault(current_key, []).append(strip_scalar(item))
                continue
            if ":" in stripped:
                key, _, rest = stripped.partition(":")
                current_key = strip_scalar(key)
                key_indent = indent
                rest = rest.strip()
                if rest and not rest.startswith("#"):
                    if rest.startswith("[") and rest.endswith("]"):
                        inner = rest[1:-1].strip()
                        pr[current_key] = [strip_scalar(x) for x in inner.split(",")] if inner else []
                    else:
                        pr[current_key] = strip_scalar(rest)
                else:
                    pr[current_key] = []
        return pr

    @classmethod
    def _workflow_runs_on_pr(cls, workflow_path, changed_files, event_type="synchronize"):
        pr = cls._parse_pr_trigger(workflow_path)
        if pr is None:
            return False
        types = pr.get("types")
        if types is not None and event_type not in types:
            return False
        paths = pr.get("paths")
        if paths is not None:
            return any(
                any(cls._compile_gha_glob(pat).match(path) is not None for pat in paths)
                for path in changed_files
            )
        paths_ignore = pr.get("paths-ignore")
        if paths_ignore is not None:
            return any(
                not any(cls._compile_gha_glob(pat).match(path) is not None for pat in paths_ignore)
                for path in changed_files
            )
        return True

    @classmethod
    def _mls_deploy_code_jobs_run_on_pr(cls, changed_files):
        text = WORKFLOW.read_text(encoding="utf-8")
        patterns = re.findall(r"--include\s+'([^']+)'", text)
        if not patterns:
            raise AssertionError("No --include patterns found in mls-deploy.yml changes job")
        return any(
            any(cls._compile_gha_glob(pat).match(path) is not None for pat in patterns)
            for path in changed_files
        )

    @classmethod
    def _extract_job_if_expr(cls, workflow_path, job_name):
        lines = workflow_path.read_text(encoding="utf-8").splitlines()
        in_jobs = False
        job_indent = None
        in_job = False
        for idx, raw_line in enumerate(lines):
            stripped = raw_line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            indent = len(raw_line) - len(raw_line.lstrip(" "))
            if not in_jobs:
                if indent == 0 and stripped == "jobs:":
                    in_jobs = True
                continue
            if indent == 0:
                break
            if not in_job:
                if stripped == f"{job_name}:":
                    in_job = True
                    job_indent = indent
                continue
            if indent <= job_indent:
                break
            if stripped.startswith("if:"):
                rest = stripped[len("if:") :].strip()
                if rest in (">", ">-", "|", "|-"):
                    if_indent = indent
                    parts = []
                    for next_line in lines[idx + 1 :]:
                        next_stripped = next_line.strip()
                        if not next_stripped:
                            continue
                        next_indent = len(next_line) - len(next_line.lstrip(" "))
                        if next_indent <= if_indent:
                            break
                        parts.append(next_stripped)
                    return " ".join(parts)
                return rest
        return None

    @classmethod
    def _eval_gha_expr(cls, expr, *, event_name, action=None, added_label=None, pr_labels=(), detect_should_run="", failed=False, cancelled=False):
        label_set = set(pr_labels)
        replacements = [
            (
                "!contains(github.event.pull_request.labels.*.name, 'run-sibling-heads')",
                str("run-sibling-heads" not in label_set),
            ),
            (
                "contains(github.event.pull_request.labels.*.name, 'run-sibling-heads')",
                str("run-sibling-heads" in label_set),
            ),
            (
                "github.event.label.name == 'run-sibling-heads'",
                str(added_label == "run-sibling-heads"),
            ),
            (
                "github.event.action == 'labeled'",
                str(action == "labeled"),
            ),
            (
                "github.event.action != 'labeled'",
                str(action != "labeled"),
            ),
            (
                "github.event_name == 'pull_request'",
                str(event_name == "pull_request"),
            ),
            (
                "github.event_name != 'pull_request'",
                str(event_name != "pull_request"),
            ),
            (
                "needs.detect.outputs.should_run == 'true'",
                str(detect_should_run == "true"),
            ),
            (
                "!failure()",
                str(not failed),
            ),
            (
                "!cancelled()",
                str(not cancelled),
            ),
        ]
        py_expr = expr
        for token, val in replacements:
            py_expr = py_expr.replace(token, val)
        py_expr = py_expr.replace("&&", " and ").replace("||", " or ")
        # Ensure every expression atom was substituted before evaluating.
        if re.search(r"github\.|needs\.|failure\(|cancelled\(", py_expr):
            raise AssertionError(f"Unsubstituted GitHub expression in sibling-heads.yml: {py_expr}")
        return bool(eval(py_expr, {"__builtins__": {}}, {}))

    @classmethod
    def _eval_sibling_heads_detect_paths(cls, changed_files):
        text = SIBLING_HEADS_WORKFLOW.read_text(encoding="utf-8")
        match = re.search(r'case "\$path" in\s*\n\s*([^\n]+)\)', text)
        if not match:
            raise AssertionError("Could not find path case matcher in sibling-heads.yml")
        case_pattern = match.group(1).strip()
        script = (
            "should_run=false\n"
            "while IFS= read -r path; do\n"
            '  case "$path" in\n'
            f"    {case_pattern})\n"
            "      should_run=true\n"
            "      break\n"
            "      ;;\n"
            "  esac\n"
            "done\n"
            'printf "%s" "$should_run"\n'
        )
        res = subprocess.run(
            ["bash", "-c", script],
            input="\n".join(changed_files) + ("\n" if changed_files else ""),
            text=True,
            capture_output=True,
            check=True,
            timeout=10,
        )
        return res.stdout.strip()

    @classmethod
    def _eval_sibling_heads_job(
        cls,
        event_name,
        action=None,
        added_label=None,
        pr_labels=(),
        changed_files=(),
    ):
        if event_name == "pull_request":
            pr = cls._parse_pr_trigger(SIBLING_HEADS_WORKFLOW)
            if pr is None:
                return False
            types = pr.get("types")
            if types is not None and action not in types:
                return False

        detect_expr = cls._extract_job_if_expr(SIBLING_HEADS_WORKFLOW, "detect")
        detect_runs = True if detect_expr is None else cls._eval_gha_expr(
            detect_expr,
            event_name=event_name,
            action=action,
            added_label=added_label,
            pr_labels=pr_labels,
        )
        detect_should_run = cls._eval_sibling_heads_detect_paths(changed_files) if detect_runs else ""

        heads_expr = cls._extract_job_if_expr(SIBLING_HEADS_WORKFLOW, "heads")
        if heads_expr is None:
            return True
        return cls._eval_gha_expr(
            heads_expr,
            event_name=event_name,
            action=action,
            added_label=added_label,
            pr_labels=pr_labels,
            detect_should_run=detect_should_run,
        )

    def test_pr_trigger_filters_preserve_security_audit_required_checks_sqlx_and_bot_filter(self):
        # Required branch-protection check names stay intact in mls-deploy.yml.
        ruleset = json.loads((REPO / ".github" / "rulesets" / "main-protection.json").read_text(encoding="utf-8"))
        required_contexts = {
            check["context"]
            for rule in ruleset["rules"]
            if rule.get("type") == "required_status_checks"
            for check in rule["parameters"]["required_status_checks"]
        }
        self.assertEqual(
            required_contexts,
            {"Run Tests", "DB-gated regression suites (--include-ignored)"},
        )
        for ctx in required_contexts:
            self.assertIn(f"name: {ctx}", self.workflow_text)

        # Pinned prebuilt sqlx-cli (both action SHA and tool version) is used across all migration workflows.
        pinned_install = "taiki-e/install-action@f3a5dec8ce3745cc672898b7480dc5425573cb87"
        pinned_tool = "tool: sqlx-cli@0.8.6"
        expected_tool_counts = {
            WORKFLOW: 2,
            SIBLING_HEADS_WORKFLOW: 1,
            SIBLING_REPIN_WORKFLOW: 1,
        }
        for wf_path, expected_count in expected_tool_counts.items():
            text = wf_path.read_text(encoding="utf-8")
            self.assertNotIn("cargo install sqlx-cli", text, wf_path.name)
            self.assertIn(pinned_install, text, wf_path.name)
            self.assertEqual(text.count(pinned_tool), expected_count, wf_path.name)
            self.assertNotRegex(text, r"(?m)^\s*tool:\s*sqlx-cli\s*$", wf_path.name)

        # Bot filter and docs ignore stay intact in claude-code-review.yml.
        claude_review = self.workflows_dir / "claude-code-review.yml"
        claude_text = claude_review.read_text(encoding="utf-8")
        self.assertIn(
            "if: github.event.sender.type != 'Bot' && github.event.pull_request.user.type != 'Bot'",
            claude_text,
        )

        # sibling-heads.yml keeps read-only permissions, depends on detect, runs automatically
        # for pin/manifest/lockfile changes, supports manual dispatch, and allows opt-in via
        # the run-sibling-heads label for unrelated changes (including subsequent sync commits).
        heads_text = SIBLING_HEADS_WORKFLOW.read_text(encoding="utf-8")
        heads_perms = self._extract_top_level_block(heads_text, "permissions")
        self.assertEqual(
            [line.strip() for line in heads_perms.splitlines() if line.strip()],
            ["contents: read", "packages: read"],
        )
        self.assertIn("needs: detect", heads_text)
        heads_pr = self._parse_pr_trigger(SIBLING_HEADS_WORKFLOW)
        self.assertIsNotNone(heads_pr)
        for required_type in ("opened", "synchronize", "reopened", "labeled"):
            self.assertIn(required_type, heads_pr.get("types", []))

        # Daily repin workflow keeps its schedule and workflow_dispatch triggers.
        repin_on = self._extract_top_level_block(SIBLING_REPIN_WORKFLOW.read_text(encoding="utf-8"), "on")
        self.assertRegex(repin_on, r"(?m)^  schedule:$")
        self.assertRegex(repin_on, r"(?m)^  workflow_dispatch:$")

        sibling_heads_cases = [
            # Manual dispatch always runs.
            ("workflow_dispatch", None, None, (), (), True),
            # Unlabeled pin, dependency manifest, and lockfile updates automatically run heads.
            ("pull_request", "opened", None, (), (".github/sibling-pins.json",), True),
            ("pull_request", "synchronize", None, (), (".github/sibling-pins.json",), True),
            ("pull_request", "reopened", None, (), (".github/sibling-pins.json",), True),
            ("pull_request", "synchronize", None, (), ("Cargo.toml",), True),
            ("pull_request", "synchronize", None, (), ("server/Cargo.toml",), True),
            ("pull_request", "synchronize", None, (), ("e2e-tests/Cargo.toml",), True),
            ("pull_request", "opened", None, (), ("Cargo.lock",), True),
            ("pull_request", "synchronize", None, (), ("Cargo.lock",), True),
            ("pull_request", "synchronize", None, (), ("e2e-tests/Cargo.lock",), True),
            ("pull_request", "synchronize", None, (), ("e2e-birdaemon/Cargo.lock",), True),
            ("pull_request", "synchronize", None, (), ("README.md", ".github/sibling-pins.json"), True),
            # Attaching the opt-in label runs the job for unrelated changes.
            ("pull_request", "labeled", "run-sibling-heads", ("run-sibling-heads",), ("server/src/main.rs",), True),
            ("pull_request", "labeled", "run-sibling-heads", ("run-sibling-heads",), ("README.md",), True),
            # Attaching an unrelated label does not run the job (even if opt-in label or pin change is present).
            ("pull_request", "labeled", "documentation", ("documentation",), ("README.md",), False),
            ("pull_request", "labeled", "documentation", ("run-sibling-heads", "documentation"), ("README.md",), False),
            ("pull_request", "labeled", "documentation", ("documentation",), (".github/sibling-pins.json",), False),
            # Subsequent synchronized commits honor an already attached opt-in label for unrelated changes.
            ("pull_request", "synchronize", None, ("run-sibling-heads",), ("server/src/main.rs",), True),
            ("pull_request", "synchronize", None, ("run-sibling-heads", "bug"), ("docs/guide.md",), True),
            ("pull_request", "opened", None, ("run-sibling-heads",), ("server/src/main.rs",), True),
            ("pull_request", "reopened", None, ("run-sibling-heads",), ("server/src/main.rs",), True),
            # Negative cases: unlabeled unrelated docs and non-manifest files skip heads.
            ("pull_request", "opened", None, (), ("README.md",), False),
            ("pull_request", "synchronize", None, (), ("docs/self-hosted-runner.md",), False),
            ("pull_request", "reopened", None, (), ("docs/guide.md", "README.md"), False),
            ("pull_request", "synchronize", None, (), ("docs/Cargo.toml.md",), False),
            ("pull_request", "synchronize", None, (), ("server/src/main.rs",), False),
            ("pull_request", "synchronize", None, ("bug",), ("server/src/main.rs",), False),
        ]
        for event_name, action, added_label, pr_labels, changed_files, expected in sibling_heads_cases:
            with self.subTest(
                case="sibling-heads-opt-in",
                event_name=event_name,
                action=action,
                added_label=added_label,
                pr_labels=pr_labels,
                changed_files=changed_files,
            ):
                self.assertEqual(
                    self._eval_sibling_heads_job(
                        event_name,
                        action=action,
                        added_label=added_label,
                        pr_labels=pr_labels,
                        changed_files=changed_files,
                    ),
                    expected,
                )

        # security-audit.yml keeps its existing unfiltered pull_request trigger alongside
        # push, schedule, and workflow_dispatch so every PR continues to be audited.
        security_audit = self.workflows_dir / "security-audit.yml"
        sec_on = self._extract_top_level_block(security_audit.read_text(encoding="utf-8"), "on")
        self.assertRegex(sec_on, r"(?m)^  push:$")
        self.assertRegex(sec_on, r"(?m)^  pull_request:$")
        self.assertRegex(sec_on, r"(?m)^  schedule:$")
        self.assertRegex(sec_on, r"(?m)^  workflow_dispatch:$")
        sec_pr = self._parse_pr_trigger(security_audit)
        self.assertEqual(sec_pr, {}, "security-audit.yml pull_request trigger must remain unfiltered")
        for audit_path in (
            "Cargo.toml",
            "server/Cargo.toml",
            "e2e-tests/Cargo.toml",
            "e2e-birdaemon/Cargo.toml",
            "Cargo.lock",
            "e2e-tests/Cargo.lock",
            "e2e-birdaemon/Cargo.lock",
            "deny.toml",
            "osv-scanner.toml",
            "e2e-tests/osv-scanner.toml",
            "e2e-birdaemon/osv-scanner.toml",
            ".github/sibling-pins.json",
            ".github/scripts/checkout-siblings.sh",
            ".github/workflows/security-audit.yml",
            "server/src/main.rs",
            "README.md",
        ):
            with self.subTest(audit_path=audit_path):
                self.assertTrue(
                    self._workflow_runs_on_pr(security_audit, [audit_path]),
                    f"security-audit.yml must trigger for {audit_path}",
                )

        # Docs-only PRs skip filtered PR workflows (and mls-deploy.yml's code jobs while keeping
        # its pull_request trigger unfiltered so required status checks always report), while
        # keeping security-audit.yml active and skipping sibling-heads.yml when unlabeled.
        workflow_lint = self.workflows_dir / "workflow-lint.yml"
        for docs_files in (["README.md"], ["docs/self-hosted-runner.md"], ["docs/guide.md", "README.md"]):
            for wf_path in (claude_review, workflow_lint):
                with self.subTest(case="docs-only", files=docs_files, workflow=wf_path.name):
                    self.assertFalse(
                        self._workflow_runs_on_pr(wf_path, docs_files),
                        f"{wf_path.name} should not run on docs-only PR {docs_files}",
                    )
            with self.subTest(case="docs-only", files=docs_files, workflow="mls-deploy.yml"):
                self.assertTrue(
                    self._workflow_runs_on_pr(WORKFLOW, docs_files),
                    f"mls-deploy.yml should report required checks on docs-only PR {docs_files}",
                )
                self.assertFalse(
                    self._mls_deploy_code_jobs_run_on_pr(docs_files),
                    f"mls-deploy.yml code jobs should not run on docs-only PR {docs_files}",
                )
            with self.subTest(case="docs-only", files=docs_files, workflow="security-audit.yml"):
                self.assertTrue(
                    self._workflow_runs_on_pr(security_audit, docs_files),
                    f"security-audit.yml should keep running on docs-only PR {docs_files}",
                )
            with self.subTest(case="docs-only", files=docs_files, workflow="sibling-heads.yml"):
                self.assertFalse(
                    self._eval_sibling_heads_job(
                        "pull_request",
                        action="synchronize",
                        pr_labels=(),
                        changed_files=docs_files,
                    ),
                    "sibling-heads.yml job must not run on unlabeled docs-only PR",
                )

        # Single-workflow PRs trigger only the matching path-filtered workflow(s) + lint/review,
        # while security-audit.yml keeps running on all PRs and sibling-heads.yml stays opt-in.
        single_workflow_cases = {
            ".github/workflows/security-audit.yml": {
                "mls-deploy.yml": False,
                "security-audit.yml": True,
                "workflow-lint.yml": True,
                "claude-code-review.yml": True,
            },
            ".github/workflows/mls-deploy.yml": {
                "mls-deploy.yml": True,
                "security-audit.yml": True,
                "workflow-lint.yml": True,
                "claude-code-review.yml": True,
            },
            ".github/workflows/workflow-lint.yml": {
                "mls-deploy.yml": False,
                "security-audit.yml": True,
                "workflow-lint.yml": True,
                "claude-code-review.yml": True,
            },
            ".github/workflows/claude-code-review.yml": {
                "mls-deploy.yml": False,
                "security-audit.yml": True,
                "workflow-lint.yml": True,
                "claude-code-review.yml": True,
            },
        }
        for changed_wf, expected in single_workflow_cases.items():
            for wf_name, should_run in expected.items():
                with self.subTest(case="single-workflow", changed=changed_wf, workflow=wf_name):
                    actual = (
                        self._mls_deploy_code_jobs_run_on_pr([changed_wf])
                        if wf_name == "mls-deploy.yml"
                        else self._workflow_runs_on_pr(self.workflows_dir / wf_name, [changed_wf])
                    )
                    self.assertEqual(
                        actual,
                        should_run,
                        f"unexpected trigger for {wf_name} when editing only {changed_wf}",
                    )


class RepoHygieneTests(unittest.TestCase):
    script = SCRIPTS / "check_repo_hygiene.py"

    def _run_hygiene(self, repo, *extra_args):
        import sys

        return subprocess.run(
            [sys.executable, str(self.script), "--repo", str(repo), *extra_args],
            capture_output=True,
            text=True,
            timeout=60,
        )

    def _init_temp_repo(self, root):
        subprocess.run(["git", "init", "-q", str(root)], check=True)
        subprocess.run(["git", "-C", str(root), "config", "user.email", "test@example.com"], check=True)
        subprocess.run(["git", "-C", str(root), "config", "user.name", "Test"], check=True)

    def test_workflow_invokes_repo_hygiene_check(self):
        self.assertIn("python3 server/scripts/check_repo_hygiene.py", WORKFLOW.read_text())

    def test_passes_on_current_repository(self):
        result = self._run_hygiene(REPO)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_rejects_tracked_elf_binary(self):
        with tempfile.TemporaryDirectory(prefix="mls-hygiene-elf-") as tmp:
            repo = Path(tmp)
            self._init_temp_repo(repo)
            binary = repo / "server" / "catbird-server"
            binary.parent.mkdir(parents=True)
            binary.write_bytes(b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 64)
            subprocess.run(["git", "-C", str(repo), "add", "-f", "server/catbird-server"], check=True)
            result = self._run_hygiene(repo)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("ELF executable", result.stderr)

    def test_rejects_tracked_macho_binaries(self):
        for label, header in (
            ("macho64-le", b"\xcf\xfa\xed\xfe\x07\x00\x00\x01"),
            ("macho-fat", b"\xca\xfe\xba\xbe\x00\x00\x00\x02"),
        ):
            with self.subTest(label=label):
                with tempfile.TemporaryDirectory(prefix="mls-hygiene-macho-") as tmp:
                    repo = Path(tmp)
                    self._init_temp_repo(repo)
                    binary = repo / "bin_tool"
                    binary.write_bytes(header + b"\x00" * 64)
                    subprocess.run(["git", "-C", str(repo), "add", "-f", "bin_tool"], check=True)
                    result = self._run_hygiene(repo)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("Mach-O", result.stderr)

    def test_rejects_tracked_test_token_file(self):
        with tempfile.TemporaryDirectory(prefix="mls-hygiene-token-") as tmp:
            repo = Path(tmp)
            self._init_temp_repo(repo)
            token = repo / "server" / "test_token_24h.txt"
            token.parent.mkdir(parents=True)
            token.write_text("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ0ZXN0In0.sig\n")
            subprocess.run(["git", "-C", str(repo), "add", "-f", "server/test_token_24h.txt"], check=True)
            result = self._run_hygiene(repo)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("test_token_*.txt", result.stderr)

    def test_rejects_oversized_tracked_file(self):
        with tempfile.TemporaryDirectory(prefix="mls-hygiene-size-") as tmp:
            repo = Path(tmp)
            self._init_temp_repo(repo)
            blob = repo / "oversized.dat"
            blob.write_bytes(b"a" * 1025)
            subprocess.run(["git", "-C", str(repo), "add", "oversized.dat"], check=True)
            result = self._run_hygiene(repo, "--max-bytes", "1024")
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("exceeds limit", result.stderr)

    def test_accepts_clean_text_repository(self):
        with tempfile.TemporaryDirectory(prefix="mls-hygiene-clean-") as tmp:
            repo = Path(tmp)
            self._init_temp_repo(repo)
            (repo / "README.md").write_text("# Clean repo\n")
            subprocess.run(["git", "-C", str(repo), "add", "README.md"], check=True)
            result = self._run_hygiene(repo)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


class LintPolicyTests(unittest.TestCase):
    script = SCRIPTS / "check_lint_policy.sh"

    def _run_lint_policy(self, repo):
        return subprocess.run(
            ["bash", str(self.script), str(repo)],
            capture_output=True,
            text=True,
            timeout=60,
        )

    def _init_fixture_repo(self, root):
        (root / "server" / "src" / "chat_protocol").mkdir(parents=True)
        (root / ".github" / "workflows").mkdir(parents=True)
        (root / "server" / "Cargo.toml").write_text('[package]\nname = "fixture"\nversion = "0.1.0"\n')
        (root / "server" / "src" / "lib.rs").write_text("#![forbid(unsafe_code)]\n")
        (root / "server" / "src" / "main.rs").write_text("#![forbid(unsafe_code)]\nfn main() {}\n")
        (root / ".github" / "workflows" / "mls-deploy.yml").write_text(
            "run: cargo clippy --all-targets --features namespace-bluecatbird,server-bin -- -D warnings\n"
        )

    def test_passes_on_current_repository(self):
        result = self._run_lint_policy(REPO)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_rejects_multiline_item_allow_dead_code(self):
        with tempfile.TemporaryDirectory(prefix="mls-lint-multiline-item-") as tmp:
            repo = Path(tmp)
            self._init_fixture_repo(repo)
            (repo / "server" / "src" / "chat_protocol" / "fixture.rs").write_text(
                "#[allow(\n"
                "    dead_code,\n"
                "    unused_imports,\n"
                ")]\n"
                "fn f() {}\n"
            )
            result = self._run_lint_policy(repo)
            self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn("Blocked item-level allow(dead_code)", result.stdout + result.stderr)
            self.assertIn("fixture.rs:1", result.stdout + result.stderr)

    def test_rejects_multiline_cfg_attr_allow_dead_code(self):
        cases = (
            (
                "multiline-cfg-attr",
                "#[cfg_attr(\n"
                "    not(any(test, feature = \"test-support\")),\n"
                "    allow(\n"
                "        dead_code,\n"
                "        unused_imports,\n"
                "    ),\n"
                ")]\n"
                "fn f() {}\n",
            ),
            (
                "nested-multiline-cfg-attr",
                "#[cfg_attr(\n"
                "    feature = \"server-bin\",\n"
                "    cfg_attr(\n"
                "        not(test),\n"
                "        allow(\n"
                "            unused_imports,\n"
                "            dead_code,\n"
                "        ),\n"
                "    ),\n"
                ")]\n"
                "fn f() {}\n",
            ),
        )
        for label, body in cases:
            with self.subTest(label=label):
                with tempfile.TemporaryDirectory(prefix="mls-lint-cfg-attr-") as tmp:
                    repo = Path(tmp)
                    self._init_fixture_repo(repo)
                    (repo / "server" / "src" / "chat_protocol" / "fixture.rs").write_text(body)
                    result = self._run_lint_policy(repo)
                    self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
                    self.assertIn("Blocked item-level allow(dead_code)", result.stdout + result.stderr)

    def test_rejects_multiline_module_allow_outside_test_modules(self):
        cases = (
            (
                "multiline-inner-allow",
                "#![allow(\n"
                "    dead_code,\n"
                "    unused_imports,\n"
                ")]\n",
            ),
            (
                "multiline-inner-cfg-attr-allow",
                "#![cfg_attr(\n"
                "    not(test),\n"
                "    allow(\n"
                "        dead_code,\n"
                "    ),\n"
                ")]\n",
            ),
        )
        for label, body in cases:
            with self.subTest(label=label):
                with tempfile.TemporaryDirectory(prefix="mls-lint-mod-allow-") as tmp:
                    repo = Path(tmp)
                    self._init_fixture_repo(repo)
                    (repo / "server" / "src" / "chat_protocol" / "fixture.rs").write_text(body)
                    result = self._run_lint_policy(repo)
                    self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
                    self.assertIn(
                        "Blocked module-level #![allow(dead_code)] outside *_tests.rs",
                        result.stdout + result.stderr,
                    )

    def test_preserves_test_module_exception_for_inner_allows(self):
        with tempfile.TemporaryDirectory(prefix="mls-lint-tests-exc-") as tmp:
            repo = Path(tmp)
            self._init_fixture_repo(repo)
            (repo / "server" / "src" / "chat_protocol" / "fixture_tests.rs").write_text(
                "#![allow(\n"
                "    dead_code,\n"
                "    unused_imports,\n"
                ")]\n"
                "#![cfg_attr(\n"
                "    test,\n"
                "    allow(\n"
                "        dead_code,\n"
                "    ),\n"
                ")]\n"
                "fn helper() {}\n"
            )
            result = self._run_lint_policy(repo)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

            # Item-level multiline allow(dead_code) remains blocked even in *_tests.rs.
            (repo / "server" / "src" / "chat_protocol" / "fixture_tests.rs").write_text(
                "#[allow(\n"
                "    dead_code,\n"
                ")]\n"
                "fn helper() {}\n"
            )
            result = self._run_lint_policy(repo)
            self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn("Blocked item-level allow(dead_code)", result.stdout + result.stderr)

    def test_rejects_multiline_crate_level_allow_in_crate_roots(self):
        for rel_path in ("server/src/lib.rs", "server/src/main.rs"):
            for label, attr in (
                ("multiline-allow", "#![allow(\n    dead_code,\n)]\n"),
                ("multiline-cfg-attr", "#![cfg_attr(\n    not(test),\n    allow(\n        unused_imports,\n    ),\n)]\n"),
            ):
                with self.subTest(file=rel_path, label=label):
                    with tempfile.TemporaryDirectory(prefix="mls-lint-crate-allow-") as tmp:
                        repo = Path(tmp)
                        self._init_fixture_repo(repo)
                        (repo / rel_path).write_text("#![forbid(unsafe_code)]\n" + attr)
                        result = self._run_lint_policy(repo)
                        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
                        self.assertIn("Blocked crate-level #![allow(...)]", result.stdout + result.stderr)

    def test_enforces_expect_ceiling_and_multiline_reason(self):
        with tempfile.TemporaryDirectory(prefix="mls-lint-expect-") as tmp:
            repo = Path(tmp)
            self._init_fixture_repo(repo)
            fixture = repo / "server" / "src" / "chat_protocol" / "fixture.rs"
            entry = (
                "#[cfg_attr(\n"
                "    not(test),\n"
                "    expect(\n"
                "        dead_code,\n"
                "        reason = \"staged helper (with parens)\",\n"
                "    ),\n"
                ")]\n"
                "fn f_{i}() {{}}\n"
            )
            fixture.write_text("".join(entry.format(i=i) for i in range(386)))
            result = self._run_lint_policy(repo)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

            fixture.write_text("".join(entry.format(i=i) for i in range(387)))
            result = self._run_lint_policy(repo)
            self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn("ceiling exceeded", result.stdout + result.stderr)

            fixture.write_text(
                "#[expect(\n"
                "    dead_code,\n"
                "    unused_imports,\n"
                ")]\n"
                "fn missing_reason() {}\n"
            )
            result = self._run_lint_policy(repo)
            self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn("must include a non-empty reason", result.stdout + result.stderr)

    def test_ignores_allow_dead_code_in_comments_and_strings(self):
        with tempfile.TemporaryDirectory(prefix="mls-lint-comments-") as tmp:
            repo = Path(tmp)
            self._init_fixture_repo(repo)
            (repo / "server" / "src" / "chat_protocol" / "fixture.rs").write_text(
                "// #[allow(dead_code)]\n"
                "/* outer /* inner */ #[allow(\n"
                "    dead_code,\n"
                ")] */\n"
                "const S: &str = \"#[allow(dead_code)]\";\n"
                "const R: &str = r#\"#[allow(\n"
                "    dead_code,\n"
                ")]\"#;\n"
                "#[expect(\n"
                "    dead_code,\n"
                "    reason = \"replaces #[allow(dead_code)]\",\n"
                ")]\n"
                "fn f<'a>(_x: &'a str) {}\n"
            )
            result = self._run_lint_policy(repo)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


class BuildAndHealthCheckParityTests(unittest.TestCase):
    DOCKERFILE = SERVER / "Dockerfile"
    TOOLCHAIN = REPO / "rust-toolchain.toml"
    HEALTH_CHECK = SCRIPTS / "health-check.sh"
    SMOKE_TEST = SCRIPTS / "smoke-test.sh"

    def test_dockerfile_rust_toolchain_matches_rust_toolchain_toml(self):
        toolchain_match = re.search(
            r'^channel\s*=\s*"([^"]+)"',
            self.TOOLCHAIN.read_text(),
            re.M,
        )
        self.assertIsNotNone(toolchain_match, "rust-toolchain.toml must pin a channel")
        toolchain_version = toolchain_match.group(1)

        dockerfile_match = re.search(
            r"^FROM\s+rust:([0-9]+\.[0-9]+\.[0-9]+)-bookworm@sha256:([0-9a-f]{64})\s+AS\s+chef\s*$",
            self.DOCKERFILE.read_text(),
            re.M,
        )
        self.assertIsNotNone(
            dockerfile_match,
            "server/Dockerfile must pin rust:<version>-bookworm@sha256:<64-hex> AS chef",
        )
        self.assertEqual(
            dockerfile_match.group(1),
            toolchain_version,
            "server/Dockerfile Rust version must match rust-toolchain.toml",
        )

    def test_health_check_and_smoke_test_share_server_port_default(self):
        dockerfile_port = re.search(r"^ENV\s+SERVER_PORT=([0-9]+)\s*$", self.DOCKERFILE.read_text(), re.M)
        self.assertIsNotNone(dockerfile_port, "server/Dockerfile must set ENV SERVER_PORT")
        expected_port = dockerfile_port.group(1)
        self.assertEqual(expected_port, "3001")

        for script in (self.HEALTH_CHECK, self.SMOKE_TEST):
            text = script.read_text()
            self.assertNotIn("localhost:3000", text, f"{script.name} must not hardcode port 3000")
            self.assertIn(
                f'SERVER_PORT="${{SERVER_PORT:-{expected_port}}}"',
                text,
                f"{script.name} must default SERVER_PORT to {expected_port}",
            )

        makefile = (SERVER / "Makefile").read_text()
        self.assertRegex(makefile, r'(?m)^health-check:\n\t\./scripts/health-check\.sh "\$\(URL\)"$')
        self.assertNotIn("localhost:3000", makefile)

        stub_curl = """#!/bin/sh
printf 'curl %s\\n' "$*" >> "$STUB_LOG"
with_status=0
case "$*" in
  *" -w "*) with_status=1 ;;
esac
case "$*" in
  *"/invalid-endpoint"*)
    [ "$with_status" -eq 1 ] && printf '\\n404'
    ;;
  *" -I "*)
    printf 'HTTP/1.1 200 OK\\r\\naccess-control-allow-origin: *\\r\\nx-frame-options: DENY\\r\\n'
    ;;
  *"/health/ready"*)
    printf '{"checks":{"database":true}}'
    [ "$with_status" -eq 1 ] && printf '\\n200'
    ;;
  *"/health/live"*)
    printf 'ok'
    [ "$with_status" -eq 1 ] && printf '\\n200'
    ;;
  *"/health"*)
    printf '{"status":"healthy","checks":{"database":"healthy"}}'
    [ "$with_status" -eq 1 ] && printf '\\n200'
    ;;
  *)
    printf 'ok'
    [ "$with_status" -eq 1 ] && printf '\\n200'
    ;;
esac
exit 0
"""
        for script in (self.HEALTH_CHECK, self.SMOKE_TEST):
            for label, extra_env, args, expected_prefix in (
                ("default", {}, [], f"http://localhost:{expected_port}"),
                ("empty-arg", {}, [""], f"http://localhost:{expected_port}"),
                ("env-override", {"SERVER_PORT": "4123"}, [], "http://localhost:4123"),
                ("arg-override", {"SERVER_PORT": "4123"}, ["http://127.0.0.1:4567"], "http://127.0.0.1:4567"),
            ):
                with self.subTest(script=script.name, mode=label):
                    with tempfile.TemporaryDirectory(prefix="mls-port-test-") as tmp:
                        stubs = Path(tmp)
                        curl_bin = stubs / "curl"
                        curl_bin.write_text(stub_curl)
                        curl_bin.chmod(0o755)
                        log = stubs / "calls.log"
                        log.touch()
                        env = {
                            "PATH": f"{stubs}{os.pathsep}/usr/bin{os.pathsep}/bin",
                            "STUB_LOG": str(log),
                            "HEALTH_CHECK_MAX_RETRIES": "1",
                            "HEALTH_CHECK_RETRY_DELAY": "0",
                            **extra_env,
                        }
                        result = subprocess.run(
                            ["bash", str(script), *args],
                            env=env,
                            capture_output=True,
                            text=True,
                            timeout=30,
                        )
                        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                        calls = log.read_text()
                        self.assertIn(f"{expected_prefix}/health/live", calls)
                        self.assertIn(f"{expected_prefix}/health/ready", calls)
                        self.assertIn(f"{expected_prefix}/health", calls)

    def test_health_check_retries_transient_health_endpoint_failures_under_set_e(self):
        stub_curl = """#!/bin/sh
printf 'curl %s\\n' "$*" >> "$STUB_LOG"
case "$*" in
  *"/health/live"*)
    printf 'ok'
    exit 0
    ;;
  *"/health/ready"*)
    printf '{"checks":{"database":true}}'
    exit 0
    ;;
  *"/health"*)
    count=0
    if [ -f "$HEALTH_COUNT_FILE" ]; then
      count=$(cat "$HEALTH_COUNT_FILE")
    fi
    count=$((count + 1))
    printf '%s' "$count" > "$HEALTH_COUNT_FILE"
    if [ "$count" -le "$FAIL_HEALTH_ATTEMPTS" ]; then
      exit 22
    fi
    printf '{"status":"healthy"}'
    exit 0
    ;;
esac
exit 0
"""
        for label, fail_attempts, expected_rc in (
            ("transient-recovery", "1", 0),
            ("exhausted-retries", "2", 3),
        ):
            with self.subTest(mode=label):
                with tempfile.TemporaryDirectory(prefix="mls-health-retry-") as tmp:
                    stubs = Path(tmp)
                    curl_bin = stubs / "curl"
                    curl_bin.write_text(stub_curl)
                    curl_bin.chmod(0o755)
                    log = stubs / "calls.log"
                    log.touch()
                    count_file = stubs / "health.count"
                    env = {
                        "PATH": f"{stubs}{os.pathsep}/usr/bin{os.pathsep}/bin",
                        "STUB_LOG": str(log),
                        "HEALTH_COUNT_FILE": str(count_file),
                        "FAIL_HEALTH_ATTEMPTS": fail_attempts,
                        "HEALTH_CHECK_MAX_RETRIES": "2",
                        "HEALTH_CHECK_RETRY_DELAY": "0",
                    }
                    result = subprocess.run(
                        ["bash", str(self.HEALTH_CHECK)],
                        env=env,
                        capture_output=True,
                        text=True,
                        timeout=30,
                    )
                    self.assertEqual(result.returncode, expected_rc, result.stdout + result.stderr)
                    self.assertEqual(count_file.read_text().strip(), "2")

    def test_health_check_rejects_malformed_retry_count(self):
        stub_curl = """#!/bin/sh
printf 'curl %s\\n' "$*" >> "$STUB_LOG"
exit 0
"""
        for bad_count in ("0", "-1", "abc", "2 3", "01"):
            with self.subTest(max_retries=bad_count):
                with tempfile.TemporaryDirectory(prefix="mls-health-bad-count-") as tmp:
                    stubs = Path(tmp)
                    curl_bin = stubs / "curl"
                    curl_bin.write_text(stub_curl)
                    curl_bin.chmod(0o755)
                    log = stubs / "calls.log"
                    log.touch()
                    env = {
                        "PATH": f"{stubs}{os.pathsep}/usr/bin{os.pathsep}/bin",
                        "STUB_LOG": str(log),
                        "HEALTH_CHECK_MAX_RETRIES": bad_count,
                        "HEALTH_CHECK_RETRY_DELAY": "0",
                    }
                    result = subprocess.run(
                        ["bash", str(self.HEALTH_CHECK)],
                        env=env,
                        capture_output=True,
                        text=True,
                        timeout=30,
                    )
                    self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                    self.assertIn("HEALTH_CHECK_MAX_RETRIES", result.stderr)
                    self.assertEqual(
                        log.read_text(),
                        "",
                        "curl must not be called when HEALTH_CHECK_MAX_RETRIES is invalid",
                    )


if __name__ == "__main__":
    unittest.main()
