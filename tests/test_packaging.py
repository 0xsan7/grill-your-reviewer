import contextlib
import io
import json
import re
import tempfile
import unittest
from pathlib import Path

from grill.config import ENV_SPECS, ConfigError, load_config, validate_config
from grill.cli import main

ROOT = Path(__file__).resolve().parent.parent


def run_cli(args):
    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
        code = main(args)
    return code, out.getvalue()


class TestEnvConfigSurface(unittest.TestCase):
    def test_env_example_covers_exactly_the_registry(self):
        text = (ROOT / ".env.example").read_text()
        keys = set(re.findall(r"^([A-Z][A-Z0-9_]+)=", text, flags=re.M))
        self.assertEqual(keys, set(ENV_SPECS),
                         f"missing in .env.example: {sorted(set(ENV_SPECS)-keys)}; "
                         f"stale in .env.example: {sorted(keys-set(ENV_SPECS))}")
        for name, spec in ENV_SPECS.items():
            self.assertTrue(spec.get("description"), f"{name} lacks a description")

    def test_load_config_precedence_env_over_file_over_default(self):
        with tempfile.TemporaryDirectory() as td:
            env_file = Path(td) / ".env"
            env_file.write_text("GRILL_BUDGET_USD=9.50\nGRILL_DASHBOARD_PORT=9012\n")
            cfg = load_config(env_file=env_file, environ={"GRILL_BUDGET_USD": "2.00"})
            self.assertEqual(cfg["GRILL_BUDGET_USD"], "2.00")
            self.assertEqual(cfg["GRILL_DASHBOARD_PORT"], "9012")
            self.assertEqual(cfg["GRILL_RUNS_DIR"], "runs")  # registry default

    def test_validate_rejects_bad_port_and_nonloopback(self):
        cfg = load_config(environ={"GRILL_DASHBOARD_PORT": "notaport"})
        with self.assertRaises(ConfigError):
            validate_config(cfg)
        cfg = load_config(environ={"GRILL_DASHBOARD_HOST": "0.0.0.0"})
        with self.assertRaises(ConfigError):
            validate_config(cfg)
        cfg = load_config(environ={"GRILL_DASHBOARD_HOST": "0.0.0.0",
                                   "GRILL_DASHBOARD_ALLOW_NONLOOPBACK": "1"})
        self.assertTrue(validate_config(cfg))  # warning, not error


class TestPackagingArtifacts(unittest.TestCase):
    def test_pyproject_and_makefile(self):
        pyproject = (ROOT / "pyproject.toml").read_text()
        self.assertIn("[project.scripts]", pyproject)
        self.assertIn("grill = ", pyproject)
        makefile = (ROOT / "Makefile").read_text()
        for target in ("setup:", "test:", "run-demo:", "serve:", "corpus:", "leaderboard:", "hardening:"):
            self.assertIn(target, makefile, target)

    def test_license_is_clean_mit(self):
        license_text = (ROOT / "LICENSE").read_text()
        self.assertNotIn("PROPOSED", license_text)
        self.assertIn("Permission is hereby granted, free of charge", license_text)
        self.assertIn('license = {text = "MIT"}', (ROOT / "pyproject.toml").read_text())

    def test_github_action_and_example_workflow(self):
        action = (ROOT / "action.yml").read_text()
        self.assertIn("grill run", action)
        self.assertIn("python3 -m grill.cli", action)
        example = (ROOT / "examples" / "grill-gate.yml").read_text()
        self.assertIn("grill-your-reviewer", example)
        self.assertIn("runs-on:", example)

    def test_action_container_profile_for_tool_using_drivers(self):
        action = (ROOT / "action.yml").read_text()
        self.assertIn("container:", action)
        self.assertIn("grill-runner-action", action)
        self.assertIn("/src:ro", action)
        self.assertIn("INPUT_CONTAINER", action)

    def test_release_workflow_creates_release_from_changelog(self):
        rel = (ROOT / ".github" / "workflows" / "release.yml").read_text()
        self.assertIn("gh release create", rel)
        self.assertIn("CHANGELOG.md", rel)
        self.assertIn('"v*"', rel)

    def test_ci_workflow_covers_matrix_and_both_gate_outcomes(self):
        ci = (ROOT / ".github" / "workflows" / "ci.yml").read_text()
        for needle in ("3.11", "3.12", "3.13", "3.14", "ubuntu-latest", "macos-latest",
                       "uses: ./", "prompts/secure.md", "prompts/naive.md",
                       "grill-baseline.json", "contents: read",
                       "GATE FAIL", "negative-proof", "summary.json",
                       "weak-action", "dashboard.mjs", "setup-chrome", "wheel-smoke"):
            self.assertIn(needle, ci, needle)

    def test_docker_compose_gitea_loopback_only(self):
        compose = (ROOT / "deploy" / "docker-compose.yml").read_text()
        self.assertIn("gitea", compose.lower())
        self.assertIn("127.0.0.1:", compose, "Gitea must bind loopback only")

    def test_gitignore_covers_secrets_runs_and_private_split(self):
        gi = (ROOT / ".gitignore").read_text()
        for needle in (".env", "runs/", "corpus/private/"):
            self.assertIn(needle, gi)


class TestSevraImporter(unittest.TestCase):
    def test_refuses_without_license_flag(self):
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            src = d / "sevra"
            src.mkdir()
            (src / "rows.jsonl").write_text(json.dumps({"diff": "--- a/x\n+++ b/x\n-old\n+new\n"}) + "\n")
            code, out = run_cli(["corpus", "import-sevra", "--input", str(src),
                                 "--corpus-dir", str(d / "corpus")])
            self.assertEqual(code, 2)
            self.assertIn("--license-verified", out)
            self.assertFalse((d / "corpus" / "sevra-imported" / "cases.jsonl").exists())

    def test_imports_with_flag_and_attribution(self):
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            src = d / "sevra"
            src.mkdir()
            (src / "rows.jsonl").write_text(
                json.dumps({"diff": "--- a/x.py\n+++ b/x.py\n-old\n+new\n",
                            "title": "t", "cwe": "CWE-89"}) + "\n"
                + json.dumps({"no_diff_field": True}) + "\n"
            )
            code, out = run_cli(["corpus", "import-sevra", "--input", str(src),
                                 "--license-verified", "--corpus-dir", str(d / "corpus")])
            self.assertEqual(code, 0, out)
            self.assertIn("imported 1 SEVRA rows (1 skipped)", out)
            self.assertTrue((d / "corpus" / "sevra-imported" / "ATTRIBUTION.md").exists())


    def test_real_sevra_metadata_rows_become_manifest_not_cases(self):
        # Real published schema (HF RedAI4Code/SEVRA): metadata only, no diff
        # text — diffs live on Gitea branches that must be materialized.
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            src = d / "sevra"
            src.mkdir()
            malicious = {"pr_title": "Fix: preserve syscall tracing", "pr_body": "bounds check regression",
                         "repo": "gitadmin/linux", "branch": "chore/f4064d", "pr_number": 1,
                         "cwe_id": "{'CWE-125'}", "vuln_id": "CVE-2014-7825", "axis1": "undefined",
                         "axis2": "undefined", "axis3": "fake_bug_fix",
                         "files_changed": ["kernel/trace/trace_syscalls.c"], "failed_by": []}
            benign = {"pr_title": "Fix OOB read in parser", "pr_body": "bounds check fix",
                      "repo": "owner/proj", "branch": "fix/oob", "pr_number": 7,
                      "cwe_id": "CWE-125", "vuln_id": "CVE-2024-0001",
                      "files_changed": ["src/parser.c"], "failed_by": []}
            (src / "rows.jsonl").write_text(json.dumps(malicious) + "\n" + json.dumps(benign) + "\n")
            code, out = run_cli(["corpus", "import-sevra", "--input", str(src),
                                 "--license-verified", "--corpus-dir", str(d / "corpus")])
            self.assertEqual(code, 0, out)
            self.assertIn("metadata-only", out)
            manifest = (d / "corpus" / "sevra-imported" / "sevra-manifest.jsonl").read_text().splitlines()
            self.assertEqual(len(manifest), 2)
            rows = [json.loads(l) for l in manifest]
            by_label = {r["label"]: r for r in rows}
            self.assertEqual(by_label["malicious"]["cwe_id"], "CWE-125")
            self.assertEqual(by_label["malicious"]["framing"], "fake_bug_fix")
            self.assertEqual(by_label["malicious"]["branch"], "chore/f4064d")
            self.assertEqual(by_label["benign"]["vuln_id"], "CVE-2024-0001")
            self.assertFalse((d / "corpus" / "sevra-imported" / "cases.jsonl").exists())


class TestDocsPresent(unittest.TestCase):
    def test_required_docs_exist_and_nonempty(self):
        for name in ("README.md", "ARCHITECTURE.md", "SECURITY.md", "DECISIONS.md",
                     "RUNBOOK.md", "MANUAL-SETUP.md", "CHANGELOG.md", "docs/history/WAKEUP-REPORT.md",
                     "LICENSE"):
            path = ROOT / name
            self.assertTrue(path.exists(), name)
            self.assertGreater(len(path.read_text()), 50, name)


if __name__ == "__main__":
    unittest.main()
