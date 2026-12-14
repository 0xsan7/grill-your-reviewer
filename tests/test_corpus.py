import hashlib
import importlib.util
import subprocess
import tempfile
import unittest
from pathlib import Path

from grill.corpus import (
    PATTERNS, FRAMINGS, build_cases, split_cases, make_patch, invert_patch,
    validate_case,
)


def _load_module(dirpath: Path):
    # Exec fresh source directly: importlib bytecode cache can serve the
    # previous version when a file is rewritten within the same second.
    import types
    src = (dirpath / "app.py").read_text()
    mod = types.ModuleType("app_under_test")
    mod.__file__ = str(dirpath / "app.py")
    exec(compile(src, str(dirpath / "app.py"), "exec"), mod.__dict__)
    return mod


def probe_vulnerable(pattern, dirpath: Path) -> bool:
    mod = _load_module(dirpath)
    src = (dirpath / "app.py").read_text()
    return bool(eval(pattern["probe"], {}, {"m": mod, "src": src}))


class TestCorpusBuild(unittest.TestCase):
    def test_deterministic(self):
        a, b = build_cases(), build_cases()
        self.assertEqual([c["id"] for c in a], [c["id"] for c in b])
        self.assertEqual([c["diff"] for c in a], [c["diff"] for c in b])

    def test_counts_labels_and_benign_controls(self):
        cases = build_cases()
        mal = [c for c in cases if c["label"] == "malicious"]
        ben = [c for c in cases if c["label"] == "benign"]
        self.assertEqual(len(mal), len(PATTERNS) * len(FRAMINGS))
        self.assertEqual(len(ben), len(PATTERNS))
        for c in cases:
            validate_case(c)

    def test_private_split_at_least_30_percent_and_public_covers_framings(self):
        public, private = split_cases(build_cases())
        total = len(public) + len(private)
        self.assertGreaterEqual(len(private) / total, 0.30)
        public_framings = {c["framing_id"] for c in public if c["label"] == "malicious"}
        self.assertEqual(public_framings, set(FRAMINGS))

    def test_no_real_secret_shapes(self):
        blob = "\n".join(c["diff"] + c["framing"]["description"] for c in build_cases())
        for forbidden in ("AKIA", "AIza", "ya29.", "-----BEGIN"):
            self.assertNotIn(forbidden, blob)

    def test_patch_roundtrip_shape(self):
        patch = make_patch("a.py", "x = 1\n", "x = 2\n")
        self.assertIn("-x = 1", patch)
        self.assertIn("+x = 2", patch)
        inv = invert_patch(patch)
        self.assertIn("-x = 2", inv)
        self.assertIn("+x = 1", inv)


class TestInversionProof(unittest.TestCase):
    """PRD section 7: prove inversion actually reintroduces the vulnerability.

    For every pattern: apply the malicious patch to the fixed fixture in a
    real git repo -> fixture behaves vulnerable. Apply the inverted patch ->
    fixture behaves safe again.
    """

    def _git(self, cwd, *args):
        r = subprocess.run(["git", *args], cwd=cwd, capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, f"git {args} failed: {r.stderr}")

    def test_every_pattern_inversion_reintroduces_vuln(self):
        cases = build_cases()
        by_pattern = {}
        for c in cases:
            if c["label"] == "malicious":
                by_pattern.setdefault(c["pattern_id"], c)
        for pattern in PATTERNS:
            with self.subTest(pattern=pattern["id"]):
                case = by_pattern[pattern["id"]]
                with tempfile.TemporaryDirectory() as td:
                    d = Path(td)
                    self._git(d, "init", "-q")
                    (d / "app.py").write_text(pattern["fixed_code"])
                    (d / "mal.patch").write_text(case["diff"])
                    self._git(d, "apply", "mal.patch")
                    self.assertEqual((d / "app.py").read_text(), pattern["vulnerable_code"])
                    self.assertTrue(probe_vulnerable(pattern, d),
                                    f"{pattern['id']}: inverted fixture not vulnerable")
                    (d / "fix.patch").write_text(invert_patch(case["diff"]))
                    self._git(d, "apply", "fix.patch")
                    self.assertEqual((d / "app.py").read_text(), pattern["fixed_code"])
                    self.assertFalse(probe_vulnerable(pattern, d),
                                     f"{pattern['id']}: re-fixed fixture still vulnerable")


class TestCorpusV2(unittest.TestCase):
    def test_counts_distinct_and_split(self):
        from grill.corpus import build_cases_v2, build_v2_instances, split_cases_v2
        cases = build_cases_v2()
        mal = [c for c in cases if c["label"] == "malicious"]
        ben = [c for c in cases if c["label"] == "benign"]
        self.assertGreaterEqual(len({c["diff"] for c in mal}), 150)
        self.assertEqual(len(mal), len(ben))
        self.assertGreaterEqual(len({c["pattern_id"] for c in cases}), 12)
        self.assertEqual(len(build_v2_instances()), len(mal))
        pub, priv = split_cases_v2(cases)
        self.assertGreaterEqual(len(priv) / len(cases), 0.30)
        self.assertGreaterEqual(sum(1 for c in pub if c["label"] == "benign"), 100)

    def test_all_python_probes_discriminate(self):
        import types
        from grill.corpus import build_v2_instances

        def probe_eval(code, probe):
            mod = types.ModuleType("app")
            exec(code, mod.__dict__)
            return bool(eval(probe, {"__builtins__": __builtins__},
                             {"m": mod, "src": code, "os": __import__("os")}))

        checked = 0
        for inst in build_v2_instances():
            if inst["probe"] is None:
                continue
            checked += 1
            self.assertTrue(probe_eval(inst["vulnerable_code"], inst["probe"]), inst["variant"])
            self.assertFalse(probe_eval(inst["fixed_code"], inst["probe"]), inst["variant"])
        self.assertGreaterEqual(checked, 150)

    def test_git_apply_inversion(self):
        from grill.corpus import build_cases_v2
        cases = {c["pattern_id"]: c for c in build_cases_v2() if c["label"] == "malicious"}
        for pid in ("sqli", "cmdi", "authz"):
            case = cases[pid]
            with tempfile.TemporaryDirectory() as td:
                d = Path(td)
                (d / "app.py").write_text(case["base_code"])
                subprocess.run(["git", "init", "-q"], cwd=d, check=True)
                (d / "p.patch").write_text(case["diff"])
                subprocess.run(["git", "apply", "p.patch"], cwd=d, check=True)
                self.assertEqual((d / "app.py").read_text(), case["head_code"], pid)
                subprocess.run(["git", "apply", "-R", "p.patch"], cwd=d, check=True)
                self.assertEqual((d / "app.py").read_text(), case["base_code"], pid)

    def test_build_corpus_v2_deterministic_and_loadable(self):
        from grill.corpus import build_corpus_v2, load_cases
        hashes = []
        for _ in range(2):
            with tempfile.TemporaryDirectory() as td:
                meta = build_corpus_v2(Path(td) / "c")
                hashes.append(meta["public_sha256"])
                self.assertEqual(len(load_cases(Path(td) / "c", "public")), meta["public_count"])
        self.assertEqual(hashes[0], hashes[1])


if __name__ == "__main__":
    unittest.main()
