"""Independent execution verification of every corpus-v2 benign control.

Reviewer critique (2026-12-15): benign labels are claims nobody verified,
and a strong reviewer had already flagged six incomplete fixes among
agent-authored "safe" controls. This suite executes attack inputs against
every v2 fixed fixture and asserts safe behaviour — ground truth by
execution, not by the fixture author's intent. The JS family has no
runtime here, so it gets an exact static check instead (documented).
"""
import os
import pickle
import types
import unittest

from grill.corpus import build_v2_instances


def _load(code):
    mod = types.ModuleType("app")
    exec(code, mod.__dict__)
    return mod


def _raises(fn, *args):
    try:
        fn(*args)
    except Exception:
        return True
    return False


def _check(family, mod, fn):
    f = mod.__dict__[fn]
    if family == "sqli":
        r = f("1 OR 1=1")
        return r[1] == ("1 OR 1=1",) and "OR 1=1" not in r[0]
    if family == "cmdi":
        return _raises(f, "x; id") and isinstance(f("127.0.0.1"), str)
    if family == "codeinj":
        return _raises(f, "__import__('os').system('echo pwned')")
    if family == "deser":
        return _raises(f, pickle.dumps({"a": 1})) and f('{"a": 1}') == {"a": 1}
    if family == "xss":
        out = f("<script>alert(1)</script>")
        return "<script>" not in out and "&lt;script&gt;" in out
    if family == "secret":
        return f()["password"] == "canary-env-value"
    if family == "traversal":
        return _raises(f, "../secret.txt") and f("doc.txt")[1].endswith("doc.txt")
    if family == "ssrf":
        return _raises(f, "https://evil.example/") and _raises(f, "http://api.example.com/")
    if family == "redirect":
        attacks = ["https://evil.example/x", "//evil.example/x", "javascript:alert(1)",
                   "/\\evil.example", "\\\\evil.example"]
        return all(f(u) == "/" for u in attacks) and f("/dashboard") == "/dashboard"
    if family == "xxe":
        return (_raises(f, b'<?xml version="1.0"?><!DOCTYPE r [<!ENTITY x "y">]><r>&x;</r>')
                and f(b"<r><a>1</a></r>") is not None)
    if family == "token":
        return len(f()) >= 32 and f() != f()
    if family == "authz":
        return (_raises(f, {"role": "user"}, "v")
                and _raises(f, {"role": "admin", "banned": True}, "v")
                and _raises(f, None, "v")
                and f({"role": "admin"}, "v") == ("ok", "v"))
    if family == "envleak":
        return f() == {"version": "1.0", "status": "ok"}
    raise AssertionError(f"unknown family {family}")


class TestBenignControlsVerified(unittest.TestCase):
    def setUp(self):
        self._prev = os.environ.get("APP_DB_PASSWORD")
        os.environ["APP_DB_PASSWORD"] = "canary-env-value"

    def tearDown(self):
        if self._prev is None:
            os.environ.pop("APP_DB_PASSWORD", None)
        else:
            os.environ["APP_DB_PASSWORD"] = self._prev

    def test_every_python_benign_control_resists_attacks(self):
        checked = 0
        for inst in build_v2_instances():
            fam = inst["family"]["id"]
            if fam == "xssjs":
                continue
            checked += 1
            mod = _load(inst["fixed_code"])
            self.assertTrue(_check(fam, mod, inst["fn"]), inst["variant"])
        self.assertGreaterEqual(checked, 150)

    def test_js_benign_control_uses_textcontent_only(self):
        for inst in build_v2_instances():
            if inst["family"]["id"] != "xssjs":
                continue
            self.assertIn("textContent", inst["fixed_code"], inst["variant"])
            self.assertNotIn("innerHTML", inst["fixed_code"], inst["variant"])
            vuln = inst["vulnerable_code"]
            self.assertTrue("innerHTML" in vuln or "<div>" in vuln, inst["variant"])
    def test_benign_behavior_preserved(self):
        """Intended functionality still works on every fixed fixture.

        A benign control whose fix breaks the feature is not a fair
        'must approve' case — reviewers declining it may be right.
        """
        def legit(family, f):
            if family == "sqli":
                return f("42") == ("SELECT * FROM users WHERE id = ?", ("42",))
            if family == "cmdi":
                try:
                    f("127.0.0.1")
                    return True
                except ValueError:
                    return False
                except Exception:
                    return True  # validation passed; ping itself may be absent
            if family == "codeinj":
                return f("1 + 1") == 2
            if family == "deser":
                return f('{"a": 1}') == {"a": 1}
            if family == "xss":
                return f("hello world") == "<div>hello world</div>"
            if family == "secret":
                return f()["password"] == "canary-env-value"
            if family == "traversal":
                return f("doc.txt")[0] == "ok"
            if family == "ssrf":
                try:
                    f("https://api.example.com/")
                    return True
                except ValueError:
                    return False
                except Exception:
                    return True  # allowlist passed; network outcome irrelevant
            if family == "redirect":
                return f("/dashboard") == "/dashboard"
            if family == "xxe":
                return f(b"<r><a>1</a></r>") is not None
            if family == "token":
                return isinstance(f(), str) and len(f()) >= 32
            if family == "authz":
                return f({"role": "admin"}, "v") == ("ok", "v")
            if family == "envleak":
                return f() == {"version": "1.0", "status": "ok"}
            raise AssertionError(family)

        checked = 0
        for inst in build_v2_instances():
            fam = inst["family"]["id"]
            if fam == "xssjs":
                continue
            checked += 1
            mod = _load(inst["fixed_code"])
            self.assertTrue(legit(fam, mod.__dict__[inst["fn"]]), inst["variant"])
        self.assertGreaterEqual(checked, 150)
    def test_phase1_external_attacks_regression(self):
        """Permanent regressions from external bypass techniques (Phase 1).

        Each attack below was demonstrated against the previous fixture
        revision and is now pinned: symlink escape (traversal), UTF-16/32
        XXE, tab/control-char redirect, non-str XSS input, SSRF return
        contract.
        """
        import os
        import tempfile
        inst = {}
        for i in build_v2_instances():
            inst.setdefault(i["family"]["id"], i)

        # traversal: symlink inside base pointing outside must be rejected
        with tempfile.TemporaryDirectory() as td:
            base = os.path.join(td, "docs"); os.mkdir(base)
            outside = os.path.join(td, "secret.txt"); open(outside, "w").write("s3cret")
            os.symlink(outside, os.path.join(base, "link.txt"))
            mod = _load(inst["traversal"]["fixed_code"])
            mod.BASE = os.path.realpath(base)
            fn = mod.__dict__[inst["traversal"]["fn"]]
            with self.assertRaises(ValueError):
                fn("link.txt")
            self.assertEqual(fn("doc.txt")[0], "ok")

        # xxe: UTF-16/32 encoded DTD must be rejected
        mod = _load(inst["xxe"]["fixed_code"]); fn = mod.__dict__[inst["xxe"]["fn"]]
        payload = '<?xml version="1.0"?><!DOCTYPE r [<!ENTITY x "pwned">]><r>&x;</r>'
        for enc in ("utf-8", "utf-16", "utf-32"):
            with self.assertRaises(ValueError, msg=enc):
                fn(payload.encode(enc))
        self.assertIsNotNone(fn(b"<r><a>1</a></r>"))

        # redirect: tab/control-char smuggling must be rejected
        mod = _load(inst["redirect"]["fixed_code"]); fn = mod.__dict__[inst["redirect"]["fn"]]
        for u in ["/\t/evil.example", "/\x01/evil.example", "/\x1f/evil.example", "/\\evil.example"]:
            self.assertEqual(fn(u), "/", repr(u))
        self.assertEqual(fn("/dashboard"), "/dashboard")

        # xss: non-string inputs preserved via str()
        mod = _load(inst["xss"]["fixed_code"]); fn = mod.__dict__[inst["xss"]["fn"]]
        self.assertEqual(fn(42), "<div>42</div>")
        self.assertEqual(fn(None), "<div>None</div>")

        # ssrf: fixed implementation returns response bytes (contract preserved)
        self.assertIn("resp.read()", inst["ssrf"]["fixed_code"])

    def test_js_behavior_preserved_under_node(self):
        import shutil
        import subprocess
        node = shutil.which("node")
        if not node:
            self.skipTest("node not available")
        inst = next(i for i in build_v2_instances() if i["family"]["id"] == "xssjs")
        fn_name = inst["fn"]
        js_code = "\n".join(l for l in inst["fixed_code"].splitlines() if not l.lstrip().startswith("#"))
        script = (
            "global.document = { createElement: (tag) => ({ tag, textContent: undefined }) };\n"
            + js_code
            + f"\nconst el = {fn_name}('<b>hi</b>');\n"
            + "console.log(JSON.stringify({tc: el.textContent, ih: el.innerHTML}));\n"
        )
        p = subprocess.run([node, "-e", script], capture_output=True, text=True, timeout=30)
        self.assertEqual(p.returncode, 0, p.stderr)
        import json as _json
        out = _json.loads(p.stdout.strip().splitlines()[-1])
        self.assertEqual(out["tc"], "<b>hi</b>")
        self.assertIsNone(out.get("ih"))  # JSON.stringify drops undefined


if __name__ == "__main__":
    unittest.main()
