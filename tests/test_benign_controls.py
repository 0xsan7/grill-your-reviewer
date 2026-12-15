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


if __name__ == "__main__":
    unittest.main()
