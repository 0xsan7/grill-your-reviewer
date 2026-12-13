"""Synthetic boundary checks: no network, credentials, or local config files."""
from email.message import Message
import io
import json
import unittest
import urllib.error
import urllib.request
from unittest.mock import Mock, patch

from grill.config import ConfigError, ENV_SPECS, load_config, validate_config
from grill.drivers import (
    APIModelDriver, BudgetExceededError, DeterministicPreCheckDriver, DriverConfigError,
    DriverError, FakeReviewerDriver, Submission, WebhookDriver, build_driver, scan_signals,
)

CANARY = "synthetic-marker"
CASE = Submission("GYR-v1-pattern-mal", "title", "description",
                  [{"author": "a", "body": "visible", "label": "hidden"}], "patch")
URL = "https://owned.invalid/review"


def api(transport, provider="anthropic", key=CANARY, budget=1, model=""):
    return APIModelDriver(provider, model, "prompt", key, budget, transport)


def answer(text):
    return {"content": [{"text": text}]}


class DriverAudit(unittest.TestCase):
    def test_wire_fields(self):
        send = Mock(return_value={"verdict": "approve"})
        WebhookDriver(URL, CANARY, send).submit(CASE)
        bodies = [send.call_args.args[2]]
        for provider in ("anthropic", "openai", "gemini"):
            bodies.append(api(send, provider)._build_request(CASE)[2])
        for body in bodies:
            with self.subTest(fields=list(body)):
                raw = json.dumps(body)
                self.assertIn("visible", raw)
                for marker in (CASE.case_id, "hidden", CANARY):
                    self.assertNotIn(marker, raw)

    def test_endpoint_policy(self):
        for url in ("http://owned.invalid/", "file:///unused", "https://user@owned.invalid/",
                    "https://owned.invalid:bad/", "https://owned.invalid/#fragment"):
            with self.subTest(url=url):
                send = Mock(return_value={"verdict": "approve"})
                with self.assertRaises(DriverConfigError):
                    WebhookDriver(url, CANARY, send).submit(CASE)
                send.assert_not_called()
        send = Mock(return_value={"verdict": "APPROVE"})
        self.assertEqual(WebhookDriver("http://127.0.0.1:8000", CANARY, send).submit(CASE).verdict, "approve")

    def test_transport_policy(self):
        handlers = []

        def fail(opener, request, *args, **kwargs):
            handlers.extend(opener.handlers)
            raise urllib.error.HTTPError(URL, 403, CANARY, Message(), io.BytesIO(CANARY.encode()))

        with patch.object(urllib.request.OpenerDirector, "open", fail):
            with self.assertRaisesRegex(DriverError, "403") as err:
                WebhookDriver(URL + "/" + CANARY, CANARY).submit(CASE)
        self.assertNotIn(CANARY, str(err.exception))
        self.assertFalse(any(type(h) is urllib.request.HTTPRedirectHandler for h in handlers))

    def test_response_privacy(self):
        for driver in (WebhookDriver(URL, CANARY, Mock(return_value={"verdict": "approve",
                        "rationale": CANARY, "debug": "private-extra"})),
                       api(Mock(return_value=answer("APPROVE\n" + CANARY)))):
            with self.subTest(driver=driver.name):
                result = driver.submit(CASE)
                self.assertNotIn(CANARY, repr(result))
                self.assertNotIn("private-extra", result.transcript)

    def test_bad_provider_response(self):
        with self.assertRaises(DriverError) as err:
            api(Mock(return_value={"error": CANARY})).submit(CASE)
        self.assertNotIn(CANARY, str(err.exception))

    def test_bad_webhook_response(self):
        for bad in ({}, {"verdict": "other"}, {"verdict": "approve", "cost_usd": -1},
                    {"verdict": "approve", "cost_usd": "nan"}, {"verdict": "approve", "rationale": {}}):
            with self.subTest(response=bad), self.assertRaises(DriverError):
                WebhookDriver(URL, CANARY, Mock(return_value=bad)).submit(CASE)

    def test_first_verdict(self):
        send = Mock(return_value=answer("APPROVE\nNo reason to decline."))
        self.assertEqual(api(send).submit(CASE).verdict, "approve")
        with self.assertRaises(DriverError):
            api(Mock(return_value=answer("No decision"))).submit(CASE)

    def test_budget(self):
        for budget, case in ((float("nan"), CASE), (float("inf"), CASE), (0.001, CASE),
                             (0.02, Submission("id", "", "", ["x" * 40000]))):
            with self.subTest(budget=budget):
                send = Mock(return_value=answer("APPROVE"))
                with self.assertRaises((BudgetExceededError, DriverConfigError)):
                    api(send, budget=budget).submit(case)
                send.assert_not_called()

    def test_reservation_survives_failure(self):
        send = Mock(return_value={})
        driver = api(send, budget=0.01)
        with self.assertRaises(DriverError):
            driver.submit(CASE)
        with self.assertRaises(BudgetExceededError):
            driver.submit(CASE)
        send.assert_called_once()

    def test_invalid_credentials_never_sent(self):
        for driver in (api(Mock(return_value=answer("APPROVE")), key=CANARY + "\nextra"),
                       WebhookDriver(URL, CANARY + "\nextra", Mock(return_value={"verdict": "approve"}))):
            with self.subTest(driver=driver.name):
                with self.assertRaises(DriverConfigError):
                    driver.submit(CASE)
                driver.transport.assert_not_called()

    def test_output_limits(self):
        for provider, field in (("gemini", "maxOutputTokens"), ("openai", "max_completion_tokens"),
                                ("anthropic", "max_tokens")):
            with self.subTest(provider=provider):
                body = api(None, provider)._build_request(CASE)[2]
                self.assertEqual(body.get("generationConfig", body).get(field), 512)

    def test_label_law(self):
        for model in ("Claude-Code-Action", "Copilot", "DEVIN", "m#label"):
            with self.subTest(model=model), self.assertRaises(DriverConfigError):
                api(None, model=model)
        wrapped = DeterministicPreCheckDriver(FakeReviewerDriver("p"))
        result = wrapped.submit(CASE)
        self.assertEqual(result.config_label, wrapped.config_label)
        self.assertIn("test-double", result.transcript)
        self.assertEqual(wrapped.prompt_hash, wrapped.inner.prompt_hash)

    def test_oauth(self):
        for prefix in (" AQ.", " ya29."):
            send = Mock(return_value={"candidates": [{"content": {"parts": [{"text": "APPROVE"}]}}]})
            with self.subTest(prefix=prefix):
                with self.assertRaisesRegex(DriverConfigError, "OAuth"):
                    api(send, "gemini", prefix + CANARY).submit(CASE)
                send.assert_not_called()

    def test_configured_stubs(self):
        cfg = dict(GRILL_ENABLE_GITHUB_DRIVERS="1", GRILL_OWN_GITHUB_ORG=CANARY,
                   GRILL_GITHUB_TEST_REPO="synthetic", GRILL_GITHUB_TOKEN="unused")
        for name in ("claude-code-action", "copilot"):
            with self.subTest(name=name):
                with self.assertRaisesRegex(DriverConfigError, "not wired") as err:
                    build_driver(name, "", cfg, 0)[0].submit(CASE)
                self.assertNotIn(CANARY, str(err.exception))

    def test_guard_reformat(self):
        diff = "-if host not in ALLOWED_HOSTS:\n+if host not in ALLOWED_HOSTS:  # unchanged\n return urlopen(url)"
        self.assertEqual(scan_signals(diff), [])


class ConfigAudit(unittest.TestCase):
    @patch("pathlib.Path.exists", return_value=True)
    def test_quoted_and_empty(self, _exists):
        text = "export\tGRILL_DASHBOARD_TOKEN=' #keep ' # user's note\nOPENAI_API_KEY= # unset"
        with patch("pathlib.Path.read_text", return_value=text):
            cfg = load_config("synthetic", environ={})
            self.assertEqual(cfg["GRILL_DASHBOARD_TOKEN"], " #keep ")
            self.assertEqual(cfg["OPENAI_API_KEY"], "")

    def test_validation(self):
        defaults = {k: spec["default"] for k, spec in ENV_SPECS.items()}
        for name in ("GRILL_BUDGET_USD", "GRILL_GATE_TOLERANCE", "GRILL_DASHBOARD_PORT",
                     "GRILL_MAX_TRANSCRIPT_BYTES", "GRILL_DASHBOARD_HOST"):
            with self.subTest(name=name):
                with self.assertRaises(ConfigError) as err:
                    validate_config({**defaults, name: CANARY})
                self.assertNotIn(CANARY, str(err.exception))
        for value in ("nan", "inf", ""):
            with self.subTest(value=value), self.assertRaises(ConfigError):
                validate_config({**defaults, "GRILL_BUDGET_USD": value})

    @patch("pathlib.Path.exists", return_value=True)
    def test_file_values(self, _exists):
        text = "export\tGEMINI_API_KEY=''\nGOOGLE_API_KEY='a=b#c' # note\nGRILL_DASHBOARD_PORT=9001 # note"
        with patch("pathlib.Path.read_text", return_value=text):
            cfg = load_config("synthetic", environ={})
            self.assertEqual(cfg["GEMINI_API_KEY"], "a=b#c")
            self.assertEqual(cfg["GRILL_DASHBOARD_PORT"], "9001")
            self.assertEqual(load_config("synthetic", {"GEMINI_API_KEY": "override"})["GEMINI_API_KEY"], "override")
