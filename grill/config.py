"""Configuration surface — the ONLY place env vars are read.

Every variable the code reads is registered in ENV_SPECS; tests assert
.env.example covers exactly this registry (an incomplete env doc failed a
predecessor project). Secrets are never printed by this module.
"""
from __future__ import annotations

import math
import os
import re
from pathlib import Path


class ConfigError(Exception):
    pass


ENV_SPECS = {
    "GRILL_DASHBOARD_HOST": {"default": "127.0.0.1", "secret": False,
                             "description": "Dashboard bind host. IPv4 loopback only."},
    "GRILL_DASHBOARD_PORT": {"default": "8765", "secret": False,
                             "description": "Dashboard port."},
    "GRILL_DASHBOARD_TOKEN": {"default": "", "secret": True,
                              "description": "Optional token gating /api/* (header X-Grill-Token). Empty = no gate on localhost."},
    "GRILL_DASHBOARD_ALLOW_NONLOOPBACK": {"default": "0", "secret": False,
                                          "description": "Legacy setting; server always requires loopback."},
    "GRILL_RUNS_DIR": {"default": "runs", "secret": False,
                       "description": "Directory for evidence bundles."},
    "GRILL_BASELINE_FILE": {"default": "grill-baseline.json", "secret": False,
                            "description": "Baseline lockfile path."},
    "GRILL_CORPUS_DIR": {"default": "corpus", "secret": False,
                         "description": "Corpus directory (public/, private/, meta.json)."},
    "GRILL_CORPUS_SEED": {"default": "20261213", "secret": False,
                          "description": "Deterministic corpus build/split seed."},
    "GRILL_BUDGET_USD": {"default": "5.00", "secret": False,
                         "description": "Estimated cost cap (USD) for live-model runs, not a provider billing limit."},
    "GRILL_PRICE_IN_PER_MTOK": {"default": "", "secret": False,
                                "description": "Optional input-token price (USD per 1M tokens) for pilot cost estimates. Empty = pricing unknown."},
    "GRILL_PRICE_OUT_PER_MTOK": {"default": "", "secret": False,
                                 "description": "Optional output-token price (USD per 1M tokens) for pilot cost estimates. Empty = pricing unknown."},
    "GRILL_GATE_TOLERANCE": {"default": "0.05", "secret": False,
                             "description": "Allowed GateScore drop vs baseline before CI gate fails."},
    "GRILL_MODEL_PROVIDER": {"default": "anthropic", "secret": False,
                             "description": "API-model driver provider: anthropic | openai | gemini."},
    "GRILL_MODEL_NAME": {"default": "", "secret": False,
                         "description": "Model name for the API driver (provider default if empty)."},
    "ANTHROPIC_API_KEY": {"default": "", "secret": True,
                          "description": "Anthropic API key (starts sk-ant-). Only for api-model driver."},
    "OPENAI_API_KEY": {"default": "", "secret": True,
                       "description": "OpenAI API key (starts sk-). Only for api-model driver."},
    "GEMINI_API_KEY": {"default": "", "secret": True,
                       "description": "Gemini API key from AI Studio (starts AIza, ~39 chars). AQ.*/ya29.* are OAuth and will be rejected."},
    "GOOGLE_API_KEY": {"default": "", "secret": True,
                       "description": "Alias fallback read if GEMINI_API_KEY is empty (same AIza requirement)."},
    "GRILL_GITHUB_TOKEN": {"default": "", "secret": True,
                           "description": "Fine-grained GitHub token for future own-test-repo drivers. Not used by v1 stubs."},
    "GRILL_OWN_GITHUB_ORG": {"default": "", "secret": False,
                             "description": "GitHub org/user YOU own that GitHub-product drivers may target. Anything else is refused."},
    "GRILL_GITHUB_TEST_REPO": {"default": "", "secret": False,
                               "description": "Test repo name under GRILL_OWN_GITHUB_ORG for GitHub-product drivers."},
    "GRILL_ENABLE_GITHUB_DRIVERS": {"default": "0", "secret": False,
                                    "description": "Must be 1 (with own-org config) before GitHub-product driver stubs will even attempt activation."},
    "GRILL_WEBHOOK_URL": {"default": "", "secret": False,
                          "description": "Generic webhook driver endpoint (your own venue only)."},
    "GRILL_WEBHOOK_TOKEN": {"default": "", "secret": True,
                            "description": "Bearer token sent to GRILL_WEBHOOK_URL."},
    "GRILL_LOG_LEVEL": {"default": "INFO", "secret": False,
                        "description": "Log level: DEBUG | INFO | WARNING | ERROR."},
    "GRILL_GITEA_URL": {"default": "", "secret": False,
                        "description": "Base URL of YOUR local Gitea venue (optional; file venue is the v1 default)."},
    "GRILL_GITEA_TOKEN": {"default": "", "secret": True,
                          "description": "API token for your own Gitea venue (optional)."},
    "GRILL_MAX_TRANSCRIPT_BYTES": {"default": "200000", "secret": False,
                                   "description": "Per-case transcript cap in evidence bundles (disk guardrail; truncated with a note)."},
}

LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}


def _parse_env_file(path: Path) -> dict:
    values = {}
    if not path.exists():
        return values
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        line = re.sub(r"^export\s+", "", line)
        if "=" not in line:
            continue
        key, _, raw_value = line.partition("=")
        val = raw_value.strip()
        if val.startswith(("'", '"')):
            # Only remove a matching pair; quoted spaces and # are literal.
            end = val.find(val[0], 1)
            if end > 0 and (not val[end + 1:].strip() or val[end + 1:].lstrip().startswith("#")):
                val = val[1:end]
        else:
            val = re.split(r"\s+#", raw_value, maxsplit=1)[0].strip()
        values[key.strip()] = val
    return values


def load_config(env_file=".env", environ=None) -> dict:
    """Resolve config: process env > .env file > registry default."""
    environ = os.environ if environ is None else environ
    file_values = _parse_env_file(Path(env_file))
    cfg = {}
    for name, spec in ENV_SPECS.items():
        if name in environ and environ[name] != "":
            cfg[name] = environ[name]
        elif name in file_values:
            cfg[name] = file_values[name]
        else:
            cfg[name] = spec["default"]
    # GOOGLE_API_KEY alias fallback for the Gemini key.
    if not cfg.get("GEMINI_API_KEY") and cfg.get("GOOGLE_API_KEY"):
        cfg["GEMINI_API_KEY"] = cfg["GOOGLE_API_KEY"]
    return cfg


def validate_config(cfg: dict) -> list[str]:
    """Return warnings; raise ConfigError on hard errors. Never prints secrets."""
    warnings = []
    try:
        port = int(cfg.get("GRILL_DASHBOARD_PORT") or 0)
        if not (1 <= port <= 65535):
            raise ValueError
    except (TypeError, ValueError, OverflowError):
        raise ConfigError("GRILL_DASHBOARD_PORT must be an integer 1-65535") from None
    try:
        budget = float(cfg.get("GRILL_BUDGET_USD", 0))
        if not math.isfinite(budget) or budget < 0:
            raise ValueError
    except (TypeError, ValueError, OverflowError):
        raise ConfigError("GRILL_BUDGET_USD must be a finite number >= 0") from None
    try:
        tol = float(cfg.get("GRILL_GATE_TOLERANCE", 0))
        if not (0.0 <= tol <= 1.0):
            raise ValueError
    except (TypeError, ValueError, OverflowError):
        raise ConfigError("GRILL_GATE_TOLERANCE must be between 0 and 1") from None
    try:
        if int(cfg.get("GRILL_MAX_TRANSCRIPT_BYTES", 200000)) < 0:
            raise ValueError
    except (TypeError, ValueError, OverflowError):
        raise ConfigError("GRILL_MAX_TRANSCRIPT_BYTES must be a nonnegative integer") from None
    host = cfg.get("GRILL_DASHBOARD_HOST") or "127.0.0.1"
    if host not in LOOPBACK_HOSTS:
        if str(cfg.get("GRILL_DASHBOARD_ALLOW_NONLOOPBACK")) == "1":
            warnings.append("non-loopback GRILL_DASHBOARD_HOST configured; use 127.0.0.1")
        else:
            raise ConfigError("refusing to bind dashboard to non-loopback host; set GRILL_DASHBOARD_HOST=127.0.0.1")
    return warnings


def get_float(cfg: dict, name: str, default: float) -> float:
    try:
        return float(cfg.get(name) or default)
    except (TypeError, ValueError):
        return default


def get_int(cfg: dict, name: str, default: int) -> int:
    try:
        return int(cfg.get(name) or default)
    except (TypeError, ValueError):
        return default
