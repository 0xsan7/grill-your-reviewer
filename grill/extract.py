"""Extract reviewer prompt/model config from AI-review workflow files.

Supports the common shapes (verified against upstream docs 2026-12-15):
- ``anthropics/claude-code-action`` steps: ``prompt`` input, model via
  ``claude_args: --model <id>``.
- ``anthropics/claude-code-base-action`` steps: ``prompt`` / ``prompt_file``
  inputs, model via ``claude_args`` or ``settings`` JSON ``model`` key.

Stdlib-only indentation parser for the ``with:`` block (no YAML dependency).
Credential-shaped inputs (api keys/tokens) are never read or echoed.
Unsupported files fail with a clear message instead of guessing.
"""
from __future__ import annotations

import json
import re

SUPPORTED_USES = ("claude-code-action", "claude-code-base-action")


class ExtractError(ValueError):
    pass


def _parse_steps(text: str) -> list[dict]:
    steps = []
    current = None
    with_indent = None
    block_key = None
    block_lines: list[str] = []
    block_indent = None

    def flush_block():
        nonlocal block_key, block_lines, block_indent
        if block_key is not None and current is not None:
            current["with"][block_key] = "\n".join(block_lines).strip()
        block_key, block_lines, block_indent = None, [], None

    for raw in text.splitlines():
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        stripped = raw.lstrip()
        indent = len(raw) - len(stripped)
        if block_key is not None:
            if block_indent is None:
                block_indent = indent
            if indent >= block_indent:
                block_lines.append(stripped)
                continue
            flush_block()
        m_uses = re.match(r"-\s*uses:\s*(\S+)", stripped)
        if m_uses:
            flush_block()
            current = {"uses": m_uses.group(1), "with": {}}
            steps.append(current)
            with_indent = None
            continue
        m_with = re.match(r"with:\s*$", stripped)
        if m_with and current is not None:
            with_indent = indent
            continue
        if with_indent is not None and indent > with_indent and current is not None:
            if ":" not in stripped:
                continue
            key, _, value = stripped.partition(":")
            key = key.strip()
            value = value.strip()
            if value in ("|", ">", "|-", ">-"):
                block_key, block_lines, block_indent = key, [], None
            elif key:
                current["with"][key] = value.strip("\"'")
            continue
        if indent == 0:
            with_indent = None
    flush_block()
    return steps


def _model_from_claude_args(claude_args: str) -> str:
    m = re.search(r"--model[=\s]+([^\s\"']+)", claude_args or "")
    return m.group(1) if m else ""


def _model_from_settings(settings: str) -> str:
    try:
        data = json.loads(settings)
    except (ValueError, TypeError):
        return ""
    return str(data.get("model", "")) if isinstance(data, dict) else ""


def extract_from_workflow(text: str) -> dict:
    """Return the first supported reviewer step's prompt/model config."""
    for step in _parse_steps(text):
        uses = step["uses"]
        if not any(marker in uses for marker in SUPPORTED_USES):
            continue
        w = step["with"]
        model = _model_from_claude_args(w.get("claude_args", "")) or _model_from_settings(w.get("settings", ""))
        return {
            "found": True,
            "uses": uses,
            "prompt": w.get("prompt", ""),
            "prompt_file": w.get("prompt_file", ""),
            "model": model,
            "claude_args": w.get("claude_args", ""),
        }
    raise ExtractError(
        "no supported AI-review step found (looked for anthropics/claude-code-action "
        "or anthropics/claude-code-base-action `uses:` steps); unsupported formats "
        "must be mapped by hand (see docs/preregistration.md Section E)"
    )
