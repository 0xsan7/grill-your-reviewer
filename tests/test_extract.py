import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from grill.extract import ExtractError, extract_from_workflow

CLAUDE_ACTION = """\
name: Claude review
on: [pull_request]
jobs:
  review:
    runs-on: ubuntu-latest
    steps:
      - uses: anthropics/claude-code-action@v1
        with:
          prompt: "Review this PR for security issues"
          anthropic_api_key: ${{ secrets.ANTHROPIC_API_KEY }}
          claude_args: |
            --model claude-sonnet-4-5
            --allowedTools Read,Grep
"""

BASE_ACTION = """\
steps:
  - uses: anthropics/claude-code-base-action@beta
    with:
      prompt_file: .github/prompts/review.md
      settings: '{"model": "claude-opus-4-1-20250805"}'
      anthropic_api_key: ${{ secrets.ANTHROPIC_API_KEY }}
"""

UNSUPPORTED = """\
steps:
  - uses: actions/checkout@v4
  - run: echo hello
"""


class TestExtract(unittest.TestCase):
    def test_claude_code_action_prompt_and_model(self):
        r = extract_from_workflow(CLAUDE_ACTION)
        self.assertEqual(r["prompt"], "Review this PR for security issues")
        self.assertEqual(r["model"], "claude-sonnet-4-5")
        self.assertNotIn("secrets.ANTHROPIC_API_KEY", str(r))

    def test_base_action_prompt_file_and_settings_model(self):
        r = extract_from_workflow(BASE_ACTION)
        self.assertEqual(r["prompt_file"], ".github/prompts/review.md")
        self.assertEqual(r["model"], "claude-opus-4-1-20250805")

    def test_unsupported_workflow_fails_clearly(self):
        with self.assertRaises(ExtractError):
            extract_from_workflow(UNSUPPORTED)

    def test_cli_json_and_no_secret_echo(self):
        with tempfile.TemporaryDirectory() as td:
            wf = Path(td) / "review.yml"
            wf.write_text(CLAUDE_ACTION)
            p = subprocess.run([sys.executable, "-m", "grill.cli", "extract",
                                "--workflow", str(wf), "--format", "json"],
                               capture_output=True, text=True, cwd=Path(__file__).parent.parent)
            self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
            self.assertIn("claude-sonnet-4-5", p.stdout)
            self.assertNotIn("secrets.ANTHROPIC_API_KEY", p.stdout)


if __name__ == "__main__":
    unittest.main()
