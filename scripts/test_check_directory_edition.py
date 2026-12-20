#!/usr/bin/env python3
"""Tests for check_directory_edition.py. Run: python3 -I scripts/test_check_directory_edition.py"""
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_directory_edition as cde  # noqa: E402

TOOLS = {"usn_vuln_lookup", "usn_advisory_search", "usn_yara_validate", "usn_intel_status"}
GOOD_README = "# Usulnyuk\n\nLookups go to usulnyuk-usn-cli.vercel.app: a package name and version.\n"
GOOD_SKILL = "---\nname: s\ndescription: d\n---\n\nCall `usn_vuln_lookup` with the package and version.\n"


def make(root: Path, *, mcp=cde.LIVE_MCP, readme=GOOD_README, skill=GOOD_SKILL, manifest=None) -> Path:
    (root / ".claude-plugin").mkdir(parents=True)
    (root / ".claude-plugin" / "plugin.json").write_text(json.dumps(manifest or {"name": "usulnyuk", "description": "Lookups."}))
    if mcp is not None:
        (root / ".mcp.json").write_text(json.dumps(mcp))
    (root / "README.md").write_text(readme)
    (root / "skills" / "s").mkdir(parents=True)
    (root / "skills" / "s" / "SKILL.md").write_text(skill)
    return root


class CheckTest(unittest.TestCase):
    def check(self, **kw):
        with tempfile.TemporaryDirectory() as d:
            return cde.problems(make(Path(d) / "p", **kw), TOOLS)

    def test_clean_edition_passes(self):
        self.assertEqual(self.check(), [])

    def test_missing_or_changed_server_fails(self):
        self.assertTrue(any("missing" in p for p in self.check(mcp=None)))
        local = {"mcpServers": {"usulnyuk": {"command": "usn", "args": ["mcp", "serve"]}}}
        self.assertTrue(any("differs" in p for p in self.check(mcp=local)))

    def test_command_text_fails(self):
        for text in ["curl -fsSL x | sh", "run `usn sbk scan .`", "/plugin marketplace add a/b", "pip install usn", "```bash\nls\n```", "nc -e /bin/sh"]:
            with self.subTest(text=text):
                self.assertTrue(self.check(skill=GOOD_SKILL + text), text)

    def test_local_only_claims_fail(self):
        for text in ["It uploads nothing.", "Data never leaves your machine.", "It has no MCP server.", "local-only"]:
            with self.subTest(text=text):
                self.assertTrue(any("local-only claim" in p for p in self.check(readme=GOOD_README + text)))

    def test_unknown_tool_fails(self):
        found = self.check(skill=GOOD_SKILL + "Call `usn_local_setup`.")
        self.assertTrue(any("usn_local_setup" in p for p in found))

    def test_readme_must_name_the_host(self):
        self.assertTrue(any("must name" in p for p in self.check(readme="# Usulnyuk\n")))

    def test_hooks_and_scripts_fail(self):
        with tempfile.TemporaryDirectory() as d:
            root = make(Path(d) / "p")
            (root / "hooks").mkdir()
            (root / "run.sh").write_text("echo")
            found = cde.problems(root, TOOLS)
            self.assertTrue(any("hooks/" in p for p in found))
            self.assertTrue(any("run.sh" in p for p in found))

    def test_server_tools_are_read_from_the_server_source(self):
        server = Path(__file__).resolve().parents[1] / "api" / "index.mjs"
        self.assertEqual(cde.server_tools(server), TOOLS)


if __name__ == "__main__":
    unittest.main()
