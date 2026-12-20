"""Tests for build_plugin_zips.py. Run: python3 -I scripts/test_build_plugin_zips.py"""

import io
import json
import os
import shutil
import sys
import tempfile
import unittest
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import build_plugin_zips as b  # noqa: E402

REPO = os.path.dirname(HERE)


class RealRepo(unittest.TestCase):
    def test_zips_are_reproducible(self):
        for t in b.TARGETS:
            self.assertEqual(b.build(REPO, t), b.build(REPO, t), t.name)

    def test_layouts(self):
        names = {t.name: zipfile.ZipFile(io.BytesIO(b.build(REPO, t))).namelist() for t in b.TARGETS}
        self.assertIn("usulnyuk/.claude-plugin/plugin.json", names["claude"])
        self.assertIn("usulnyuk/hooks/hooks.json", names["claude"])
        self.assertIn("usulnyuk/plugin.json", names["chatgpt"])
        self.assertIn("usulnyuk/mcp.json", names["chatgpt"])
        self.assertIn("gemini-extension.json", names["gemini"])
        self.assertIn("LICENSE", names["gemini"])
        self.assertIn("GEMINI.md", names["gemini"])
        self.assertIn("usulnyuk/skills/sbk-scan-audit/SKILL.md", names["claude"])
        for n in sum(names.values(), []):
            self.assertFalse(n.endswith(".zip") or ".DS_Store" in n, n)

    def test_versions_match_the_workspace(self):
        self.assertEqual(b.version_problems(REPO), [])

    def test_marketplace_installs_the_full_claude_plugin(self):
        self.assertEqual(b.marketplace_problems(REPO), [])
        with open(os.path.join(REPO, b.MARKETPLACE), encoding="utf-8") as f:
            (entry,) = json.load(f)["plugins"]
        src = os.path.join(REPO, entry["source"])
        for rel in (".claude-plugin/plugin.json", "hooks/hooks.json", ".mcp.json"):
            self.assertTrue(os.path.isfile(os.path.join(src, rel)), rel)

    def test_root_skills_match_the_claude_plugin(self):
        self.assertEqual(b.skill_drift(REPO), [])


class Drift(unittest.TestCase):
    def test_an_edited_root_skill_is_reported(self):
        with tempfile.TemporaryDirectory() as d:
            for rel in (b.ROOT_SKILLS, b.PLUGIN_SKILLS):
                shutil.copytree(os.path.join(REPO, rel), os.path.join(d, rel))
            with open(os.path.join(d, b.ROOT_SKILLS, "sbk-firewall", "SKILL.md"), "a") as f:
                f.write("drift\n")
            os.remove(os.path.join(d, b.ROOT_SKILLS, "hwn-redteam", "SKILL.md"))
            got = b.skill_drift(d)
            self.assertEqual(len(got), 2, got)


class Mismatch(unittest.TestCase):
    def test_a_stale_manifest_version_is_reported(self):
        with tempfile.TemporaryDirectory() as d:
            for rel in b.MANIFESTS + ["Cargo.toml"]:
                os.makedirs(os.path.dirname(os.path.join(d, rel)) or d, exist_ok=True)
                shutil.copy(os.path.join(REPO, rel), os.path.join(d, rel))
            p = os.path.join(d, b.MANIFESTS[0])
            with open(p) as f:
                m = json.load(f)
            m["version"] = "0.0.1"
            with open(p, "w") as f:
                json.dump(m, f)
            problems = b.version_problems(d)
            self.assertEqual(len(problems), 1)
            self.assertIn(b.MANIFESTS[0], problems[0])


if __name__ == "__main__":
    unittest.main()
