"""Tests for build_mcpb.py. Run: python3 -I scripts/test_build_mcpb.py"""

import hashlib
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
import build_mcpb as m  # noqa: E402
import build_plugin_zips as p  # noqa: E402

REPO = os.path.dirname(HERE)


def fake_bins():
    d = tempfile.mkdtemp()
    for asset in m.BINARIES.values():
        with open(os.path.join(d, asset), "wb") as f:
            f.write(b"bin:" + asset.encode())
    return d


class Bundle(unittest.TestCase):
    def setUp(self):
        self.bins = fake_bins()
        self.addCleanup(shutil.rmtree, self.bins)

    def zip(self):
        return zipfile.ZipFile(io.BytesIO(m.build(REPO, self.bins)))

    def test_layout_and_executable_bits(self):
        z = self.zip()
        names = z.namelist()
        self.assertIn("manifest.json", names)
        self.assertIn("LICENSE", names)
        for asset in m.BINARIES.values():
            info = z.getinfo("server/" + asset)
            self.assertEqual((info.external_attr >> 16) & 0o777, 0o755, asset)
            self.assertEqual(z.read(info), b"bin:" + asset.encode())

    def test_every_platform_command_is_in_the_bundle(self):
        z = self.zip()
        man = json.loads(z.read("manifest.json"))
        cfg = man["server"]["mcp_config"]
        commands = {"default": cfg["command"]}
        commands.update({k: v["command"] for k, v in cfg["platform_overrides"].items()})
        self.assertEqual(set(cfg["platform_overrides"]), set(m.BINARIES) - {"linux"})
        self.assertEqual(set(man["compatibility"]["platforms"]), set(m.BINARIES))
        prefix = "${__dirname}/"
        for plat, cmd in commands.items():
            self.assertTrue(cmd.startswith(prefix), (plat, cmd))
            self.assertIn(cmd[len(prefix):], z.namelist(), plat)
        self.assertIn(man["server"]["entry_point"], z.namelist())
        self.assertEqual(cfg["args"][:2], ["mcp", "serve"])
        self.assertIn("readonly", cfg["args"])

    def test_reproducible(self):
        self.assertEqual(m.build(REPO, self.bins), m.build(REPO, self.bins))

    def test_missing_binary_is_an_error(self):
        os.remove(os.path.join(self.bins, m.BINARIES["win32"]))
        with self.assertRaises(SystemExit):
            m.build(REPO, self.bins)


class ServerJson(unittest.TestCase):
    def test_points_at_the_tagged_bundle(self):
        ver = p.workspace_version(REPO)
        data = b"bundle"
        sj = m.server_json(REPO, "v" + ver, data)
        self.assertEqual(sj["version"], ver)
        (pkg,) = sj["packages"]
        self.assertEqual(pkg["registryType"], "mcpb")
        self.assertEqual(
            pkg["identifier"],
            f"https://github.com/arer90/usulnyuk/releases/download/v{ver}/{m.BUNDLE}",
        )
        self.assertIn("mcp", pkg["identifier"])  # registry rule for mcpb URLs
        self.assertEqual(pkg["fileSha256"], hashlib.sha256(data).hexdigest())
        self.assertEqual(pkg["transport"], {"type": "stdio"})
        self.assertEqual(sj["name"], "io.github.arer90/usulnyuk")

    def test_tag_must_match_the_workspace(self):
        with self.assertRaises(SystemExit):
            m.server_json(REPO, "v9.9.9", b"x")

    def test_manifest_version_is_checked(self):
        self.assertIn(m.MANIFEST, p.MANIFESTS)
        self.assertEqual(p.version_problems(REPO), [])


if __name__ == "__main__":
    unittest.main()
