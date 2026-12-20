#!/usr/bin/env python3
"""Build the Claude, ChatGPT and Gemini plugin zips from their source folders.

  python3 -I scripts/build_plugin_zips.py [--out-dir DIR]   # write the zips (default dist/plugins)
  python3 -I scripts/build_plugin_zips.py --check           # only check versions and skill copies

The zips are release assets (release.yml attaches them), not tracked files. They are
byte-for-byte reproducible (sorted entries, fixed timestamps and modes). Every plugin manifest
must carry the workspace version from Cargo.toml; building refuses otherwise.
"""

import io
import json
import os
import re
import sys
import zipfile
from collections import namedtuple

Target = namedtuple("Target", "name src out prefix extra")

TARGETS = [
    Target("claude", "integrations/claude/plugin", "usulnyuk-claude-plugin.zip", "usulnyuk/", {}),
    Target("chatgpt", "integrations/chatgpt/plugin", "usulnyuk-chatgpt-plugin.zip", "usulnyuk/", {}),
    # Gemini CLI reads gemini-extension.json and its GEMINI.md context file from the archive root;
    # the context is the universal skill that `usn setup-ai` also installs.
    Target("gemini", "integrations/gemini", "usulnyuk-gemini-extension.zip", "",
           {"LICENSE": "LICENSE", "GEMINI.md": "integrations/skill/SKILL.md"}),
]

MANIFESTS = [
    ".claude-plugin/plugin.json",
    "integrations/claude/plugin/.claude-plugin/plugin.json",
    "integrations/chatgpt/plugin/plugin.json",
    "gemini-extension.json",
    "integrations/gemini/gemini-extension.json",
    "integrations/mcpb/manifest.json",
]

# The repository root is itself installable as a Claude plugin; its skills must be the plugin's.
ROOT_SKILLS = "skills"
PLUGIN_SKILLS = "integrations/claude/plugin/skills"

SKIP = (".DS_Store", "Thumbs.db")
FIXED_TIME = (2026, 1, 1, 0, 0, 0)


def files_of(repo, t):
    """(name in zip, path on disk), sorted by name."""
    out = {}
    src = os.path.join(repo, t.src)
    for root, dirs, files in os.walk(src):
        dirs.sort()
        for f in files:
            if f in SKIP or f.endswith(".zip"):
                continue
            path = os.path.join(root, f)
            out[t.prefix + os.path.relpath(path, src).replace(os.sep, "/")] = path
    for name, rel in t.extra.items():
        out[t.prefix + name] = os.path.join(repo, rel)
    return sorted(out.items())


def build(repo, t):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, path in files_of(repo, t):
            info = zipfile.ZipInfo(name, FIXED_TIME)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            info.create_system = 3  # unix, so the mode above is read the same everywhere
            with open(path, "rb") as f:
                z.writestr(info, f.read())
    return buf.getvalue()


def workspace_version(repo):
    with open(os.path.join(repo, "Cargo.toml"), encoding="utf-8") as f:
        m = re.search(r'^\[workspace\.package\][^\[]*?^version\s*=\s*"([^"]+)"', f.read(), re.M | re.S)
    if not m:
        raise SystemExit("no [workspace.package] version in Cargo.toml")
    return m.group(1)


def version_problems(repo):
    want = workspace_version(repo)
    problems = []
    for rel in MANIFESTS:
        with open(os.path.join(repo, rel), encoding="utf-8") as f:
            got = json.load(f).get("version")
        if got != want:
            problems.append(f"{rel}: version {got!r}, Cargo.toml has {want!r}")
    return problems


MARKETPLACE = ".claude-plugin/marketplace.json"


def marketplace_problems(repo):
    """The GitHub marketplace must install the full Claude plugin at the workspace version."""
    with open(os.path.join(repo, MARKETPLACE), encoding="utf-8") as f:
        plugins = json.load(f)["plugins"]
    problems = []
    for e in plugins:
        src = e["source"]
        manifest = os.path.join(repo, src, ".claude-plugin", "plugin.json")
        if not src.startswith("./") or ".." in src or not os.path.isfile(manifest):
            problems.append(f"{MARKETPLACE}: {e['name']}: source {src!r} is not a plugin in this repo")
            continue
        with open(manifest, encoding="utf-8") as f:
            name = json.load(f).get("name")
        if name != e["name"]:
            problems.append(f"{MARKETPLACE}: entry {e['name']!r} installs plugin {name!r}")
        if e.get("version") != workspace_version(repo):
            problems.append(f"{MARKETPLACE}: {e['name']}: version {e.get('version')!r}")
    return problems


def _tree(root):
    out = {}
    for d, dirs, files in os.walk(root):
        dirs.sort()
        for f in files:
            if f not in SKIP:
                path = os.path.join(d, f)
                out[os.path.relpath(path, root).replace(os.sep, "/")] = path
    return out


def skill_drift(repo):
    """Differences between the root skills/ and the Claude plugin's skills/."""
    a, b = _tree(os.path.join(repo, ROOT_SKILLS)), _tree(os.path.join(repo, PLUGIN_SKILLS))
    problems = []
    for name in sorted(set(a) | set(b)):
        if name not in a or name not in b:
            problems.append(f"{ROOT_SKILLS}/{name} and {PLUGIN_SKILLS}/{name}: only one exists")
        elif open(a[name], "rb").read() != open(b[name], "rb").read():
            problems.append(f"{ROOT_SKILLS}/{name} differs from {PLUGIN_SKILLS}/{name}")
    return problems


def main(argv):
    import argparse

    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true", help="only check manifest versions")
    ap.add_argument("--out-dir", default="dist/plugins")
    args = ap.parse_args(argv)
    repo = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    problems = version_problems(repo) + skill_drift(repo) + marketplace_problems(repo)
    for p in problems:
        print(f"error: {p}", file=sys.stderr)
    if problems or args.check:
        return 1 if problems else 0
    out_dir = os.path.join(repo, args.out_dir)
    os.makedirs(out_dir, exist_ok=True)
    for t in TARGETS:
        data = build(repo, t)
        out = os.path.join(out_dir, t.out)
        with open(out, "wb") as f:
            f.write(data)
        print(f"wrote {os.path.relpath(out, repo)} ({len(data)} bytes)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
