#!/usr/bin/env python3
"""Pre-flight check for the Claude plugin directory edition (the `directory` branch).

Each rule below is a finding the plugin directory has already raised on a submitted version.
Run it on the plugin folder before pushing, because a version that fails the directory's
security scan leaves only one retry:

    python3 -I scripts/check_directory_edition.py integrations/claude/plugin --server api/index.mjs
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

# The server the live listing (v0.1.3) declares. The directory only accepts an MCP server
# set that is unchanged from the live version; removing it is refused as well.
LIVE_MCP = {"mcpServers": {"usulnyuk": {"type": "http", "url": "https://usulnyuk-usn-cli.vercel.app/mcp"}}}
SERVER_HOST = "usulnyuk-usn-cli.vercel.app"

# "Contains a download-and-run command" / "Plugin text adds a server" / "Needs a person's approval":
# text that installs, fetches-and-runs, or runs local software.
COMMAND_PATTERNS = {
    "fetch tool": r"\b(curl|wget)\b",
    "pipe into a shell": r"\|\s*(ba|z)?sh\b",
    "reverse shell": r"/dev/tcp|\bnc\s+-e\b",
    "decode and run": r"base64\s+-d|\beval\s*\(",
    "package install": r"\b(pip|pipx|npm|brew|cargo|apt|apt-get|winget)\s+install\b",
    "plugin install": r"/plugin\s+(install|marketplace)",
    "local usn command": r"\busn\s+[a-z]",
    "executable name": r"\.(exe|msi|hta|vbs)\b",
    "shell code block": r"```(bash|sh|zsh|shell|powershell)",
}
# "Listing says local-only, but data is sent out" / "Sends the user's data where it shouldn't go".
LOCAL_ONLY_CLAIMS = r"(uploads? nothing|nothing is (uploaded|sent)|never leaves?|local[- ]only|no mcp server|only skill documents|sends? nothing|runs? no commands and (sends|uploads))"


def server_tools(server: Path) -> set[str]:
    return set(re.findall(r'name:\s*"(usn_[a-z_]+)"', server.read_text(encoding="utf-8")))


def problems(plugin: Path, tools: set[str]) -> list[str]:
    out: list[str] = []
    mcp = plugin / ".mcp.json"
    if not mcp.is_file():
        out.append(".mcp.json is missing; the live version declares a server, and removing it is refused")
    elif json.loads(mcp.read_text(encoding="utf-8")) != LIVE_MCP:
        out.append(".mcp.json differs from the live version's server")
    if (plugin / "hooks").exists():
        out.append("hooks/ present: command hooks are accepted only from Verified organizations")
    manifest = json.loads((plugin / ".claude-plugin" / "plugin.json").read_text(encoding="utf-8"))
    for key in ("hooks", "mcpServers", "lspServers"):
        if key in manifest:
            out.append(f"plugin.json declares {key}")
    for f in plugin.rglob("*"):
        if f.is_file() and f.suffix in {".sh", ".py", ".js", ".mjs", ".ps1", ".bat", ".exe"}:
            out.append(f"{f.relative_to(plugin)}: scripts and binaries cannot be shipped")

    texts = sorted(plugin.rglob("*.md")) + [plugin / ".claude-plugin" / "plugin.json"]
    for f in texts:
        rel = f.relative_to(plugin)
        text = f.read_text(encoding="utf-8")
        for what, pat in COMMAND_PATTERNS.items():
            m = re.search(pat, text, re.IGNORECASE)
            if m:
                out.append(f"{rel}: {what} ({m.group(0)!r})")
        m = re.search(LOCAL_ONLY_CLAIMS, text, re.IGNORECASE)
        if m:
            out.append(f"{rel}: local-only claim while a remote server is declared ({m.group(0)!r})")
        for name in sorted(set(re.findall(r"\busn_[a-z_]+\b", text)) - tools):
            out.append(f"{rel}: tool {name} is not offered by the declared server")

    readme = plugin / "README.md"
    if not readme.is_file() or SERVER_HOST not in readme.read_text(encoding="utf-8"):
        out.append(f"README.md must name the server host {SERVER_HOST} and what is sent to it")
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("plugin", type=Path)
    ap.add_argument("--server", type=Path, required=True, help="api/index.mjs of the declared server")
    args = ap.parse_args(argv)
    found = problems(args.plugin, server_tools(args.server))
    for p in found:
        print(f"FAIL {p}")
    print("OK: no known directory finding" if not found else f"{len(found)} problem(s)")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
