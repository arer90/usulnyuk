"""Build the MCP bundle (`usulnyuk-mcp.mcpb`) and the registry `server.json` for a release.

The bundle holds integrations/mcpb/manifest.json, LICENSE and the three release binaries; the
manifest picks the binary for the user's platform. server.json is the repository's copy with
its version and package set to this tag's bundle, so `mcp-publisher publish` can use it as is.

Run: python3 -I scripts/build_mcpb.py --bin-dir dist --out-dir dist --tag v0.4.0
"""

import hashlib
import io
import json
import os
import sys
import zipfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from build_plugin_zips import FIXED_TIME, workspace_version  # noqa: E402

MANIFEST = "integrations/mcpb/manifest.json"
BUNDLE = "usulnyuk-mcp.mcpb"
RELEASE_URL = "https://github.com/arer90/usulnyuk/releases/download"
BINARIES = {
    "darwin": "usn-macos-aarch64",
    "linux": "usn-linux-x86_64-musl",
    "win32": "usn-windows-x86_64.exe",
}


def _add(z, name, data, mode):
    info = zipfile.ZipInfo(name, FIXED_TIME)
    info.compress_type = zipfile.ZIP_DEFLATED
    info.external_attr = mode << 16
    info.create_system = 3  # unix, so the mode is read the same everywhere
    z.writestr(info, data)


def build(repo, bin_dir):
    files = []
    for asset in sorted(BINARIES.values()):
        path = os.path.join(bin_dir, asset)
        if not os.path.isfile(path):
            raise SystemExit(f"missing release binary: {path}")
        files.append(("server/" + asset, path, 0o755))
    files += [("manifest.json", os.path.join(repo, MANIFEST), 0o644),
              ("LICENSE", os.path.join(repo, "LICENSE"), 0o644)]
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, path, mode in sorted(files):
            with open(path, "rb") as f:
                _add(z, name, f.read(), mode)
    return buf.getvalue()


def server_json(repo, tag, bundle):
    version = workspace_version(repo)
    if tag != "v" + version:
        raise SystemExit(f"tag {tag} does not match Cargo.toml version {version}")
    with open(os.path.join(repo, "server.json"), encoding="utf-8") as f:
        sj = json.load(f)
    sj["version"] = version
    sj["packages"] = [{
        "registryType": "mcpb",
        "identifier": f"{RELEASE_URL}/{tag}/{BUNDLE}",
        "fileSha256": hashlib.sha256(bundle).hexdigest(),
        "transport": {"type": "stdio"},
    }]
    return sj


def main(argv):
    import argparse

    ap = argparse.ArgumentParser()
    ap.add_argument("--bin-dir", required=True, help="folder with the three release binaries")
    ap.add_argument("--out-dir", required=True)
    ap.add_argument("--tag", required=True, help="release tag, e.g. v0.4.0")
    a = ap.parse_args(argv)
    repo = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    bundle = build(repo, a.bin_dir)
    sj = server_json(repo, a.tag, bundle)
    os.makedirs(a.out_dir, exist_ok=True)
    with open(os.path.join(a.out_dir, BUNDLE), "wb") as f:
        f.write(bundle)
    with open(os.path.join(a.out_dir, "server.json"), "w", encoding="utf-8") as f:
        json.dump(sj, f, indent=2, ensure_ascii=False)
        f.write("\n")
    print(f"{BUNDLE}: {len(bundle)} bytes, sha256 {sj['packages'][0]['fileSha256']}")


if __name__ == "__main__":
    main(sys.argv[1:])
