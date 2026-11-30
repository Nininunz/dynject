#!/usr/bin/env python3
"""Build the exact v1 archive and unsigned manifest; build.sh signs the bytes."""
import hashlib
import json
from pathlib import Path
import re
import stat
import sys
import zipfile

FILES = (
    "dynjectd",
    "dynject_loader",
    "amfid_state",
    "com.dynject.dynjectd.plist",
    "dynjectd.conf.example",
    "LICENSE",
)
EXECUTABLES = frozenset(("dynjectd", "dynject_loader", "amfid_state"))


def semver(value):
    pieces = value.split("-", 1)
    core = pieces[0].split(".")
    if len(core) != 3 or any(not re.fullmatch(r"0|[1-9][0-9]*", p) for p in core):
        raise ValueError(f"invalid semver: {value}")
    if len(pieces) == 2:
        ids = pieces[1].split(".")
        if any(not re.fullmatch(r"[0-9A-Za-z-]+", p) or
               (p.isdecimal() and len(p) > 1 and p[0] == "0") for p in ids):
            raise ValueError(f"invalid semver prerelease: {value}")
    if "+" in value:
        raise ValueError("build metadata is not supported")
    return value


def digest(data):
    return hashlib.sha256(data).hexdigest()


def main():
    if len(sys.argv) != 7:
        raise ValueError("usage: package.py VERSION MIN_WORKBENCH MACOS_BUILD SOURCE_COMMIT FILES_DIR ASSETS_DIR")
    version, minimum, build, commit, files_dir, assets_dir = sys.argv[1:]
    semver(version)
    semver(minimum)
    if not re.fullmatch(r"[0-9]{2}[A-Z][0-9A-Za-z]+", build):
        raise ValueError("invalid macOS build")
    if not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise ValueError("source commit must be a full lowercase SHA-1")
    source = Path(files_dir)
    assets = Path(assets_dir)
    if not assets.is_dir() or list(assets.iterdir()):
        raise ValueError("assets directory must exist and be empty")
    payload = {}
    for name in FILES:
        path = source / name
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_size > 32 * 1024 * 1024:
            raise ValueError(f"not a bounded regular file: {name}")
        data = path.read_bytes()
        if len(data) > 32 * 1024 * 1024:
            raise ValueError(f"file grew beyond limit: {name}")
        payload[name] = data
    if sum(map(len, payload.values())) > 128 * 1024 * 1024:
        raise ValueError("unpacked package exceeds 128 MiB")
    archive_name = f"dynject-engine-{version}-{build}-arm64e.zip"
    archive_path = assets / archive_name
    with zipfile.ZipFile(archive_path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9,
                         allowZip64=False) as archive:
        for name in FILES:
            entry = zipfile.ZipInfo(f"dynject-engine/{name}", date_time=(1980, 1, 1, 0, 0, 0))
            entry.create_system = 3
            entry.external_attr = (0o100755 if name in EXECUTABLES else 0o100644) << 16
            archive.writestr(entry, payload[name], compress_type=zipfile.ZIP_DEFLATED, compresslevel=9)
    archive_data = archive_path.read_bytes()
    if len(archive_data) > 64 * 1024 * 1024:
        raise ValueError("compressed package exceeds 64 MiB")
    manifest = {
        "formatVersion": 1,
        "product": "dynject-engine",
        "version": version,
        "sourceCommit": commit,
        "minimumWorkbenchVersion": minimum,
        "platform": {"macOSBuild": build, "architecture": "arm64e"},
        "archive": {"name": archive_name, "size": len(archive_data), "sha256": digest(archive_data)},
        "files": {name: digest(data) for name, data in payload.items()},
    }
    manifest_data = (json.dumps(manifest, sort_keys=True, indent=2) + "\n").encode("utf-8")
    if len(manifest_data) > 64 * 1024:
        raise ValueError("manifest exceeds 64 KiB")
    (assets / "dynject-engine.json").write_bytes(manifest_data)
    print(f"archive: {archive_name} ({len(archive_data)} bytes, sha256 {digest(archive_data)})")
    print(f"source: {commit}; macOS build: {build}; minimum Workbench: {minimum}")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, zipfile.BadZipFile) as error:
        print(f"release package: {error}", file=sys.stderr)
        sys.exit(1)
