#!/usr/bin/env python3
"""Mirror official GitHub installers for the website. Never publish updater feeds."""
import argparse
import datetime as dt
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import tempfile
import urllib.request

REPO = "aixsolo/aixnn"
REPO_API = f"https://api.github.com/repos/{REPO}"
API = REPO_API + "/releases/latest"
SITE = "https://aixnn.com/downloads/"
PACKAGES = {
    "macos-arm64.dmg": ("macos", "aarch64", "AixNN_{}_aarch64.dmg"),
    "macos-x64.dmg": ("macos", "x86_64", "AixNN_{}_x64.dmg"),
    "windows-x64.exe": ("windows", "x86_64", "AixNN_{}_x64-setup.exe"),
    "linux-x64.deb": ("linux", "x86_64", "aixnn_{}_amd64.deb"),
    "android-arm64.apk": ("android", "aarch64", "AixNN_{}_arm64.apk"),
    "cli-linux-x64.tar.gz": ("cli", "x86_64", "AixNN-v{}-cli-linux-x64.tar.gz"),
}


def fetch(url):
    return urllib.request.urlopen(urllib.request.Request(url, headers={
        "User-Agent": "aixnn-site-release-sync",
    }), timeout=90)


def verify(source, size, digest, output=None):
    sha = hashlib.sha256()
    total = 0
    while chunk := source.read(1024 * 1024):
        total += len(chunk)
        if total > size:
            raise ValueError("Oversized package")
        sha.update(chunk)
        if output:
            output.write(chunk)
    if total != size or sha.hexdigest() != digest:
        raise ValueError("Package size or SHA-256 mismatch")


def number(version):
    return tuple(map(int, version.split(".")))


def publish(path, data, stage):
    if path.exists() and path.read_bytes() == data:
        return
    tmp = stage / path.name
    tmp.write_bytes(data)
    tmp.chmod(0o644)
    tmp.replace(path)


def sync(root, release, stage):
    tag = release["tag_name"]
    if release["draft"] or release["prerelease"] or not re.fullmatch(r"v\d+\.\d+\.\d+", tag):
        raise ValueError("Expected a stable vX.Y.Z release")
    version = tag[1:]
    date = release["published_at"]
    dt.datetime.strptime(date, "%Y-%m-%dT%H:%M:%SZ")
    assets = {a["name"]: a for a in release["assets"]}
    downloads = root / "downloads"
    stable = root / "releases/stable.json"
    extra = root / "releases/github.json"
    manifest = json.loads(stable.read_bytes())
    if manifest["schemaVersion"] != 1 or manifest["channel"] != "stable":
        raise ValueError("Unexpected website manifest")
    extras = json.loads(extra.read_bytes()) if extra.exists() else {}
    entries = manifest["releases"]
    before = len(entries)
    pending = []
    for suffix, (platform, arch, template) in PACKAGES.items():
        name = f"AixNN-{tag}-{suffix}"
        if name not in assets:
            continue  # Android and previously delayed builds may arrive later.
        asset = assets[name]
        digest = asset["digest"].removeprefix("sha256:")
        size = asset["size"]
        if not re.fullmatch("[0-9a-f]{64}", digest) or not 0 < size <= 1024**3:
            raise ValueError(f"Invalid GitHub metadata for {name}")
        filename = template.format(version)
        target = downloads / filename
        info = dict(version=version, sizeBytes=size, sha256=digest)
        if platform in ("android", "cli"):
            old = extras.get(platform)
            if old and number(old["version"]) > number(version):
                continue
            extras[platform] = dict(info, url="/downloads/" + filename)
        else:
            previous = [e for e in entries if (e["platform"], e["architecture"]) == (platform, arch)]
            if any(number(e["version"].split("-")[0].split("+")[0]) > number(version) for e in previous):
                continue
            old = next((e for e in previous if e["version"] == version), None)
            if not old:
                entries.append(dict(info, platform=platform, architecture=arch, url=SITE + filename,
                                    publishedAt=date, status="published", codeSigning="unverified",
                                    notarization="unavailable", knownLimitations=[],
                                    updaterPayloadUrl=None, updaterSignatureUrl=None))
        if old and old["version"] == version and old["sha256"] != digest:
            raise ValueError(f"Refusing changed release: {name}")
        if target.is_symlink():
            raise ValueError(f"Linked download: {filename}")
        if target.exists():
            with target.open("rb") as source:
                verify(source, size, digest)
        else:
            url = f"https://github.com/{REPO}/releases/download/{tag}/{name}"
            with fetch(url) as source, (stage / filename).open("wb") as output:
                verify(source, size, digest, output)
        pending.append((target, digest))
    if not pending:
        print(f"{tag}: no applicable packages")
        return
    for target, digest in pending:
        tmp = stage / target.name
        if tmp.exists():
            tmp.chmod(0o644)
            os.link(tmp, target)
        publish(target.with_name(target.name + ".sha256"), f"{digest}  {target.name}\n".encode(), stage)
    if extras:
        publish(extra, (json.dumps(extras, indent=2) + "\n").encode(), stage)
    if len(entries) > before:
        manifest["generatedAt"] = dt.datetime.now(dt.timezone.utc).isoformat().replace("+00:00", "Z")
        publish(stable, (json.dumps(manifest, indent=2) + "\n").encode(), stage)
    print(f"{tag}: verified {len(pending)} packages, added {len(entries)-before} desktop entries")


def main(root):
    print(dt.datetime.now(dt.timezone.utc).isoformat(), flush=True)
    try:
        with fetch(REPO_API) as response:
            stars = json.load(response)["stargazers_count"]
        if type(stars) is not int or stars < 0:
            raise ValueError("Invalid GitHub star count")
        with tempfile.TemporaryDirectory(dir=root / "releases") as stage:
            publish(root / "releases/repo.json", json.dumps({"stars": stars}).encode(), Path(stage))
        print(f"GitHub stars: {stars}")
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print(f"Keeping previous star count: {exc}")
    with fetch(API) as response:
        release = json.load(response)
    with (root / "releases/.manual-downloads.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        with tempfile.TemporaryDirectory(dir=root / "releases", prefix=".aixnn-sync-") as stage:
            sync(root, release, Path(stage))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    main(parser.parse_args().root)
