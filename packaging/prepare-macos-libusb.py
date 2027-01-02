#!/usr/bin/env python3
"""Build the pinned universal2 libusb runtime before Tauri signs the app.

Source: https://github.com/libusb/libusb/releases/tag/v1.0.30
The official release API publishes the pinned SHA-256 below. The unmodified
source, LGPL license and this build script accompany every bundled runtime.
Rebuild from the bundled sources with:
  python3 prepare-macos-libusb.py --source-archive libusb-1.0.30.tar.bz2 --output-dir ~/libusb-rebuild
"""
from __future__ import annotations

import argparse
import contextlib
import fcntl
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import platform
import plistlib
import shlex
import shutil
import subprocess
import tarfile
import tempfile
import urllib.parse
import urllib.request

VERSION = "1.0.30"
ARCHIVE = f"libusb-{VERSION}.tar.bz2"
SOURCE_URL = f"https://github.com/libusb/libusb/releases/download/v{VERSION}/{ARCHIVE}"
SOURCE_SHA256 = "fea36f34f9156400209595e300840767ab1a385ede1dc7ee893015aea9c6dbaf"
SOURCE_BYTES = 656_112
INSTALL_NAME = "@rpath/libusb-1.0.dylib"
ARCHITECTURES = ("x86_64", "arm64")
MINIMUM_MACOS = {"x86_64": "10.15", "arm64": "11.0"}
ROOT = Path(__file__).resolve().parent.parent
STAGING = ROOT / "tauri/src-tauri/target/native-macos"


def run(args, **kwargs):
    return subprocess.run(args, check=True, **kwargs)


def output(args, **kwargs):
    return subprocess.check_output(args, text=True, **kwargs).strip()


def digest(path):
    hasher = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(128 * 1024), b""):
            hasher.update(chunk)
    return hasher.hexdigest()


def atomic_copy(source, target):
    target.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary = tempfile.mkstemp(prefix=f".{target.name}.", dir=target.parent)
    try:
        with os.fdopen(descriptor, "wb") as dest, source.open("rb") as src:
            shutil.copyfileobj(src, dest)
            dest.flush()
            os.fsync(dest.fileno())
        os.chmod(temporary, 0o644)
        os.replace(temporary, target)
    finally:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(temporary)


def allowed_source(url):
    parsed = urllib.parse.urlsplit(url)
    return (parsed.scheme == "https"
            and parsed.hostname in {"github.com", "release-assets.githubusercontent.com"}
            and parsed.port in {None, 443}
            and parsed.username is None and parsed.password is None
            and not parsed.fragment)


class OfficialReleaseRedirect(urllib.request.HTTPRedirectHandler):
    max_redirections = 4

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not allowed_source(newurl):
            raise RuntimeError("Blocked an unexpected libusb source redirect")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def fetch_source(path):
    if path.is_file() and path.stat().st_size == SOURCE_BYTES and digest(path) == SOURCE_SHA256:
        return
    request = urllib.request.Request(SOURCE_URL, headers={"User-Agent": "Aixnn-native-bundle"})
    opener = urllib.request.build_opener(OfficialReleaseRedirect())
    # urlopen's timeout applies to each socket operation. The small pinned
    # archive additionally has a strict byte count and a total time limit.
    import time
    started = time.monotonic()
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as temporary:
        temp_path = Path(temporary.name)
        try:
            with opener.open(request, timeout=15) as response:
                if response.status != 200 or not allowed_source(response.url):
                    raise RuntimeError("Unexpected libusb source response")
                length = 0
                while True:
                    chunk = response.read(64 * 1024)
                    if not chunk:
                        break
                    length += len(chunk)
                    if length > SOURCE_BYTES or time.monotonic() - started > 120:
                        raise RuntimeError("libusb source download exceeded its size/time limit")
                    temporary.write(chunk)
            temporary.flush()
            if length != SOURCE_BYTES or digest(temp_path) != SOURCE_SHA256:
                raise RuntimeError("libusb source SHA-256 or size verification failed")
            os.chmod(temp_path, 0o644)
            os.replace(temp_path, path)
        finally:
            temp_path.unlink(missing_ok=True)


def extract_source(archive, destination):
    """Extract regular files/directories only; no tar paths can escape."""
    with tarfile.open(archive, "r:bz2") as source:
        members = source.getmembers()
        if len(members) > 5000 or sum(member.size for member in members) > 32 * 1024 * 1024:
            raise RuntimeError("libusb source extraction exceeds limits")
        for member in members:
            path = PurePosixPath(member.name)
            if (path.is_absolute() or ".." in path.parts or not path.parts
                    or path.parts[0] != f"libusb-{VERSION}"
                    or not (member.isdir() or member.isfile())):
                raise RuntimeError(f"Unsafe libusb archive entry: {member.name}")
        for member in members:
            path = destination.joinpath(*PurePosixPath(member.name).parts)
            if member.isdir():
                path.mkdir(parents=True, exist_ok=True)
            else:
                path.parent.mkdir(parents=True, exist_ok=True)
                with source.extractfile(member) as src, path.open("xb") as dest:
                    shutil.copyfileobj(src, dest)
                path.chmod(0o755 if member.mode & 0o111 else 0o644)
                # Keep the official release's generated configure/Makefile.in
                # ordering. Fresh extraction timestamps can incorrectly make
                # make demand an unavailable maintainer-only automake version.
                os.utime(path, (member.mtime, member.mtime))
    return destination / f"libusb-{VERSION}"


def library_metadata(path):
    architectures = output(["/usr/bin/lipo", "-archs", str(path)]).split()
    if set(architectures) != set(ARCHITECTURES):
        raise RuntimeError(f"Expected universal2 libusb, got {architectures}")
    dependencies = set()
    for arch in ARCHITECTURES:
        identifiers = output(["/usr/bin/otool", "-arch", arch, "-D", str(path)]).splitlines()[1:]
        if identifiers != [INSTALL_NAME]:
            raise RuntimeError(f"Unexpected libusb install name: {identifiers}")
        lines = output(["/usr/bin/otool", "-arch", arch, "-L", str(path)]).splitlines()[1:]
        for line in lines:
            dependency = line.strip().split(" (compatibility version", 1)[0]
            if dependency == INSTALL_NAME:
                continue
            if not dependency.startswith(("/usr/lib/", "/System/Library/")):
                raise RuntimeError(f"libusb has a non-system dependency: {dependency}")
            dependencies.add(dependency)
        commands = output(["/usr/bin/otool", "-arch", arch, "-l", str(path)])
        minimum = MINIMUM_MACOS[arch]
        if f"minos {minimum}" not in commands and f"version {minimum}" not in commands:
            raise RuntimeError(f"libusb {arch} does not target macOS {minimum}")
    return {"architectures": list(ARCHITECTURES), "installName": INSTALL_NAME,
            "minimumMacOS": MINIMUM_MACOS, "dependencies": sorted(dependencies)}


def build_runtime(archive, directory, sdk, clang):
    source = extract_source(archive, directory)
    env = os.environ.copy()
    for key in list(env):
        if (key in {"CFLAGS", "CPPFLAGS", "CXXFLAGS", "LDFLAGS", "LIBS", "CPATH",
                    "C_INCLUDE_PATH", "CPLUS_INCLUDE_PATH", "OBJC_INCLUDE_PATH", "LIBRARY_PATH",
                    "ARCHFLAGS", "PKG_CONFIG_PATH", "PKG_CONFIG_LIBDIR", "CC", "CXX",
                    "CC_FOR_BUILD", "CONFIG_SITE"} or key.startswith("DYLD_")):
            env.pop(key, None)
    env.update({"SDKROOT": sdk,
                "CC": clang, "CONFIG_SITE": "/dev/null", "PKG_CONFIG": "/usr/bin/false"})
    build = output([str(source / "config.guess")])
    slices = []
    log = directory / "build.log"
    with log.open("w") as stream:
        for arch in ARCHITECTURES:
            build_dir = directory / f"build-{arch}"
            build_dir.mkdir()
            minimum = MINIMUM_MACOS[arch]
            flags = shlex.join(["-O2", "-arch", arch, "-isysroot", sdk,
                                f"-mmacosx-version-min={minimum}"])
            env.update({"CFLAGS": flags, "LDFLAGS": flags, "MACOSX_DEPLOYMENT_TARGET": minimum})
            host = "aarch64-apple-darwin" if arch == "arm64" else "x86_64-apple-darwin"
            run([str(source / "configure"), "--prefix=/usr", f"--host={host}", f"--build={build}",
                 "--enable-shared", "--disable-static", "--disable-dependency-tracking",
                 "--disable-tests-build", "--disable-examples-build"],
                cwd=build_dir, env=env, stdout=stream, stderr=subprocess.STDOUT)
            run(["/usr/bin/make", "-j4"], cwd=build_dir, env=env,
                stdout=stream, stderr=subprocess.STDOUT)
            library = build_dir / "libusb/.libs/libusb-1.0.0.dylib"
            if output(["/usr/bin/lipo", "-archs", str(library)]) != arch:
                raise RuntimeError(f"libusb did not cross-build the requested {arch} slice")
            slices.append(library)
    library = directory / "libusb-1.0.dylib"
    run(["/usr/bin/lipo", "-create", *map(str, slices), "-output", str(library)])
    run(["/usr/bin/install_name_tool", "-id", INSTALL_NAME, str(library)])
    return source, library


def prepare(staging=STAGING, source_archive=None):
    if platform.system() != "Darwin":
        raise RuntimeError("macOS libusb bundling requires the Apple SDK on a macOS builder")
    target = os.environ.get("TAURI_ENV_TARGET_TRIPLE")
    if target and target not in {"x86_64-apple-darwin", "aarch64-apple-darwin", "universal-apple-darwin"}:
        raise RuntimeError(f"Unexpected macOS bundle target: {target}")
    sdk = output(["/usr/bin/xcrun", "--sdk", "macosx", "--show-sdk-path"])
    clang = output(["/usr/bin/xcrun", "--sdk", "macosx", "--find", "clang"])
    sdk_version = output(["/usr/bin/xcrun", "--sdk", "macosx", "--show-sdk-version"])
    script = Path(__file__).resolve()
    recipe = {"version": VERSION, "sourceSha256": SOURCE_SHA256,
              "scriptSha256": digest(script), "sdkVersion": sdk_version,
              "compiler": output([clang, "--version"]).splitlines()[0],
              "minimumMacOS": MINIMUM_MACOS, "architectures": list(ARCHITECTURES)}
    key = hashlib.sha256(json.dumps(recipe, sort_keys=True).encode()).hexdigest()[:24]
    staging.mkdir(parents=True, exist_ok=True)
    # Universal output is identical for the x64 and ARM64 Tauri callers. Lock
    # cache creation and publish each complete file with rename, so simultaneous
    # target builds cannot observe half-written or wrong-architecture payloads.
    with (staging / "prepare.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        archive = staging / ARCHIVE
        if source_archive:
            if source_archive.stat().st_size != SOURCE_BYTES or digest(source_archive) != SOURCE_SHA256:
                raise RuntimeError("Local corresponding-source archive failed verification")
            atomic_copy(source_archive, archive)
        else:
            fetch_source(archive)
        cache = staging / "cache" / key
        library = cache / "libusb-1.0.dylib"
        if not all((cache / name).is_file() for name in ("libusb-1.0.dylib", "COPYING", "manifest.json")):
            if cache.exists():
                shutil.rmtree(cache)
            cache.parent.mkdir(exist_ok=True)
            with tempfile.TemporaryDirectory(prefix="libusb-build-", dir=cache.parent) as temporary:
                work = Path(temporary)
                try:
                    source, built = build_runtime(archive, work, sdk, clang)
                    metadata = library_metadata(built)
                except (RuntimeError, subprocess.CalledProcessError):
                    build_log = work / "build.log"
                    if build_log.exists():
                        atomic_copy(build_log, staging / "last-build.log")
                    raise
                cache.mkdir()
                atomic_copy(built, library)
                atomic_copy(source / "COPYING", cache / "COPYING")
                (cache / "manifest.json").write_text(json.dumps({**recipe, **metadata,
                    "sourceUrl": SOURCE_URL, "librarySha256": digest(library),
                    "license": "LGPL-2.1-or-later"}, indent=2) + "\n")
        metadata = library_metadata(library)
        manifest = json.loads((cache / "manifest.json").read_text())
        if manifest.get("librarySha256") != digest(library):
            raise RuntimeError("Cached universal2 libusb digest differs from its build manifest")
        resources = staging / "resources"
        resources.mkdir(exist_ok=True)
        atomic_copy(cache / "COPYING", resources / "COPYING")
        atomic_copy(archive, resources / ARCHIVE)
        atomic_copy(script, resources / script.name)
        atomic_copy(cache / "manifest.json", resources / "manifest.json")
        atomic_copy(library, staging / library.name)
    print(f"Bundled libusb {VERSION}: universal2 (x86_64 macOS 10.15+, arm64 macOS 11+)")


def verify_bundle(app):
    contents = app.resolve(strict=True) / "Contents"
    info = plistlib.loads((contents / "Info.plist").read_bytes())
    executable = contents / "MacOS" / info["CFBundleExecutable"]
    architectures = set(output(["/usr/bin/lipo", "-archs", str(executable)]).split())
    library = contents / "Frameworks/libusb-1.0.dylib"
    if library.is_symlink() or not library.is_file():
        raise RuntimeError("Application lacks its regular bundled libusb runtime")
    if not architectures.issubset(set(library_metadata(library)["architectures"])):
        raise RuntimeError("Bundled libusb does not contain every application architecture")
    resources = contents / "Resources/third-party/libusb"
    manifest = json.loads((resources / "manifest.json").read_text())
    if digest(resources / ARCHIVE) != SOURCE_SHA256 or manifest["sourceSha256"] != SOURCE_SHA256:
        raise RuntimeError("Bundled libusb corresponding source differs from the pinned release")
    if digest(resources / "prepare-macos-libusb.py") != manifest["scriptSha256"]:
        raise RuntimeError("Bundled libusb rebuild script differs from its build manifest")
    if not (resources / "COPYING").is_file():
        raise RuntimeError("Bundled libusb license is missing")
    run(["/usr/bin/codesign", "--verify", "--strict", str(library)])
    run(["/usr/bin/codesign", "--verify", "--deep", "--strict", str(app)])
    print(f"Verified bundled libusb {VERSION} and corresponding source: {app}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--verify-bundle", type=Path)
    parser.add_argument("--output-dir", type=Path, default=STAGING)
    parser.add_argument("--source-archive", type=Path)
    args = parser.parse_args()
    try:
        if args.verify_bundle:
            verify_bundle(args.verify_bundle)
        else:
            prepare(args.output_dir.resolve(), args.source_archive)
    except (OSError, RuntimeError, subprocess.CalledProcessError, ValueError) as error:
        parser.exit(1, f"macOS libusb bundle preparation failed: {error}\n")


if __name__ == "__main__":
    main()
