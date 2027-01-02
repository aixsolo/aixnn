#!/usr/bin/env python3
"""Stage the exact built ELF for dpkg ownership; never install or run it."""
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
BUNDLE_PREFIX = b"__TAURI_BUNDLE_TYPE_VAR_"


def debian_helper_bytes(content):
    unknown = BUNDLE_PREFIX + b"UNK"
    if unknown not in content and any(BUNDLE_PREFIX + suffix in content for suffix in
                                      (b"DEB", b"APP", b"RPM", b"MSI", b"NSS")):
        # An interrupted Tauri bundle can leave the source patched. Tauri
        # itself only searches UNK, so it cannot safely reclassify that ELF.
        # Known strings may also be runtime comparison constants: never
        # rewrite them by guessing which one is the metadata variable.
        raise SystemExit("Linux app ELF already has bundle metadata but no unpatched Tauri marker; run cargo clean -p aixnn for this build target, or delete this built ELF, then rebuild the app before bundling again")
    return content.replace(unknown, BUNDLE_PREFIX + b"DEB", 1)


def prepare(root=ROOT, environ=None):
    env = os.environ if environ is None else environ
    tauri = root / "tauri/src-tauri"
    if env.get("TAURI_ENV_PLATFORM") != "linux":
        raise SystemExit("Linux USB bundle preparation requires the Tauri Linux hook environment")
    binary = env.get("AIXNN_LINUX_BUNDLE_BINARY")
    if binary:
        source = Path(binary)
        if not source.is_absolute():
            raise SystemExit("AIXNN_LINUX_BUNDLE_BINARY must be an absolute path to this build's ELF")
    else:
        metadata = json.loads(subprocess.check_output(
            ["cargo", "metadata", "--format-version", "1", "--no-deps", "--offline"], cwd=tauri))
        target = Path(metadata["target_directory"])
        profile = "debug" if env.get("TAURI_ENV_DEBUG") == "true" else "release"
        candidates = [target / profile / "aixnn", target / env["TAURI_ENV_TARGET_TRIPLE"] / profile / "aixnn"]
        candidates = [entry for entry in candidates if entry.exists()]
        if len(candidates) != 1:
            raise SystemExit("Set AIXNN_LINUX_BUNDLE_BINARY to the exact built ELF; target paths are missing or ambiguous")
        source = candidates[0]
    if source.is_symlink() or not source.is_file() or not source.stat().st_mode & 0o111:
        raise SystemExit("USB helper source must be a regular executable ELF, not a symlink")
    with source.open("rb") as stream:
        header = stream.read(20)
    machine = {"x86_64": 62, "aarch64": 183}.get(env.get("TAURI_ENV_ARCH"))
    if (len(header) != 20 or header[:6] != b"\x7fELF\x02\x01" or machine is None
            or struct.unpack_from("<H", header, 18)[0] != machine):
        raise SystemExit("USB helper source must match the Tauri Linux target architecture")
    content = debian_helper_bytes(source.read_bytes())
    destination = tauri / "target/linux-usb-bundle"
    for path in (tauri / "target", destination):
        if path.is_symlink():
            raise SystemExit(f"Linked USB bundle staging directory: {path}")
        path.mkdir(exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=destination, prefix=".helper-", delete=False) as stream:
        temporary = Path(stream.name)
    try:
        # Tauri 2.11 patches the app's first bundle-type marker *after* this
        # hook. The helper is a DEB-owned copy, so apply that same metadata
        # patch here to keep it byte-identical to the app inside the DEB.
        temporary.write_bytes(content)
        temporary.chmod(0o755)
        temporary.replace(destination / "aixnn-usb-helper")
    finally:
        temporary.unlink(missing_ok=True)
    print(f"Staged Linux USB helper from {source}; dpkg will own the helper and PolicyKit action")


if __name__ == "__main__":
    prepare()
