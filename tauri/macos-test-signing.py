"""Select a signing identity for private macOS test bundles."""
import os
import re
import subprocess
import sys


def select_identity(output, requested):
    if requested == "-":
        return "-"
    identities = re.findall(r'^\s*\d+\) ([0-9A-Fa-f]{40}) "(Apple Development: [^"]+)"', output, re.M)
    matches = [fingerprint for fingerprint, name in identities
               if not requested or requested in (fingerprint, name)]
    if len(matches) == 1:
        return matches[0]
    if not requested and not identities:
        print("No Apple Development identity found. Ad-hoc updates may prompt again for Keychain access.", file=sys.stderr)
        return "-"
    raise SystemExit("Select one valid Apple Development identity with AIXNN_TEST_SIGNING_IDENTITY")


if __name__ == "__main__":
    requested = os.getenv("AIXNN_TEST_SIGNING_IDENTITY")
    output = "" if requested == "-" else subprocess.check_output(
        ["/usr/bin/security", "find-identity", "-v", "-p", "codesigning"], text=True)
    print(select_identity(output, requested))
