import hashlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import sync_github_release as mirror


class ReleaseTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        (self.root / "downloads").mkdir()
        (self.root / "releases").mkdir()
        self.stable = self.root / "releases/stable.json"
        self.stable.write_text('{"schemaVersion":1,"channel":"stable","releases":[]}')
        self.extra = self.root / "releases/github.json"

    def run_sync(self, tag="v1.2.3", corrupt=False):
        assets = []
        for suffix in mirror.PACKAGES:
            name = f"AixNN-{tag}-{suffix}"
            assets.append(dict(name=name, size=len(name), digest="sha256:" + hashlib.sha256(name.encode()).hexdigest()))
        release = dict(tag_name=tag, draft=False, prerelease=False, published_at="2026-12-01T00:00:00Z", assets=assets)

        def fetch(url):
            if url == mirror.REPO_API:
                return io.BytesIO(b'{"stargazers_count": 0}')
            if url == mirror.API:
                return io.BytesIO(json.dumps(release).encode())
            data = url.split("/")[-1].encode()
            if corrupt and url.endswith("tar.gz"):
                data = b"x" * len(data)
            return io.BytesIO(data)

        with patch.object(mirror, "fetch", fetch):
            mirror.main(self.root)

    def test_repeat_upgrade_and_rollback(self):
        self.run_sync()
        self.run_sync()
        self.run_sync("v1.2.10")
        self.run_sync()
        entries = json.loads(self.stable.read_text())["releases"]
        self.assertEqual(json.loads((self.root / "releases/repo.json").read_text()), {"stars": 0})
        self.assertEqual(len(entries), 8)
        self.assertEqual(entries[-1]["version"], "1.2.10")
        self.assertEqual(json.loads(self.extra.read_text())["android"]["version"], "1.2.10")
        self.assertFalse((self.root / "releases/latest.json").exists())

    def test_corrupt_last_download_preserves_both_manifests(self):
        self.run_sync()
        before = (self.stable.read_bytes(), self.extra.read_bytes())
        with self.assertRaises(ValueError):
            self.run_sync("v1.2.4", corrupt=True)
        self.assertEqual(before, (self.stable.read_bytes(), self.extra.read_bytes()))
        self.assertFalse(list((self.root / "downloads").glob("*1.2.4*")))


if __name__ == "__main__":
    unittest.main()
