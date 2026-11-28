import hashlib
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import zipfile

from scripts import h454_personal_browser_assets as assets


class BrowserAssetTests(unittest.TestCase):
    def archive(self, directory: Path, member: str) -> Path:
        archive = directory / 'browser.zip'
        with zipfile.ZipFile(archive, 'w') as output:
            output.writestr(member, b'fixture-browser')
            output.writestr('chrome-headless-shell-win64/LICENSE.headless_shell', b'fixture-license')
        return archive

    def spec(self, archive: Path):
        return {'windows': ('chrome-headless-shell-win64', archive.stat().st_size,
                            hashlib.sha256(archive.read_bytes()).hexdigest())}

    def test_fixed_archive_is_staged_without_running_an_installer(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            archive = self.archive(root, 'chrome-headless-shell-win64/chrome-headless-shell.exe')
            release = root / 'release'; release.mkdir()
            with patch.object(assets, 'CHROME', self.spec(archive)):
                assets.stage(release, 'windows', archive)
            self.assertEqual((release / 'browser/chrome-headless-shell-win64/chrome-headless-shell.exe').read_bytes(),
                             b'fixture-browser')

    def test_archive_digest_drift_is_rejected_before_staging(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            archive = self.archive(root, 'chrome-headless-shell-win64/chrome-headless-shell.exe')
            release = root / 'release'; release.mkdir()
            spec = self.spec(archive)
            archive.write_bytes(archive.read_bytes()[:-1] + b'X')
            with patch.object(assets, 'CHROME', spec), self.assertRaises(ValueError):
                assets.stage(release, 'windows', archive)
            self.assertFalse((release / 'browser').exists())

    def test_traversal_entry_cannot_escape_release(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            archive = self.archive(root, 'chrome-headless-shell-win64/../../outside')
            release = root / 'release'; release.mkdir()
            with patch.object(assets, 'CHROME', self.spec(archive)), self.assertRaises(ValueError):
                assets.stage(release, 'windows', archive)
            self.assertFalse((root / 'outside').exists())


if __name__ == '__main__':
    unittest.main()
