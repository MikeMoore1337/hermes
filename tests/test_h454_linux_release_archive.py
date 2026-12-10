"""Verify the shipped Linux launchers under Windows-style Git conversion.

The production verifier runs on a read-only extracted Git archive, not on
a checkout. Build an independent, writable, network-free fixture repository
from the actual shipped files and attributes for both execution contexts.
"""
import io
import os
from pathlib import Path
import subprocess
import tarfile
import tempfile
import unittest


class LinuxReleaseArchiveTests(unittest.TestCase):
    def test_windows_autocrlf_archive_preserves_linux_shebangs(self):
        root = Path(__file__).resolve().parents[1]
        names = ('scripts/h454_linux_personal_run.sh', 'scripts/h454_linux_personal_which.sh')
        # Never rely on checkout metadata, global Git config, hooks, or user
        # identity. This also runs unchanged as nobody in the VPS sandbox.
        env = {key: value for key, value in os.environ.items()
               if not key.startswith('GIT_')}
        env.update(GIT_CONFIG_NOSYSTEM='1', GIT_CONFIG_GLOBAL=os.devnull)
        with tempfile.TemporaryDirectory(prefix='h454-linux-archive-') as directory:
            fixture = Path(directory)
            def git(*args):
                return subprocess.run(
                    ['git', '-c', 'core.autocrlf=true', '-c', 'commit.gpgsign=false',
                     '-c', 'user.name=Archive Fixture', '-c', 'user.email=fixture@example.invalid',
                     *args],
                    cwd=fixture, env=env, stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                    creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0),
                    timeout=15, check=True).stdout

            git('init', '-q', '--template=')
            for name in ('.gitattributes', *names):
                target = fixture / name
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes((root / name).read_bytes())
            git('add', '--', '.gitattributes', *names)
            git('commit', '-q', '-m', 'Synthetic archive fixture')
            git('checkout-index', '--force', '--all')
            for name in names:
                with self.subTest(checkout=name):
                    self.assertIn(b': eol: lf', git('check-attr', 'eol', '--', name))
                    self.assertNotIn(b'\r', (fixture / name).read_bytes())
            payload = git('archive', '--worktree-attributes', 'HEAD', *names)
        with tarfile.open(fileobj=io.BytesIO(payload), mode='r:') as archive:
            files = {item.name: archive.extractfile(item).read() for item in archive if item.isfile()}
        self.assertEqual(set(files), set(names))
        for name, content in files.items():
            with self.subTest(name=name):
                self.assertTrue(content.startswith(b'#!/bin/sh\n'))
                self.assertNotIn(b'\r', content)
                self.assertEqual(content, (root / name).read_bytes())


if __name__ == '__main__':
    unittest.main()
