"""Stage pinned headless Chrome and reviewed Linux libraries without installers."""
from __future__ import annotations

import hashlib
from pathlib import Path, PurePosixPath
import stat
import tarfile
import zipfile

CHROME = {
    'linux': ('chrome-headless-shell-linux64', 119412997,
              '66ffefd34dc6af6c7d8e6933546c40ed5278fa3d495c3e836895241ba3a3a19f'),
    'windows': ('chrome-headless-shell-win64', 119668468,
                '97bf78fdb5eba45b19ba875e2215cf02813c576780ad406ad7d2a003eef4b956'),
}
LINUX_LIBS_SHA256 = '3371eb28f3b6099daf14e3a536e9e8e156734f0afcab835ec3fe751f0c9ffa47'


def _digest(path: Path, limit: int) -> str:
    if path.is_symlink() or not path.is_file() or path.stat().st_size > limit:
        raise ValueError('browser_asset_denied')
    digest = hashlib.sha256()
    with path.open('rb') as source:
        for block in iter(lambda: source.read(1024 * 1024), b''):
            digest.update(block)
    return digest.hexdigest()


def stage(release: Path, platform: str, archive: Path, libraries: Path | None = None) -> None:
    if (platform not in CHROME or not isinstance(release, Path) or release.is_symlink() or
            not release.is_dir() or not isinstance(archive, Path)):
        raise ValueError('browser_asset_denied')
    name, size, expected = CHROME[platform]
    if archive.stat().st_size != size or _digest(archive, size) != expected:
        raise ValueError('browser_asset_denied')
    if platform == 'linux' and (not isinstance(libraries, Path) or _digest(libraries, 1_000_000) != LINUX_LIBS_SHA256):
        raise ValueError('browser_asset_denied')
    if platform == 'windows' and libraries is not None:
        raise ValueError('browser_asset_denied')
    target = release / 'browser'
    target.mkdir()
    with zipfile.ZipFile(archive) as source:
        members = source.infolist()
        if len(members) > 1024 or sum(item.file_size for item in members) > 500_000_000:
            raise ValueError('browser_asset_denied')
        for item in members:
            parts = PurePosixPath(item.filename)
            if (parts.is_absolute() or not parts.parts or parts.parts[0] != name or
                    any(part in ('', '.', '..') or ':' in part or '\\' in part for part in parts.parts) or
                    stat.S_ISLNK(item.external_attr >> 16)):
                raise ValueError('browser_asset_denied')
            dest = target.joinpath(*parts.parts)
            if item.is_dir():
                dest.mkdir(parents=True, exist_ok=True)
                continue
            dest.parent.mkdir(parents=True, exist_ok=True)
            with source.open(item) as reader, dest.open('xb') as writer:
                while block := reader.read(1024 * 1024):
                    writer.write(block)
            if platform == 'linux':
                dest.chmod(0o555 if dest.name == 'chrome-headless-shell' else 0o444)
    binary = target / name / ('chrome-headless-shell.exe' if platform == 'windows' else 'chrome-headless-shell')
    if not binary.is_file() or not (target / name / 'LICENSE.headless_shell').is_file():
        raise ValueError('browser_asset_denied')
    if platform == 'linux':
        dest = target / 'noble-libs'
        dest.mkdir()
        with tarfile.open(libraries, 'r:gz') as source:
            members = source.getmembers()
            if len(members) > 1000 or sum(item.size for item in members) > 20_000_000:
                raise ValueError('browser_asset_denied')
            source.extractall(dest, members=members, filter='data')
        for name in ('libasound2t64', 'libatk-bridge2.0-0t64', 'libatk1.0-0t64', 'libatspi2.0-0t64', 'libxdamage1'):
            if not (dest / 'usr/share/doc' / name / 'copyright').is_file():
                raise ValueError('browser_asset_denied')
