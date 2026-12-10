"""Bounded read-only Git metadata probe for a selected personal project.

The relay supplies only a previously discovered root. This helper emits no
Git output unless it passes the restricted public-origin and branch formats.
It neither changes Git trust settings nor runs network commands.
"""
from __future__ import annotations

import base64
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import threading

MAX_OUTPUT = 4096
ORIGIN = re.compile(r"https://github\.com/[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}(?:\.git)?\Z")
BRANCH = re.compile(r"[A-Za-z0-9][A-Za-z0-9._/-]{0,127}\Z")
HEAD = re.compile(r"[a-f0-9]{40}\Z")


class ProbeDenied(Exception):
    pass


def _git(root: Path, *args: str, allow_missing: bool = False) -> str | None:
    env = {key: value for key, value in os.environ.items() if not key.upper().startswith('GIT_')}
    env.update({'GIT_CONFIG_NOSYSTEM': '1', 'GIT_CONFIG_GLOBAL': os.devnull,
                'GIT_OPTIONAL_LOCKS': '0', 'GIT_TERMINAL_PROMPT': '0',
                'GIT_NO_REPLACE_OBJECTS': '1'})
    # Preserve only an already supplied safe.directory for this exact root;
    # never invent a Git trust exception or forward other Git configuration.
    raw_count = os.environ.get('GIT_CONFIG_COUNT', '')
    if raw_count.isascii() and raw_count.isdigit() and 1 <= int(raw_count) <= 16:
        entries = [(os.environ.get(f'GIT_CONFIG_KEY_{i}'), os.environ.get(f'GIT_CONFIG_VALUE_{i}'))
                   for i in range(int(raw_count))]
        expected = os.path.normcase(os.path.normpath(str(root)))
        if (all(key == 'safe.directory' and isinstance(value, str) and os.path.isabs(value)
                for key, value in entries) and any(os.path.normcase(os.path.normpath(value)) == expected
                                                   for _, value in entries)):
            env.update({'GIT_CONFIG_COUNT':'1', 'GIT_CONFIG_KEY_0':'safe.directory',
                        'GIT_CONFIG_VALUE_0':str(root)})
    # Never search the working directory or PATH for a project-supplied git.
    candidates = (r'C:\Program Files\Git\mingw64\bin\git.exe',
                  r'C:\Program Files\Git\bin\git.exe',
                  r'C:\Program Files\Git\cmd\git.exe') if os.name == 'nt' else ('/usr/bin/git',)
    git = next((value for value in candidates if os.path.isfile(value)), None)
    if git is None:
        raise ProbeDenied()
    command = [git, '-c', 'core.fsmonitor=false', '-c', 'core.hooksPath=' + os.devnull,
               '-C', str(root), *args]
    options = {'creationflags': subprocess.CREATE_NO_WINDOW} if os.name == 'nt' else {}
    child = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                             stderr=subprocess.DEVNULL, env=env, **options)
    output: list[bytes | None] = []
    def read_bounded() -> None:
        try:
            output.append(child.stdout.read(MAX_OUTPUT + 1))
        except Exception:
            output.append(None)
    reader = threading.Thread(target=read_bounded, daemon=True)
    reader.start()
    try:
        reader.join(2.0)
        if reader.is_alive():
            raise ProbeDenied()
        child.wait(timeout=0.5)
        if len(output) != 1 or not isinstance(output[0], bytes) or len(output[0]) > MAX_OUTPUT:
            raise ProbeDenied()
        if child.returncode != 0:
            if allow_missing and child.returncode == 1:
                return None
            raise ProbeDenied()
        return output[0].decode('utf-8', errors='strict').strip()
    finally:
        if child.poll() is None:
            child.kill()
            child.wait(timeout=2)
        reader.join(timeout=2)
        if child.stdout is not None and not reader.is_alive():
            child.stdout.close()


def inspect(root_text: str) -> dict:
    """Return one bounded snapshot; it is not authorization for later writes."""
    try:
        if type(root_text) is not str or not 1 <= len(root_text) <= 2048 or '\0' in root_text:
            raise ProbeDenied()
        root = Path(root_text)
        if not root.is_absolute() or root.is_symlink() or not root.is_dir():
            raise ProbeDenied()
        expected = os.path.normcase(os.path.normpath(str(root)))
        if os.path.normcase(str(root.resolve(strict=True))) != expected:
            raise ProbeDenied()
        actual = _git(root, 'rev-parse', '--show-toplevel')
        if actual is None or os.path.normcase(os.path.normpath(actual)) != expected:
            raise ProbeDenied()
        head = _git(root, 'rev-parse', '--verify', 'HEAD')
        if head is None or not HEAD.fullmatch(head):
            raise ProbeDenied()
        branch = _git(root, 'symbolic-ref', '--quiet', '--short', 'HEAD', allow_missing=True)
        if branch is not None and (not BRANCH.fullmatch(branch) or '..' in branch or '//' in branch
                                   or branch.endswith(('/', '.')) or any(
                                       part.startswith('.') or part.endswith('.lock') for part in branch.split('/'))):
            raise ProbeDenied()
        origin = _git(root, 'config', '--local', '--get', 'remote.origin.url', allow_missing=True)
        safe_origin = origin if origin is not None and ORIGIN.fullmatch(origin) else None
        # Do not combine a branch from one checkout state with a HEAD from
        # another. This is still only a snapshot, not a lock against changes.
        if (_git(root, 'rev-parse', '--verify', 'HEAD') != head or
                _git(root, 'symbolic-ref', '--quiet', '--short', 'HEAD', allow_missing=True) != branch):
            raise ProbeDenied()
        return {'schema': 1, 'status': 'observed', 'head': head, 'branch': branch,
                'detached': branch is None, 'origin': safe_origin,
                'origin_status': 'public_https' if safe_origin else 'redacted_or_absent'}
    except (OSError, ValueError, UnicodeError, subprocess.SubprocessError, ProbeDenied):
        return {'schema': 1, 'status': 'unavailable'}


def main() -> None:
    try:
        if len(sys.argv) != 2 or len(sys.argv[1]) > 6000:
            raise ValueError()
        root = base64.b64decode(sys.argv[1], validate=True).decode('utf-8', errors='strict')
        result = inspect(root)
    except Exception:
        result = {'schema': 1, 'status': 'unavailable'}
    payload = json.dumps(result, separators=(',', ':'), ensure_ascii=True).encode('ascii')
    print('H1063_GIT_METADATA=' + base64.b64encode(payload).decode('ascii'))


if __name__ == '__main__':
    main()
