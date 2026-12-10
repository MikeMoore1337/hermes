"""Discover GitHub repositories inside the existing H-15 sandbox.

This module runs on the sandbox device, never on a native host. Its caller is
responsible for selecting the owner-paired sandbox and relaying the result.
"""
from __future__ import annotations

import json
import os
from collections import deque
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from pathlib import Path
import re
import subprocess
import sys
import time

ROOT = Path('/workspace/projects')
NAME = re.compile(r'[a-z][a-z0-9-]{1,79}\Z')
GITHUB_ORIGIN = re.compile(
    r'https://github\.com/([A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?)/'
    r'([A-Za-z0-9_][A-Za-z0-9._-]{0,99})\.git\Z'
)


class ProjectError(Exception):
    pass


def git(root: Path, *args: str, timeout: int = 10) -> str:
    env = {'PATH': '/usr/bin:/bin', 'HOME': '/nonexistent', 'LANG': 'C',
           'GIT_CONFIG_NOSYSTEM': '1', 'GIT_CONFIG_GLOBAL': '/dev/null',
           'GIT_TERMINAL_PROMPT': '0', 'GIT_OPTIONAL_LOCKS': '0'}
    try:
        result = subprocess.run(['git', '-c', f'safe.directory={root}', '-c', 'core.fsmonitor=false', '-c',
            'core.hooksPath=/dev/null', '-c', 'credential.helper=', '-C', str(root), *args],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            env=env, timeout=timeout, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ProjectError('git_unavailable') from exc
    if result.returncode or len(result.stdout) > 1024:
        raise ProjectError('git_failed')
    output = result.stdout.decode('utf-8', 'strict')
    if not output:
        return ''
    if not output.endswith('\n') or '\n' in output[:-1] or '\r' in output:
        raise ProjectError('git_failed')
    return output[:-1]


def worktree_repository(root: Path, target: Path) -> str:
    """Accept only a reciprocal Git worktree link within this sandbox root."""
    link = target / '.git'
    if link.is_symlink() or not link.is_file() or link.stat().st_size > 4096:
        raise ProjectError('invalid_project')
    raw = link.read_text(encoding='utf-8').strip()
    if not raw.startswith('gitdir: '):
        raise ProjectError('invalid_project')
    path = Path(raw[8:])
    if not path.is_absolute():
        path = target / path
    metadata = path.resolve(strict=True)
    # Reject indirections in the repository, .git, worktrees, and entry.
    if (metadata != path.absolute() or metadata.name in ('', '.', '..') or metadata.parent.name != 'worktrees'
            or metadata.parent.parent.name != '.git'):
        raise ProjectError('invalid_project')
    base = metadata.parent.parent.parent
    if (base.parent != root.resolve() or not NAME.fullmatch(base.name)
            or base.is_symlink() or (base / '.git').is_symlink()
            or (base / '.git' / 'worktrees').is_symlink() or path.is_symlink()):
        raise ProjectError('invalid_project')
    backlink, common = metadata / 'gitdir', metadata / 'commondir'
    if (backlink.is_symlink() or common.is_symlink() or not backlink.is_file()
            or not common.is_file() or backlink.stat().st_size > 4096 or common.stat().st_size > 4096
            or common.read_text(encoding='utf-8').strip() != '../..'
            or Path(backlink.read_text(encoding='utf-8').strip()).resolve() != link.resolve()):
        raise ProjectError('invalid_project')
    return base.name


def inspect(name: str, root: Path = ROOT, *, git_timeout: float = 10) -> dict:
    if not isinstance(name, str) or not NAME.fullmatch(name):
        raise ProjectError('invalid_name')
    target = root / name
    if root.is_symlink() or not root.is_dir() or target.is_symlink() or not target.is_dir():
        raise ProjectError('project_not_found')
    if target.resolve().parent != root.resolve() or (target / '.git').is_symlink():
        raise ProjectError('invalid_project')
    if not (target / '.git').is_dir():
        worktree_repository(root, target)
    origin = git(target, 'remote', 'get-url', 'origin', timeout=git_timeout)
    match = GITHUB_ORIGIN.fullmatch(origin)
    if match is None or '..' in match.group(2) or '--' in match.group(1):
        raise ProjectError('origin_mismatch')
    repository = match.group(2)
    branch = git(target, 'branch', '--show-current', timeout=git_timeout)
    head = git(target, 'rev-parse', '--verify', 'HEAD', timeout=git_timeout)
    if len(branch) > 255 or not re.fullmatch(r'[0-9a-f]{40}', head):
        raise ProjectError('invalid_git_state')
    return {'status': 'verified', 'workspace': name, 'repository': repository, 'scope': 'sandbox',
            'root': str(target), 'origin': origin, 'branch': branch or None, 'detached': not branch, 'head': head,
            'verification_required_before_write': True}


def discover(root: Path = ROOT, *, max_entries: int = 128, max_projects: int = 32,
             seconds: float = 3) -> dict:
    if root.is_symlink() or not root.is_dir():
        raise ProjectError('sandbox_root_missing')
    deadline = time.monotonic() + seconds
    projects = []
    incomplete = False
    candidates = []
    with os.scandir(root) as entries:
        for index, entry in enumerate(entries):
            if index >= max_entries or time.monotonic() >= deadline:
                incomplete = True
                break
            if not NAME.fullmatch(entry.name) or not entry.is_dir(follow_symlinks=False):
                continue
            candidates.append(entry.name)
    # Four concurrent inspections keep large catalogs within the existing
    # deadline without allowing an unbounded queue of child Git processes.
    with ThreadPoolExecutor(max_workers=4) as executor:
        pending = {}
        remaining_names = deque(candidates)
        while pending or remaining_names:
            while len(pending) < 4 and remaining_names:
                if time.monotonic() >= deadline or len(projects) >= max_projects:
                    incomplete = True
                    remaining_names.clear()
                    break
                name = remaining_names.popleft()
                remaining = max(0.05, min(1.0, (deadline - time.monotonic()) / 3))
                pending[executor.submit(inspect, name, root, git_timeout=remaining)] = name
            if not pending:
                break
            finished, _ = wait(pending, timeout=max(0, deadline - time.monotonic()),
                               return_when=FIRST_COMPLETED)
            if not finished:
                incomplete = True
                for future in pending:
                    future.cancel()
                break
            for future in finished:
                name = pending.pop(future)
                try:
                    project = future.result()
                    if len(projects) < max_projects:
                        projects.append(project)
                    else:
                        incomplete = True
                except ProjectError as exc:
                    gitdir = root / name / '.git'
                    if str(exc) in ('git_unavailable', 'git_failed') or gitdir.is_file() or gitdir.is_symlink():
                        incomplete = True
                except (OSError, UnicodeError):
                    incomplete = True
    projects.sort(key=lambda project: project['workspace'])
    return {'status': 'catalog', 'projects': projects, 'incomplete': incomplete}


def main() -> int:
    if sys.argv[1:] == ['list']:
        try:
            result = discover()
        except (ProjectError, OSError, UnicodeError):
            result = {'status': 'refused', 'reason': 'sandbox_root_missing'}
    elif len(sys.argv) == 3 and sys.argv[1] == 'inspect':
        try:
            result = inspect(sys.argv[2])
        except (ProjectError, OSError, UnicodeError) as exc:
            result = {'status': 'refused', 'reason': str(exc) if isinstance(exc, ProjectError) else 'operation_failed'}
    else:
        result = {'status': 'refused', 'reason': 'invalid_arguments'}
    print(json.dumps(result, sort_keys=True))
    return 0 if result['status'] in ('verified', 'catalog') else 2


if __name__ == '__main__':
    raise SystemExit(main())
