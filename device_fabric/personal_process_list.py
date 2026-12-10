"""Bounded host process inventory for personal Commander devices.

Only process names and resource summaries are returned. Command lines and
environment variables are deliberately excluded. No process is modified.
"""
from __future__ import annotations

import csv
import io
import os
import re
import subprocess
from typing import Any

SCHEMA = {
    'name': 'list_processes',
    'description': 'List visible host processes. The personal worker records short-lived termination handles for eligible rows; command lines are omitted.',
    'inputSchema': {'type': 'object', 'properties': {}, 'additionalProperties': False},
    'annotations': {'title': 'List Running Processes', 'readOnlyHint': True},
}
MAX_OUTPUT = 512 * 1024
MAX_ROWS = 1000


def _safe(value: str, maximum: int) -> str:
    text = ''.join(ch for ch in value if ch.isprintable() and ch not in '\r\n')
    return text.strip()[:maximum]


def _parse_linux(value: str) -> list[tuple[int, str, str, str]]:
    result = []
    for line in value.splitlines():
        match = re.fullmatch(r'\s*(\d+)\s+(.+?)\s+(\d+(?:\.\d+)?)\s+(\d+(?:\.\d+)?)\s*', line)
        if match and int(match[1]) > 0:
            result.append((int(match[1]), _safe(match[2], 80), match[3], match[4] + '%'))
    return result


def _parse_windows(value: str) -> list[tuple[int, str, str, str]]:
    result = []
    for row in csv.reader(io.StringIO(value)):
        if len(row) >= 5 and row[1].strip().isdigit() and int(row[1]) > 0:
            result.append((int(row[1]), _safe(row[0], 80), 'n/a', _safe(row[4], 40)))
    return result


def _decode_windows(value: bytes, encoding: str = 'oem') -> str:
    return value.decode(encoding, errors='replace')


def list_processes(args: dict[str, Any]) -> dict[str, Any]:
    try:
        if type(args) is not dict or args:
            raise ValueError()
        if os.name == 'nt':
            root = os.environ.get('SYSTEMROOT') or os.environ.get('SystemRoot')
            if not root or not os.path.isabs(root):
                raise ValueError()
            command = [os.path.join(root, 'System32', 'tasklist.exe'), '/FO', 'CSV', '/NH']
            env = {'SYSTEMROOT': root, 'WINDIR': root}
            flags = subprocess.CREATE_NO_WINDOW
            parser = _parse_windows
        elif os.name == 'posix':
            command = ['/usr/bin/ps', '-e', '-o', 'pid=', '-o', 'comm=', '-o', 'pcpu=', '-o', 'pmem=']
            env = {'PATH': '/usr/bin:/bin', 'LC_ALL': 'C'}
            flags = 0
            parser = _parse_linux
        else:
            raise ValueError()
        run = subprocess.run(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                             timeout=8, check=True, env=env, creationflags=flags)
        if len(run.stdout) > MAX_OUTPUT:
            raise ValueError()
        # tasklist emits the Windows OEM code page, including when redirected.
        # The Python OEM codec follows the host's actual active OEM code page.
        decoded = _decode_windows(run.stdout) if os.name == 'nt' else run.stdout.decode('utf-8', errors='replace')
        rows = parser(decoded)
        rows.sort(key=lambda item: item[0])
        result = [f'PID: {pid}, Command: {name}, CPU: {cpu}, Memory: {memory}'
                  for pid, name, cpu, memory in rows[:MAX_ROWS]]
        if len(rows) > MAX_ROWS:
            result.append(f'Truncated at {MAX_ROWS} processes.')
        return {'content': [{'type': 'text', 'text': '\n'.join(result) if result else 'No visible processes.'}],
                'isError': False}
    except Exception:
        return {'content': [{'type': 'text', 'text': 'H454_PROCESS_LIST_UNAVAILABLE'}], 'isError': True}
