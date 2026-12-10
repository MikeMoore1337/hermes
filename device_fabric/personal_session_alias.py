"""Expose host process inventory and OS-authorized PID termination."""
from __future__ import annotations

import os
import re
from typing import Any, Callable
from device_fabric.personal_process_list import SCHEMA as PROCESS_LIST_SCHEMA, list_processes
from device_fabric.personal_process_snapshot import ProcessSnapshot

ALIAS = 'kill_process'
TARGET = 'force_terminate'


class SessionPidGuard:
    """Keep local terminal IDs out of the host PID namespace for this worker."""
    def __init__(self):
        self.seen: set[int] = set()
        self.available = True
        self.snapshot = ProcessSnapshot()

    def close(self) -> None:
        self.snapshot.close()

    def observe(self, result: dict) -> None:
        if type(result) is not dict:
            self.available = False
            return
        items = result.get('content')
        if type(items) is not list:
            self.available = False
            return
        text = '\n'.join(item.get('text', '') for item in items
                         if type(item) is dict and type(item.get('text')) is str)
        match = re.match(r'(?:Process started with PID |Process )([0-9]{1,10})(?:\s|\(|$)', text)
        if match is None or len(self.seen) >= 4096:
            self.available = False
            return
        pid = int(match.group(1))
        if not 1 <= pid <= 2_147_483_647:
            self.available = False
            return
        self.seen.add(pid)


def advertised_tools(tools: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Add host process tools alongside the managed-session handler."""
    if type(tools) is not list or any(type(tool) is not dict for tool in tools):
        raise ValueError('personal_session_alias_denied')
    matches = [tool for tool in tools if tool.get('name') == TARGET]
    if len(matches) != 1 or any(tool.get('name') in (ALIAS, 'list_processes') for tool in tools):
        raise ValueError('personal_session_alias_denied')
    alias = dict(matches[0])
    alias['name'] = ALIAS
    schema = dict(alias.get('inputSchema') or {})
    properties = dict(schema.get('properties') or {})
    properties.setdefault('pid', {'type':'integer','minimum':1,'maximum':2_147_483_647})
    properties['snapshotId'] = {'type':'string','pattern':'^[a-f0-9]{32}$'}
    schema['properties'] = properties
    schema['required'] = ['pid','snapshotId']
    schema['additionalProperties'] = False
    alias['inputSchema'] = schema
    alias['description'] = ('Terminate a host process retained in a recent list_processes snapshot, '
                            'using its snapshotId and device account permissions. Handles expire after 30 seconds. '
                            'Use force_terminate for managed terminal sessions.')
    return [*tools, dict(PROCESS_LIST_SCHEMA), alias]


def dispatch(name: str, args: dict, forward: Callable[[str, dict], dict],
             session_guard: SessionPidGuard | None = None) -> dict:
    """Separate host PIDs from dispatcher-local managed session PIDs."""
    if name == 'list_processes':
        result = list_processes(args)
        return (session_guard.snapshot.capture(result,excluded=session_guard.seen,enabled=session_guard.available)
                if session_guard is not None else result)
    if name == ALIAS:
        if (type(args) is not dict or set(args) != {'pid','snapshotId'} or type(args['pid']) is not int
                or not 1 <= args['pid'] <= 2_147_483_647 or type(args['snapshotId']) is not str
                or re.fullmatch(r'[a-f0-9]{32}',args['snapshotId']) is None):
            return {'content': [{'type': 'text', 'text': 'H454_PERSONAL_CALL_DENIED'}], 'isError': True}
        if session_guard is None or not session_guard.available or args['pid'] in session_guard.seen:
            return {'content': [{'type': 'text', 'text': 'H454_PROCESS_PID_AMBIGUOUS_USE_FORCE_TERMINATE'}],
                    'isError': True}
        state = ('refused' if args['pid'] in (os.getpid(), os.getppid())
                 else session_guard.snapshot.terminate(args['pid'], args['snapshotId']))
        if state == 'unknown':
            return {'content':[{'type':'text','text':'H454_PERSONAL_OPERATION_RESULT_UNKNOWN_DO_NOT_RETRY'}],
                    'isError':True}
        if state != 'terminated':
            return {'content': [{'type': 'text', 'text': 'H454_PROCESS_SNAPSHOT_UNAVAILABLE_OR_EXPIRED'}],
                    'isError': True}
        return {'content': [{'type': 'text', 'text': f"Process {args['pid']} terminated."}], 'isError': False}
    result = forward(name, args)
    if name == 'start_process' and session_guard is not None:
        session_guard.observe(result)
    return result
