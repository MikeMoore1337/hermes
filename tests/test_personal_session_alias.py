"""Host PID termination is separate from managed terminal sessions."""
import os
import subprocess
import sys
import unittest
from unittest.mock import patch

from device_fabric.personal_session_alias import SessionPidGuard, advertised_tools, dispatch


class SessionAliasTests(unittest.TestCase):
    def test_pid_tool_keeps_schema_and_does_not_forward_to_session_handler(self):
        original = [{'name': 'force_terminate', 'inputSchema': {'type': 'object', 'required': ['pid']}}]
        tools = advertised_tools(original)
        self.assertEqual(tools[-2]['name'], 'list_processes')
        self.assertEqual(tools[-1]['name'], 'kill_process')
        self.assertEqual(tools[-1]['inputSchema'], original[0]['inputSchema'])
        calls = []
        def forward(name, args):
            calls.append((name, args))
            return {'content': []}
        guard = SessionPidGuard()
        with patch('device_fabric.personal_session_alias.terminate_host_process', return_value={'content': []}) as stop:
            self.assertEqual(dispatch('kill_process', {'pid': 123}, forward, guard), {'content': []})
        stop.assert_called_once_with(123)
        self.assertEqual(calls, [])
        for args in ({}, {'pid': True}, {'pid': 0}, {'pid': 123, 'extra': 1}, {'pid': '123'}):
            with self.subTest(args=args):
                self.assertTrue(dispatch('kill_process', args, forward)['isError'])
        self.assertEqual(calls, [])

    def test_terminate_owned_unmanaged_child_and_preserve_sibling(self):
        flags = subprocess.CREATE_NO_WINDOW if os.name == 'nt' else 0
        children = [subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'],
                                     creationflags=flags) for _ in range(2)]
        try:
            result = dispatch('kill_process', {'pid': children[0].pid}, lambda *_: self.fail('session handler used'),
                              SessionPidGuard())
            self.assertFalse(result['isError'], result)
            children[0].wait(timeout=5)
            self.assertIsNone(children[1].poll())
        finally:
            for child in children:
                if child.poll() is None:
                    child.kill()
                child.wait(timeout=5)

    def test_protected_and_inaccessible_pids_fail_closed(self):
        from device_fabric.personal_session_alias import terminate_host_process
        for pid in (0, 1, -1, True, os.getpid(), os.getppid()):
            with self.subTest(pid=pid):
                self.assertTrue(terminate_host_process(pid)['isError'])
        platform_call = '_terminate_windows' if os.name == 'nt' else '_terminate_linux'
        with patch('device_fabric.personal_session_alias.' + platform_call, side_effect=PermissionError):
            self.assertTrue(terminate_host_process(2147483647)['isError'])

    def test_session_pid_collision_and_unparseable_session_never_terminate_host(self):
        for text in ('Process started with PID 123 (shell: /bin/sh)', 'Process 123 running'):
            guard = SessionPidGuard()
            dispatch('start_process', {}, lambda *_: {'content': [{'text': text}]}, guard)
            with patch('device_fabric.personal_session_alias.terminate_host_process') as stop:
                result = dispatch('kill_process', {'pid': 123}, lambda *_: None, guard)
                self.assertTrue(result['isError'])
                stop.assert_not_called()
        for text in ('unrecognized', 'Process ' + '9' * 5000 + ' running', 'Process 2147483648 running'):
            guard = SessionPidGuard()
            dispatch('start_process', {}, lambda *_: {'content': [{'text': text}]}, guard)
            with patch('device_fabric.personal_session_alias.terminate_host_process') as stop:
                self.assertTrue(dispatch('kill_process', {'pid': 999}, lambda *_: None, guard)['isError'])
                stop.assert_not_called()

    def test_process_inventory_is_dispatched_by_the_trusted_worker(self):
        with patch('device_fabric.personal_session_alias.list_processes', return_value={'content': []}) as listing:
            self.assertEqual(dispatch('list_processes', {}, lambda *_: self.fail('unexpected adapter call')),
                             {'content': []})
        listing.assert_called_once_with({})

    def test_missing_or_duplicate_underlying_handler_is_denied(self):
        for tools in ([], [{'name': 'force_terminate'}, {'name': 'force_terminate'}],
                      [{'name': 'force_terminate'}, {'name': 'kill_process'}],
                      [{'name': 'force_terminate'}, {'name': 'list_processes'}]):
            with self.subTest(tools=tools), self.assertRaises(ValueError):
                advertised_tools(tools)


if __name__ == '__main__':
    unittest.main()
