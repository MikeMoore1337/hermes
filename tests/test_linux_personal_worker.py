"""The worker must bind the sandbox to one verified session and close it."""
import json
import os
import subprocess
import sys
import unittest
from unittest.mock import MagicMock, patch

from device_fabric import linux_personal_worker as worker


class LinuxPersonalWorkerTests(unittest.TestCase):
    def setUp(self):
        self.options = dict(target='yfc-vps', device_id='device', bearer='bearer',
                            project='/tmp/project', bundle='/tmp/bundle',
                            connector=lambda *_args, **_kwargs: None,
                            is_active=lambda: True, claim_call=lambda _id: True,
                            verify_bundle=lambda: True)

    def test_inactive_grant_never_starts_project_process(self):
        self.options['is_active'] = lambda: False
        settings = MagicMock()
        self.options['session_settings_factory'] = settings
        with patch.object(worker, 'start') as start:
            with self.assertRaises(worker.LinuxPersonalWorkerDenied):
                worker.serve_once(**self.options)
        start.assert_not_called()
        settings.assert_not_called()

    def test_session_settings_are_created_after_verification_and_advertised(self):
        from device_fabric.windows_personal_commander_transport import CONFIG_SET_SCHEMA
        from tests.test_windows_personal_commander_transport import TOOLS
        events = []
        settings = object()
        self.options['verify_bundle'] = lambda: events.append('verified') or True
        self.options['session_settings_factory'] = lambda: events.append('settings') or settings
        bridge = MagicMock()
        bridge.tools = TOOLS
        with patch.object(worker, 'start', return_value=object()), \
             patch.object(worker, 'PersonalCommanderPipe', return_value=bridge), \
             patch.object(worker, 'run_session', return_value='idle_timeout') as session:
            self.assertEqual(worker.serve_once(**self.options),'idle_timeout')
        self.assertEqual(events,['verified','settings'])
        self.assertIs(session.call_args.kwargs['session_settings'],settings)
        self.assertIn(CONFIG_SET_SCHEMA,session.call_args.kwargs['tools'])

    def test_setting_change_reconnects_without_recreating_sandbox(self):
        from tests.test_windows_personal_commander_transport import TOOLS
        settings=object()
        factory=MagicMock(return_value=settings)
        states=iter((True,False))
        self.options.update(session_settings_factory=factory,grant_state=lambda:next(states),sleep=lambda _:None)
        bridge=MagicMock()
        bridge.tools=TOOLS
        process=MagicMock()
        process.poll.return_value=None
        with patch.object(worker,'start',return_value=process) as start, \
             patch.object(worker,'PersonalCommanderPipe',return_value=bridge), \
             patch.object(worker,'run_session',side_effect=['settings_reload_requested','idle_timeout']) as session:
            self.assertEqual(worker.serve_once(**self.options),'grant_inactive')
        self.assertEqual(session.call_count,2)
        self.assertTrue(all(call.kwargs['session_settings'] is settings for call in session.call_args_list))
        factory.assert_called_once()
        start.assert_called_once()

    def test_corrupt_settings_stop_worker_without_reconnect(self):
        from tests.test_windows_personal_commander_transport import TOOLS
        settings=MagicMock()
        settings.read.side_effect=ValueError('synthetic corrupt settings')
        self.options.update(session_settings_factory=lambda:settings,grant_state=lambda:True,sleep=MagicMock())
        bridge=MagicMock()
        bridge.tools=TOOLS
        with patch.object(worker,'start',return_value=MagicMock()), \
             patch.object(worker,'PersonalCommanderPipe',return_value=bridge), \
             patch.object(worker,'run_session',side_effect=worker.PersonalTransportDenied('synthetic')) as session:
            with self.assertRaises(worker.LinuxPersonalWorkerDenied):
                worker.serve_once(**self.options)
        session.assert_called_once()
        settings.read.assert_called_once()
        self.options['sleep'].assert_not_called()

    def test_host_termination_through_claimed_transport_keeps_sibling_running(self):
        flags = subprocess.CREATE_NO_WINDOW if os.name == 'nt' else 0
        children = [subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'],
                                     creationflags=flags) for _ in range(2)]
        class Socket:
            def __init__(self):
                self.sent = []
                self.frames = [
                    {'type': 'welcome', 'protocol': 1, 'relayVersion': 'fixture', 'serverTime': 1},
                    {'type': 'call', 'id': 'list', 'tool': 'list_processes', 'args': {}},
                    {'type': 'call', 'id': 'kill', 'tool': 'kill_process', 'args': {'pid': children[0].pid}},
                ]
            def __enter__(self): return self
            def __exit__(self, *_args): return None
            def send(self, data): self.sent.append(json.loads(data))
            def recv(self, *, timeout):
                if not self.frames: raise TimeoutError()
                frame = self.frames.pop(0)
                if frame.get('id') == 'kill':
                    import re
                    previous = next(item['result'] for item in self.sent if item.get('id') == 'list')
                    match = re.search(r'snapshotId: ([a-f0-9]{32})',previous['content'][0]['text'])
                    if not match: raise AssertionError('missing snapshot')
                    frame['args']['snapshotId'] = match.group(1)
                return json.dumps(frame)
        try:
            from tests.test_windows_personal_commander_transport import TOOLS
            bridge, socket, claims = MagicMock(), Socket(), []
            bridge.tools = TOOLS
            self.options.update(device_id='h454-linux-personal-yfc-' + 'a' * 32,
                                bearer='brc_dev_' + 'b' * 64,
                                connector=lambda *_a, **_k: socket,
                                claim_call=lambda ident: claims.append(ident) or True)
            rows = '\n'.join(f'PID: {child.pid}, Command: fixture, CPU: n/a, Memory: n/a' for child in children)
            listing = {'content':[{'type':'text','text':rows}], 'isError':False}
            with patch('device_fabric.personal_session_alias.list_processes', return_value=listing), \
                 patch.object(worker, 'start', return_value=object()), \
                 patch.object(worker, 'PersonalCommanderPipe', return_value=bridge):
                self.assertEqual(worker.serve_once(**self.options), 'idle_timeout')
            self.assertEqual(claims, ['list','kill'])
            result = next(frame['result'] for frame in socket.sent if frame.get('id') == 'kill')
            self.assertFalse(result.get('isError'), result)
            children[0].wait(timeout=5)
            self.assertIsNone(children[1].poll())
        finally:
            for child in children:
                if child.poll() is None: child.kill()
                child.wait(timeout=5)

    def test_session_receives_sandbox_bridge_and_close_always_runs(self):
        events = []
        self.options['config_bundle_sha256'] = 'a' * 64
        class Bridge:
            tools = [{'name': 'fixture'}, {'name': 'force_terminate', 'inputSchema': {'type': 'object'}}]
            def __init__(self, process, roots):
                self.process = process
                events.append(('bridge', roots))
            def dispatch(self, name, args):
                return {'content': []}
            def close(self):
                events.append(('close',))
        process = object()
        def session(**kwargs):
            events.append(('session', kwargs['target'], kwargs['tools'], kwargs['dispatch']))
            self.assertEqual(kwargs['dispatch']('force_terminate', {'pid': 123}), {'content': []})
            self.assertEqual(kwargs['config_roots'], ('/workspace',))
            self.assertEqual(kwargs['config_original_roots'], ('/tmp/project',))
            self.assertEqual(kwargs['config_bundle_sha256'], 'a' * 64)
            return 'idle_timeout'
        with patch.object(worker, 'start', return_value=process) as launch, \
             patch.object(worker, 'PersonalCommanderPipe', Bridge), \
             patch.object(worker, 'run_session', side_effect=session):
            self.assertEqual(worker.serve_once(**self.options), 'idle_timeout')
        launch.assert_called_once_with('/tmp/project', '/tmp/bundle', ['/opt/commander/run'])
        self.assertEqual(events[0], ('bridge', ['/workspace']))
        self.assertEqual(events[1][1], 'yfc-vps')
        self.assertEqual({tool['name'] for tool in events[1][2]},
                         {'fixture', 'force_terminate', 'kill_process', 'list_processes', 'hermes_get_cached_result',
                          'hermes_inspect_personal_config'})
        self.assertEqual(events[2], ('close',))

    def test_config_reports_worker_mounts_with_matching_original_projects(self):
        self.options['additional_projects'] = (('second', '/srv/second'),)
        bridge = MagicMock()
        bridge.tools = [{'name': 'force_terminate', 'inputSchema': {'type': 'object'}}]
        with patch.object(worker, 'start', return_value=object()), \
             patch.object(worker, 'PersonalCommanderPipe', return_value=bridge), \
             patch.object(worker, 'run_session', return_value='idle_timeout') as session:
            self.assertEqual(worker.serve_once(**self.options), 'idle_timeout')
        self.assertEqual(session.call_args.kwargs['config_roots'], ('/workspace', '/projects/second'))
        self.assertEqual(session.call_args.kwargs['config_original_roots'], ('/tmp/project', '/srv/second'))

    def test_unverified_bundle_never_starts_project_process(self):
        self.options['verify_bundle'] = lambda: False
        with patch.object(worker, 'start') as start:
            with self.assertRaises(worker.LinuxPersonalWorkerDenied):
                worker.serve_once(**self.options)
        start.assert_not_called()

    def test_additional_project_is_mounted_and_advertised_to_the_same_bridge(self):
        self.options['additional_projects'] = (('alpha', '/tmp/alpha'),)
        bridge = MagicMock()
        bridge.tools = [{'name': 'force_terminate', 'inputSchema': {'type': 'object'}}]
        with patch.object(worker, 'start', return_value=object()) as launch, \
             patch.object(worker, 'PersonalCommanderPipe', return_value=bridge) as create, \
             patch.object(worker, 'run_session', return_value='idle_timeout'):
            self.assertEqual(worker.serve_once(**self.options), 'idle_timeout')
        launch.assert_called_once_with('/tmp/project', '/tmp/bundle', ['/opt/commander/run'],
                                       additional_projects=(('alpha', '/tmp/alpha'),))
        self.assertEqual(create.call_args.args[1], ['/workspace', '/projects/alpha'])
        bridge.close.assert_called_once()

    def test_transport_failure_is_sanitized_and_closes_sandbox(self):
        closed = []
        class Bridge:
            tools = []
            def __init__(self, *_args): pass
            def dispatch(self, *_args): pass
            def close(self): closed.append(True)
        with patch.object(worker, 'start', return_value=object()), \
             patch.object(worker, 'PersonalCommanderPipe', Bridge), \
             patch.object(worker, 'run_session', side_effect=ValueError('secret fixture')):
            with self.assertRaises(worker.LinuxPersonalWorkerDenied) as error:
                worker.serve_once(**self.options)
        self.assertEqual(str(error.exception), 'linux_personal_worker_denied')
        self.assertEqual(closed, [True])

    def test_transient_disconnect_reuses_sandbox_and_stops_after_revocation(self):
        process = MagicMock()
        process.poll.return_value = None
        bridge = MagicMock()
        bridge.tools = [{'name': 'force_terminate', 'inputSchema': {'type': 'object'}}]
        states = iter([None, True, False])
        delays = []
        self.options.update(grant_state=lambda: next(states), sleep=delays.append)
        with patch.object(worker, 'start', return_value=process) as launch, \
             patch.object(worker, 'PersonalCommanderPipe', return_value=bridge) as create_bridge, \
             patch.object(worker, 'run_session', side_effect=[
                 worker.PersonalTransportDenied('fixture'), 'idle_timeout']) as session:
            self.assertEqual(worker.serve_once(**self.options), 'grant_inactive')
        launch.assert_called_once()
        create_bridge.assert_called_once()
        self.assertEqual(session.call_count, 2)
        self.assertEqual(delays, [5, 5])
        bridge.close.assert_called_once()

    def test_dead_sandbox_is_not_reconnected(self):
        process = MagicMock()
        process.poll.return_value = 1
        bridge = MagicMock()
        bridge.tools = [{'name': 'force_terminate', 'inputSchema': {'type': 'object'}}]
        self.options.update(grant_state=lambda: True, sleep=lambda _delay: None)
        with patch.object(worker, 'start', return_value=process), \
             patch.object(worker, 'PersonalCommanderPipe', return_value=bridge), \
             patch.object(worker, 'run_session', side_effect=worker.PersonalTransportDenied('fixture')) as session:
            with self.assertRaises(worker.LinuxPersonalWorkerDenied):
                worker.serve_once(**self.options)
        session.assert_called_once()
        bridge.close.assert_called_once()

    def test_failed_dispatcher_is_closed_without_replaying_the_call(self):
        process = MagicMock()
        process.poll.return_value = None
        bridge = MagicMock()
        bridge.tools = [{'name': 'write_file', 'inputSchema': {'type': 'object'}},
                        {'name': 'force_terminate', 'inputSchema': {'type': 'object'}}]
        bridge.dispatch.side_effect = ValueError('pipe broke after an ambiguous write')
        claimed = []
        self.options.update(grant_state=lambda: True, sleep=lambda _delay: None,
                            claim_call=lambda ident: claimed.append(ident) or True)
        def session(**kwargs):
            if claimed:
                raise AssertionError('failed dispatcher was reconnected')
            kwargs['claim_call']('call-1')
            try:
                kwargs['dispatch']('write_file', {'path': '/workspace/test'})
            except ValueError:
                raise worker.PersonalTransportDenied('sanitized') from None
        with patch.object(worker, 'start', return_value=process), \
             patch.object(worker, 'PersonalCommanderPipe', return_value=bridge), \
             patch.object(worker, 'run_session', side_effect=session) as run_session:
            with self.assertRaises(worker.LinuxPersonalWorkerDenied):
                worker.serve_once(**self.options)
        run_session.assert_called_once()
        bridge.dispatch.assert_called_once()
        bridge.close.assert_called_once()
        self.assertEqual(claimed, ['call-1'])


if __name__ == '__main__':
    unittest.main()
