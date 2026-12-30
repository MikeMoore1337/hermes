"""Personal worker ordering and reconnect behavior with synthetic callbacks."""
import unittest
from unittest.mock import MagicMock, patch

from device_fabric.native_brc_enrollment import Paired
from device_fabric import windows_personal_commander_config as config
from device_fabric import windows_personal_commander_worker as worker
from device_fabric.windows_personal_commander_pipe import PersonalPipeDenied
from device_fabric.windows_personal_commander_transport import PersonalTransportDenied

SID = "S-1-5-21-1-2-3-1001"
DEVICE = "h454-win-personal-" + "a" * 32
TOKEN = "brc_dev_" + "b" * 64
CA = b"-----BEGIN CERTIFICATE-----\nSYNTHETIC\n-----END CERTIFICATE-----\n"
BUNDLE = "c" * 64


class Bridge:
    def __init__(self, *_args):
        self.tools = [{'name': 'force_terminate', 'inputSchema': {'type': 'object'}}]
        self.closed = False

    def dispatch(self, _name, _args):
        return {"content": []}

    def close(self):
        self.closed = True


class PersonalWorkerTests(unittest.TestCase):
    def setUp(self):
        self.raw = config.prepare_config(Paired("windows-personal", DEVICE, TOKEN,
            "wss://hermes.mikemoore.top/ws"), owner_sid=SID, release_sha="d" * 40,
            ca=CA, bundle_sha256=BUNDLE, now=1000, seal=lambda *_a, **_k: b"s" * 64)
        self.events = []
        self.bridge = Bridge()
        self.args = {"current_sid": lambda: SID, "ca": CA,
            "verify_bundle": lambda: self.events.append("verify") or BUNDLE,
            "isolation_verified": lambda: self.events.append("isolation") or True,
            "attach_job": lambda: self.events.append("job"),
            "start_dispatcher": lambda: self.events.append("start") or object(),
            "connector": lambda *_a, **_k: None,
            "status_factory": lambda _id, _token: lambda: True,
            "claim_call": lambda _id: True,
            "pause": lambda seconds: self.events.append(("pause", seconds)),
            "decrypt": lambda *_a, **_k: self.events.append("decrypt") or TOKEN}

    def test_checks_bundle_before_unseal_and_attaches_job_before_launch(self):
        with patch.object(worker, "PersonalCommanderPipe", return_value=self.bridge), \
             patch.object(worker, "run_session", side_effect=PersonalTransportDenied("synthetic")) as session:
            outcome = worker.serve(self.raw, **self.args)
        self.assertEqual(outcome, "reconnect_exhausted")
        self.assertEqual(self.events[:5], ["isolation", "verify", "decrypt", "job", "start"])
        self.assertEqual(session.call_args.kwargs['config_release_sha'], 'd' * 40)
        self.assertEqual(session.call_args.kwargs['config_bundle_sha256'], BUNDLE)
        self.assertEqual(len([item for item in self.events if isinstance(item, tuple)]), worker.MAX_RECONNECTS)
        self.assertTrue(self.bridge.closed)

    def test_wrong_bundle_or_inactive_device_never_starts_a_process(self):
        self.args['session_settings_factory'] = lambda: self.events.append('settings') or object()
        self.args["verify_bundle"] = lambda: "e" * 64
        with self.assertRaises(worker.PersonalWorkerDenied):
            worker.serve(self.raw, **self.args)
        self.assertNotIn("decrypt", self.events)
        self.assertNotIn("job", self.events)
        self.assertNotIn('settings', self.events)
        self.args["verify_bundle"] = lambda: BUNDLE
        self.args["status_factory"] = lambda _id, _token: lambda: False
        with self.assertRaises(worker.PersonalWorkerDenied):
            worker.serve(self.raw, **self.args)
        self.assertNotIn("job", self.events)
        self.assertNotIn('settings', self.events)

    def test_session_settings_are_created_after_grant_and_advertised(self):
        from device_fabric.windows_personal_commander_transport import CONFIG_SET_SCHEMA
        settings = object()
        self.args['session_settings_factory'] = lambda: self.events.append('settings') or settings
        with patch.object(worker, 'PersonalCommanderPipe', return_value=self.bridge), \
             patch.object(worker, 'run_session', side_effect=PersonalTransportDenied('synthetic')) as session:
            outcome = worker.serve(self.raw, **self.args)
        self.assertEqual(outcome,'reconnect_exhausted')
        self.assertLess(self.events.index('decrypt'),self.events.index('settings'))
        self.assertIs(session.call_args.kwargs['session_settings'],settings)
        self.assertIn(CONFIG_SET_SCHEMA,session.call_args.kwargs['tools'])

    def test_setting_change_reconnects_without_restarting_dispatcher(self):
        settings=object()
        factory=MagicMock(return_value=settings)
        self.args['session_settings_factory']=factory
        outcomes=['settings_reload_requested'] + [PersonalTransportDenied('synthetic')]*worker.MAX_RECONNECTS
        with patch.object(worker,'PersonalCommanderPipe',return_value=self.bridge), \
             patch.object(worker,'run_session',side_effect=outcomes) as session:
            self.assertEqual(worker.serve(self.raw,**self.args),'reconnect_exhausted')
        self.assertEqual(session.call_count,worker.MAX_RECONNECTS+1)
        self.assertTrue(all(call.kwargs['session_settings'] is settings for call in session.call_args_list))
        self.assertEqual(self.events.count('start'),1)
        factory.assert_called_once()

    def test_terminal_setting_applies_after_reconnect_without_restarting_broker(self):
        from device_fabric.windows_personal_commander_transport import CONFIG_TERMINAL_SCHEMA
        class Settings:
            value = 2
            def read_terminal(self):
                return {'revision':1,'max_terminal_sessions':self.value,'previous_max_terminal_sessions':8}
            def set_terminal(self, **_kwargs): pass
        class Broker:
            def __init__(self): self.values=[]
            def configure_session_limit(self,value): self.values.append(value)
            def session_limit(self): return self.values[-1]
            def dispatch(self,*_args): return {'content':[]}
            def close(self): pass
        settings,broker=Settings(),Broker()
        self.args['session_settings_factory']=lambda:settings
        self.args['terminal_broker']=broker
        def session(**kwargs):
            self.assertIn(CONFIG_TERMINAL_SCHEMA,kwargs['tools'])
            self.assertEqual(kwargs['active_terminal_sessions'],settings.value)
            if settings.value == 2:
                settings.value=3
                return 'settings_reload_requested'
            raise PersonalTransportDenied('synthetic')
        with patch.object(worker,'PersonalCommanderPipe',return_value=self.bridge), \
             patch.object(worker,'run_session',side_effect=session):
            self.assertEqual(worker.serve(self.raw,**self.args),'reconnect_exhausted')
        self.assertEqual(broker.values,[2]+[3]*worker.MAX_RECONNECTS)
        self.assertEqual(self.events.count('start'),1)

    def test_terminal_setting_requires_an_enforcing_broker(self):
        class Settings:
            def read_terminal(self):
                return {'revision':1,'max_terminal_sessions':1,'previous_max_terminal_sessions':8}
        class Broker:
            def dispatch(self,*_args): return {'content':[]}
            def close(self): pass
        self.args['session_settings_factory']=Settings
        self.args['terminal_broker']=Broker()
        with patch.object(worker,'PersonalCommanderPipe',return_value=self.bridge), \
             patch.object(worker,'run_session') as session:
            with self.assertRaises(worker.PersonalWorkerDenied):
                worker.serve(self.raw,**self.args)
        session.assert_not_called()

    def test_persisted_terminal_limit_controls_real_broker_across_reconnect(self):
        import tempfile
        from pathlib import Path
        from device_fabric.personal_replay import PersonalReplay
        from device_fabric.personal_session_settings import PersonalSessionSettings
        from device_fabric.windows_personal_terminal_sessions import PersonalTerminalSessions
        class Terminal:
            next_pid=1000
            def __init__(self,*_args,**_kwargs):
                type(self).next_pid+=1
                self.pid=type(self).next_pid
                self.closed=False
            def read(self): return b''
            def poll(self): return None
            def close(self): self.closed=True
        created=[]
        def factory(*args,**kwargs):
            terminal=Terminal(*args,**kwargs);created.append(terminal);return terminal
        with tempfile.TemporaryDirectory(prefix='h1063-terminal-worker-') as temporary:
            directory=Path(temporary).resolve()
            replay=PersonalReplay(directory,create=True)
            settings=PersonalSessionSettings(directory,DEVICE,marker_exists=replay.contains,marker_claim=replay.claim)
            broker=PersonalTerminalSessions(1,'synthetic',factory=factory,encoding='utf-8')
            self.args['session_settings_factory']=lambda:settings
            self.args['terminal_broker']=broker
            phase=0
            def session(**kwargs):
                nonlocal phase
                start=lambda:kwargs['dispatch']('start_process',{'command':'synthetic','timeout_ms':0})
                if phase==0:
                    self.assertEqual(kwargs['active_terminal_sessions'],8)
                    self.assertFalse(start()['isError']);self.assertFalse(start()['isError'])
                    settings.set_terminal(expected_revision=0,value=1,request_id='terminal-narrow')
                    phase=1
                    return 'settings_reload_requested'
                if phase==1:
                    self.assertEqual(kwargs['active_terminal_sessions'],1)
                    self.assertTrue(start()['isError'])
                    self.assertTrue(all(not terminal.closed for terminal in created))
                    settings.set_terminal(expected_revision=1,value=8,request_id='terminal-restore')
                    phase=2
                    return 'settings_reload_requested'
                self.assertEqual(kwargs['active_terminal_sessions'],8)
                if phase==2:
                    self.assertFalse(start()['isError']);phase=3
                raise PersonalTransportDenied('synthetic')
            with patch.object(worker,'PersonalCommanderPipe',return_value=self.bridge), \
                 patch.object(worker,'run_session',side_effect=session):
                self.assertEqual(worker.serve(self.raw,**self.args),'reconnect_exhausted')
            self.assertEqual(phase,3)
            self.assertEqual(len(created),3)
            self.assertTrue(all(terminal.closed for terminal in created))

    def test_terminal_setting_rejects_malformed_snapshot(self):
        class Settings:
            def read_terminal(self):
                return {'revision':0,'max_terminal_sessions':False,'previous_max_terminal_sessions':None}
        self.args['session_settings_factory']=Settings
        with patch.object(worker,'PersonalCommanderPipe',return_value=self.bridge), \
             patch.object(worker,'run_session') as session:
            with self.assertRaises(worker.PersonalWorkerDenied):
                worker.serve(self.raw,**self.args)
        session.assert_not_called()

    def test_initial_status_outage_requests_retry_without_starting_dispatcher(self):
        self.args["status_factory"] = lambda _id, _token: lambda: None
        self.assertEqual(worker.serve(self.raw, **self.args), "reconnect_exhausted")
        self.assertNotIn("job", self.events)
        self.assertNotIn("start", self.events)

    def test_missing_os_confinement_never_unseals_or_starts(self):
        self.args["isolation_verified"] = lambda: False
        with self.assertRaises(worker.PersonalWorkerDenied):
            worker.serve(self.raw, **self.args)
        self.assertNotIn("verify", self.events)
        self.assertNotIn("decrypt", self.events)
        self.assertNotIn("job", self.events)

    def test_failed_pipe_stops_worker_without_retrying_an_effect(self):
        def broken(*_args):
            raise PersonalPipeDenied("synthetic")
        self.bridge.dispatch = broken
        def session(**kwargs):
            try:
                kwargs["dispatch"]("write_file", {})
            except PersonalPipeDenied:
                raise PersonalTransportDenied("synthetic") from None
        with patch.object(worker, "PersonalCommanderPipe", return_value=self.bridge), \
             patch.object(worker, "run_session", side_effect=session) as run:
            self.assertEqual(worker.serve(self.raw, **self.args), "dispatcher_failed")
        self.assertEqual(run.call_count, 1)
        self.assertTrue(self.bridge.closed)

    def test_lost_os_confinement_stops_without_reconnect(self):
        states = iter((True, False))
        self.args["isolation_verified"] = lambda: next(states)
        with patch.object(worker, "PersonalCommanderPipe", return_value=self.bridge), \
             patch.object(worker, "run_session", side_effect=PersonalTransportDenied("synthetic")) as run:
            self.assertEqual(worker.serve(self.raw, **self.args), "isolation_lost")
        self.assertEqual(run.call_count, 1)
        self.assertTrue(self.bridge.closed)

    def test_failed_config_pipe_restarts_without_polling_the_closed_process(self):
        from device_fabric.windows_appcontainer_terminal import TerminalDenied
        from device_fabric.windows_personal_commander_transport import LOCAL_LIMITS_TOOL

        process = MagicMock()
        process.poll.side_effect = TerminalDenied('synthetic closed process')
        self.args['start_dispatcher'] = lambda: process
        self.bridge.dispatch = MagicMock(side_effect=PersonalPipeDenied('synthetic closed pipe'))

        def session(**kwargs):
            try:
                kwargs['config_limits']()
            except PersonalPipeDenied:
                raise PersonalTransportDenied('synthetic limits failure') from None

        with patch.object(worker, 'PersonalCommanderPipe', return_value=self.bridge), \
             patch.object(worker, 'run_session', side_effect=session) as run:
            self.assertEqual(worker.serve(self.raw, **self.args), 'dispatcher_failed')

        run.assert_called_once()
        self.bridge.dispatch.assert_called_once_with(LOCAL_LIMITS_TOOL, {})
        process.poll.assert_not_called()
        self.assertTrue(self.bridge.closed)

    def test_isolation_failure_during_session_closes_brokers_even_if_next_scan_would_pass(self):
        isolation = MagicMock(side_effect=(True, False, True))
        terminal = MagicMock()
        project = MagicMock()
        project.reload_pending.return_value = True
        self.args.update(isolation_verified=isolation, terminal_broker=terminal, project_broker=project)

        def denied_session(**kwargs):
            self.assertFalse(kwargs['is_active']())
            raise PersonalTransportDenied('synthetic')

        with patch.object(worker, 'PersonalCommanderPipe', return_value=self.bridge), \
             patch.object(worker, 'run_session', side_effect=denied_session) as run:
            self.assertEqual(worker.serve(self.raw, **self.args), 'isolation_lost')
        run.assert_called_once()
        self.assertEqual(isolation.call_count, 2)
        project.reload_pending.assert_not_called()
        project.close.assert_called_once()
        terminal.close.assert_called_once()
        self.assertTrue(self.bridge.closed)

    def test_idle_dispatcher_exit_requests_fresh_worker_without_replaying(self):
        class ExitedProcess:
            def poll(self):
                return 1
        states = iter((True, False))
        self.args["isolation_verified"] = lambda: next(states)
        self.args["start_dispatcher"] = lambda: ExitedProcess()
        with patch.object(worker, "PersonalCommanderPipe", return_value=self.bridge), \
             patch.object(worker, "run_session", side_effect=PersonalTransportDenied("synthetic")) as run:
            self.assertEqual(worker.serve(self.raw, **self.args), "dispatcher_failed")
        self.assertEqual(run.call_count, 1)
        self.assertTrue(self.bridge.closed)

    def test_import_call_is_advertised_and_dispatched_to_owned_broker(self):
        class Broker:
            closed = False
            calls = []
            def dispatch(self, args):
                self.calls.append(args)
                return {'content': [{'type': 'text', 'text': 'started'}], 'isError': False}
            def close(self):
                self.closed = True
        broker = Broker()
        self.args['import_broker'] = broker
        def session(**kwargs):
            self.assertIn('import_public_project', {tool['name'] for tool in kwargs['tools']})
            self.assertEqual(kwargs['dispatch']('import_public_project', {'action': 'status'})['content'][0]['text'], 'started')
            raise PersonalTransportDenied('synthetic')
        with patch.object(worker, 'PersonalCommanderPipe', return_value=self.bridge), \
             patch.object(worker, 'run_session', side_effect=session):
            self.assertEqual(worker.serve(self.raw, **self.args), 'reconnect_exhausted')
        self.assertEqual(len(broker.calls), worker.MAX_RECONNECTS)
        self.assertTrue(broker.closed)

    def test_vps_registration_is_advertised_only_with_owned_broker(self):
        class Broker:
            def __init__(self): self.calls, self.closed = [], False
            def dispatch(self, args):
                self.calls.append(args)
                return {'content': [{'type': 'text', 'text': 'plan_pass'}], 'isError': False}
            def close(self): self.closed = True
        broker = Broker()
        self.args['vps_broker'] = broker
        def session(**kwargs):
            self.assertIn('connect_original_vps_project', {tool['name'] for tool in kwargs['tools']})
            self.assertEqual(kwargs['dispatch']('connect_original_vps_project', {'mode': 'plan'})['content'][0]['text'], 'plan_pass')
            raise PersonalTransportDenied('synthetic')
        with patch.object(worker, 'PersonalCommanderPipe', return_value=self.bridge), \
             patch.object(worker, 'run_session', side_effect=session):
            self.assertEqual(worker.serve(self.raw, **self.args), 'reconnect_exhausted')
        self.assertEqual(len(broker.calls), worker.MAX_RECONNECTS)
        self.assertTrue(broker.closed)

    def test_committed_registration_reloads_after_lost_response_without_replay(self):
        class Broker:
            pending = False
            closed = False
            calls = 0
            def dispatch(self, args):
                self.calls += 1
                self.pending = True
                return {'content': [], 'isError': False}
            def reload_pending(self): return self.pending
            def close(self): self.closed = True
        broker = Broker()
        self.args['project_broker'] = broker
        def interrupted_session(**kwargs):
            self.assertIn('connect_original_windows_project', {tool['name'] for tool in kwargs['tools']})
            kwargs['dispatch']('connect_original_windows_project', {'path': 'synthetic', 'mode': 'execute'})
            raise PersonalTransportDenied('response lost')
        with patch.object(worker, 'PersonalCommanderPipe', return_value=self.bridge), \
             patch.object(worker, 'run_session', side_effect=interrupted_session) as session:
            self.assertEqual(worker.serve(self.raw, **self.args), 'reload_requested')
        self.assertEqual(session.call_count, 1)
        self.assertEqual(broker.calls, 1)
        self.assertTrue(broker.closed)

    def test_terminal_calls_use_only_the_owned_broker_and_close_it(self):
        class Broker:
            def __init__(self):
                self.calls = []
                self.closed = False
            def dispatch(self, name, args):
                self.calls.append((name, args))
                return {"content": [{"type": "text", "text": "broker"}], "isError": False}
            def close(self):
                self.closed = True
        broker = Broker()
        self.args["terminal_broker"] = broker
        states = iter((True, False))
        self.args["isolation_verified"] = lambda: next(states)
        observed = []
        def session(**kwargs):
            observed.append(kwargs["dispatch"]("start_process", {"command": "synthetic", "timeout_ms": 0}))
            self.assertIn('kill_process', {tool['name'] for tool in kwargs['tools']})
            observed.append(kwargs['dispatch']('force_terminate', {'pid': 123}))
            observed.append(kwargs["dispatch"]("write_file", {}))
            raise PersonalTransportDenied("synthetic")
        with patch.object(worker, "PersonalCommanderPipe", return_value=self.bridge), \
             patch.object(worker, "run_session", side_effect=session):
            self.assertEqual(worker.serve(self.raw, **self.args), "isolation_lost")
        self.assertEqual(broker.calls, [("start_process", {"command": "synthetic", "timeout_ms": 0}),
                                        ('force_terminate', {'pid': 123})])
        self.assertEqual(observed[0]["content"][0]["text"], "broker")
        self.assertEqual(observed[1]["content"][0]["text"], "broker")
        self.assertEqual(observed[2], {"content": []})
        self.assertTrue(broker.closed)

    def test_terminal_without_broker_is_denied_without_fallback(self):
        states = iter((True, False))
        self.args["isolation_verified"] = lambda: next(states)
        observed = []
        def session(**kwargs):
            observed.append(kwargs["dispatch"]("start_process", {"command": "synthetic", "timeout_ms": 0}))
            raise PersonalTransportDenied("synthetic")
        with patch.object(worker, "PersonalCommanderPipe", return_value=self.bridge), \
             patch.object(worker, "run_session", side_effect=session):
            self.assertEqual(worker.serve(self.raw, **self.args), "isolation_lost")
        self.assertTrue(observed[0]["isError"])
        self.assertEqual(observed[0]["content"][0]["text"], "H454_PERSONAL_TERMINAL_UNAVAILABLE")

    def test_trusted_isolated_bridge_factory_is_used_and_closed(self):
        calls = []
        def factory(process, roots):
            calls.append((process, roots))
            return self.bridge
        self.args["bridge_factory"] = factory
        states = iter((True, False))
        self.args["isolation_verified"] = lambda: next(states)
        with patch.object(worker, "run_session", side_effect=PersonalTransportDenied("synthetic")):
            self.assertEqual(worker.serve(self.raw, **self.args), "isolation_lost")
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0][1], list(config.PERSONAL_ROOTS.values()))
        self.assertTrue(self.bridge.closed)

    def test_yfc_profile_supplies_only_its_bound_root_to_the_bridge(self):
        self.raw = config.prepare_config(Paired("windows-personal", DEVICE, TOKEN,
            "wss://hermes.mikemoore.top/ws"), owner_sid=SID, release_sha="d" * 40,
            ca=CA, bundle_sha256=BUNDLE, now=1000, profile="yfc-dev", seal=lambda *_a, **_k: b"s" * 64)
        calls = []
        self.args["bridge_factory"] = lambda _process, roots: calls.append(roots) or self.bridge
        states = iter((True, False))
        self.args["isolation_verified"] = lambda: next(states)
        with patch.object(worker, "run_session", side_effect=PersonalTransportDenied("synthetic")):
            self.assertEqual(worker.serve(self.raw, **self.args), "isolation_lost")
        self.assertEqual(calls, [[r"D:\Pet-projects\yfc-dev"]])

    def test_owner_project_roots_reach_the_bridge_only_after_unseal(self):
        roots = (r'D:\Pet-projects\yfc-dev', r'D:\Pet-projects\hermes')
        self.raw = config.prepare_config(Paired('windows-personal', DEVICE, TOKEN,
            'wss://hermes.mikemoore.top/ws'), owner_sid=SID, release_sha='d' * 40,
            ca=CA, bundle_sha256=BUNDLE, now=1000, profile='owner-projects', roots=roots,
            seal=lambda *_args, **_kwargs: b's' * 64)
        calls = []
        self.args['bridge_factory'] = lambda _process, selected: calls.append(selected) or self.bridge
        states = iter((True, False))
        self.args['isolation_verified'] = lambda: next(states)
        with patch.object(worker, 'run_session', side_effect=PersonalTransportDenied('synthetic')):
            self.assertEqual(worker.serve(self.raw, **self.args), 'isolation_lost')
        self.assertEqual(calls, [list(roots)])

    def test_failed_bridge_construction_closes_owned_isolated_process(self):
        class OwnedProcess:
            closed = False
            def close(self):
                self.closed = True
        process = OwnedProcess()
        self.args["start_dispatcher"] = lambda: process
        self.args["bridge_factory"] = lambda *_args: (_ for _ in ()).throw(ValueError("synthetic"))
        with self.assertRaises(worker.PersonalWorkerDenied):
            worker.serve(self.raw, **self.args)
        self.assertTrue(process.closed)

    def test_dispatcher_exit_before_ready_cleans_up_without_opening_session(self):
        from device_fabric.windows_personal_appcontainer_pipe import DispatcherExited
        process, broker = MagicMock(), MagicMock()
        self.args.update(start_dispatcher=lambda: process, terminal_broker=broker,
                         bridge_factory=MagicMock(side_effect=DispatcherExited()))
        with patch.object(worker, "run_session") as session:
            self.assertEqual(worker.serve(self.raw, **self.args), "dispatcher_exited")
        process.close.assert_called_once()
        broker.close.assert_called_once()
        session.assert_not_called()


if __name__ == "__main__":
    unittest.main()
