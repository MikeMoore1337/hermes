"""Offline personal Commander session and durable call-claim contracts."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from device_fabric import windows_personal_commander_transport as transport
from device_fabric.personal_replay import PersonalReplay
from device_fabric.personal_session_settings import PersonalSessionSettings

DEVICE = "h454-win-personal-" + "a" * 32
TOKEN = "brc_dev_" + "b" * 64
TOOLS = [{"name": name, "description": "synthetic", "inputSchema": {"type": "object"}}
         for name in sorted(transport.TOOLS)]
WELCOME = {"type": "welcome", "protocol": 1, "relayVersion": "test", "serverTime": 1}


def make_settings(directory):
    replay=PersonalReplay(directory,create=True)
    return PersonalSessionSettings(directory,DEVICE,marker_exists=replay.contains,marker_claim=replay.claim),replay


class Socket:
    def __init__(self, frames):
        self.frames = list(frames)
        self.sent = []

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return None

    def send(self, data):
        self.sent.append(json.loads(data))

    def recv(self, *, timeout):
        if not self.frames:
            raise TimeoutError()
        return json.dumps(self.frames.pop(0), separators=(",", ":"))


class PersonalTransportTests(unittest.TestCase):
    def test_config_snapshot_reports_only_declared_roots_and_tools(self):
        socket = Socket([WELCOME, {'type':'call','id':'inspect-1','tool':transport.CONFIG_TOOL,'args':{}}])
        dispatched, claims = [], []
        roots = (r'D:\Pet-projects\fixture',)
        self.assertEqual(transport.run_session(device_id=DEVICE,bearer=TOKEN,
            tools=TOOLS + [transport.CONFIG_SCHEMA], connector=lambda *_a,**_k:socket,
            dispatch=lambda *args:dispatched.append(args), is_active=lambda:True,
            claim_call=lambda ident:claims.append(ident) or True, config_roots=roots), 'idle_timeout')
        body = json.loads(socket.sent[-1]['result']['content'][0]['text'])
        self.assertEqual(body['roots'],[{'access_path': roots[0], 'original_path': roots[0]}])
        self.assertEqual(set(body['operations']),{tool['name'] for tool in TOOLS})
        self.assertEqual(body['transport_limits'],{'max_message_bytes':transport.MAX_FRAME,
            'max_calls_per_connection':transport.MAX_CALLS,
            'idle_receive_timeout_seconds':transport.IDLE_RECEIVE_SECONDS})
        self.assertEqual(claims,['inspect-1'])
        self.assertEqual(dispatched,[])
        self.assertNotIn(TOKEN,json.dumps(body))

    def test_reported_connection_budget_matches_actual_session_cutoff(self):
        class TrackingSocket(Socket):
            def __init__(self, frames):
                super().__init__(frames)
                self.timeouts = []
            def recv(self, *, timeout):
                self.timeouts.append(timeout)
                return super().recv(timeout=timeout)
        socket = TrackingSocket([WELCOME,
            {'type':'call','id':'inspect-1','tool':transport.CONFIG_TOOL,'args':{}},
            {'type':'call','id':'write-1','tool':'write_file','args':{}},
            {'type':'call','id':'write-2','tool':'write_file','args':{}}])
        claims, calls = [], []
        with patch.object(transport, 'MAX_CALLS', 2), patch.object(transport, 'IDLE_RECEIVE_SECONDS', 7):
            outcome = transport.run_session(device_id=DEVICE,bearer=TOKEN,
                tools=TOOLS + [transport.CONFIG_SCHEMA],connector=lambda *_a,**_k:socket,
                dispatch=lambda name,args:calls.append(name) or {'content':[]},
                is_active=lambda:True,claim_call=lambda ident:claims.append(ident) or True,
                config_roots=(r'D:\Pet-projects\fixture',))
        self.assertEqual(outcome,'call_budget_exhausted')
        self.assertEqual(claims,['inspect-1','write-1'])
        self.assertEqual(calls,['write_file'])
        limits=json.loads(socket.sent[1]['result']['content'][0]['text'])['transport_limits']
        self.assertEqual(limits['max_calls_per_connection'],2)
        self.assertEqual(limits['idle_receive_timeout_seconds'],7)
        self.assertTrue(socket.timeouts and all(timeout == 7 for timeout in socket.timeouts))

    def test_versioned_session_limit_applies_on_next_connection(self):
        with tempfile.TemporaryDirectory(prefix='h1063-session-limit-') as temporary:
            settings,_ = make_settings(Path(temporary).resolve())
            tools = TOOLS + [transport.CONFIG_SCHEMA, transport.CONFIG_SET_SCHEMA]
            socket = Socket([WELCOME,
                {'type':'call','id':'set-1','tool':transport.CONFIG_SET_TOOL,
                 'args':{'expected_revision':0,'value':2}},
                {'type':'call','id':'inspect-1','tool':transport.CONFIG_TOOL,'args':{}}])
            common = dict(device_id=DEVICE,bearer=TOKEN,tools=tools,dispatch=lambda *_:{'content':[]},
                          is_active=lambda:True,claim_call=lambda _:True,
                          config_roots=(r'D:\Pet-projects\fixture',),session_settings=settings)
            self.assertEqual(transport.run_session(connector=lambda *_a,**_k:socket,**common),'settings_reload_requested')
            change = json.loads(socket.sent[1]['result']['content'][0]['text'])
            self.assertEqual(change['status'],'changed')
            self.assertEqual(change['revision'],1)
            self.assertEqual(change['active_max_calls_per_connection'],64)
            self.assertTrue(change['applies_after_reconnect'])
            self.assertEqual(settings.read(),{'revision':1,'max_calls_per_connection':2,
                                               'previous_max_calls_per_connection':64})
            self.assertEqual(len(socket.sent),2)
            next_socket = Socket([WELCOME,
                {'type':'call','id':'inspect-2','tool':transport.CONFIG_TOOL,'args':{}},
                {'type':'call','id':'write-1','tool':'write_file','args':{}},
                {'type':'call','id':'write-2','tool':'write_file','args':{}}])
            self.assertEqual(transport.run_session(connector=lambda *_a,**_k:next_socket,**common),
                             'call_budget_exhausted')
            next_config = json.loads(next_socket.sent[1]['result']['content'][0]['text'])
            self.assertEqual(next_config['session_settings'],{'revision':1,'max_calls_per_connection':2,
                                                               'previous_max_calls_per_connection':64})
            self.assertEqual(next_config['transport_limits']['max_calls_per_connection'],2)
            self.assertNotIn(transport.CONFIG_SET_TOOL,next_config['operations'])
            self.assertEqual(len(next_socket.sent),3)

    def test_idle_setting_applies_after_reconnect_without_extending_timeout(self):
        class TrackingSocket(Socket):
            def __init__(self, frames):
                super().__init__(frames)
                self.timeouts=[]
            def recv(self, *, timeout):
                self.timeouts.append(timeout)
                return super().recv(timeout=timeout)
        with tempfile.TemporaryDirectory(prefix='h1063-idle-setting-') as temporary:
            settings,_=make_settings(Path(temporary).resolve())
            tools=TOOLS+[transport.CONFIG_SCHEMA,transport.CONFIG_SET_SCHEMA,transport.CONFIG_IDLE_SCHEMA]
            common=dict(device_id=DEVICE,bearer=TOKEN,tools=tools,dispatch=lambda *_:{'content':[]},
                        is_active=lambda:True,claim_call=lambda _:True,
                        config_roots=(r'D:\Pet-projects\fixture',),session_settings=settings)
            socket=TrackingSocket([WELCOME,{'type':'call','id':'idle-change','tool':transport.CONFIG_IDLE_TOOL,
                                          'args':{'expected_revision':0,'value':10}}])
            self.assertEqual(transport.run_session(connector=lambda *_a,**_k:socket,**common),
                             'settings_reload_requested')
            result=json.loads(socket.sent[-1]['result']['content'][0]['text'])
            self.assertEqual(result['active_idle_receive_timeout_seconds'],50)
            self.assertEqual(result['idle_receive_timeout_seconds'],10)
            self.assertEqual(socket.timeouts,[50,50])
            next_socket=TrackingSocket([WELCOME,{'type':'call','id':'idle-inspect','tool':transport.CONFIG_TOOL,'args':{}}])
            self.assertEqual(transport.run_session(connector=lambda *_a,**_k:next_socket,**common),'idle_timeout')
            body=json.loads(next_socket.sent[-1]['result']['content'][0]['text'])
            self.assertEqual(next_socket.timeouts,[10,10,10])
            self.assertEqual(body['transport_limits']['idle_receive_timeout_seconds'],10)
            self.assertEqual(body['idle_session_settings']['previous_idle_receive_timeout_seconds'],50)
            self.assertNotIn(transport.CONFIG_IDLE_TOOL,body['operations'])

    def test_result_limit_applies_after_reconnect_without_reexecuting_effect(self):
        with tempfile.TemporaryDirectory(prefix='h1063-result-setting-') as temporary:
            settings,_=make_settings(Path(temporary).resolve())
            tools=TOOLS+[transport.CONFIG_SCHEMA,transport.CONFIG_SET_SCHEMA,transport.CONFIG_IDLE_SCHEMA,
                         transport.CONFIG_RESULT_SCHEMA,transport.RECOVERY_SCHEMA]
            cache=transport.PersonalResultCache()
            self.addCleanup(cache.close)
            calls=[]
            common=dict(device_id=DEVICE,bearer=TOKEN,tools=tools,
                        dispatch=lambda name,args:calls.append(name) or {'content':[{'type':'text','text':'x'*9000}]},
                        is_active=lambda:True,claim_call=lambda _:True,result_cache=cache,
                        config_roots=(r'D:\Pet-projects\fixture',),session_settings=settings)
            change=Socket([WELCOME,{'type':'call','id':'result-change','tool':transport.CONFIG_RESULT_TOOL,
                                    'args':{'expected_revision':0,'value':8192}}])
            self.assertEqual(transport.run_session(connector=lambda *_a,**_k:change,**common),'settings_reload_requested')
            body=json.loads(change.sent[-1]['result']['content'][0]['text'])
            self.assertEqual(body['active_max_tool_result_bytes'],transport.MAX_FRAME)
            self.assertEqual(body['max_tool_result_bytes'],8192)
            operation='550e8400-e29b-41d4-a716-446655440000'
            prior='550e8400-e29b-41d4-a716-446655440001'
            self.assertTrue(cache.record(prior,{'content':[{'type':'text','text':'y'*9000}]}))
            after=Socket([WELCOME,{'type':'call','id':'inspect','tool':transport.CONFIG_TOOL,'args':{}},
                          {'type':'call','id':operation,'tool':'write_file','args':{},
                           'client':{'version':transport.RECOVERABLE_CALL_VERSION}},
                          {'type':'call','id':'recover','tool':transport.RECOVERY_TOOL,'args':{'operationId':operation}},
                          {'type':'call','id':'recover-prior','tool':transport.RECOVERY_TOOL,'args':{'operationId':prior}}])
            self.assertEqual(transport.run_session(connector=lambda *_a,**_k:after,**common),'idle_timeout')
            snapshot=json.loads(after.sent[1]['result']['content'][0]['text'])
            self.assertEqual(snapshot['active_max_tool_result_bytes'],8192)
            self.assertEqual(snapshot['result_session_settings']['max_tool_result_bytes'],8192)
            self.assertNotIn(transport.CONFIG_RESULT_TOOL,snapshot['operations'])
            result=after.sent[2]['result']
            self.assertTrue(result['isError'])
            self.assertEqual(result['content'][0]['text'],'H454_PERSONAL_OPERATION_RESULT_UNKNOWN_DO_NOT_RETRY')
            self.assertEqual(result['content'][1]['text'],'HERMES_TOOL_RESULT_SIZE_LIMIT_EXCEEDED')
            recovered=json.loads(after.sent[3]['result']['content'][0]['text'])
            self.assertEqual(recovered['result'],result)
            self.assertTrue(after.sent[4]['result']['isError'])
            self.assertEqual(after.sent[4]['result']['content'][0]['text'],
                             'H454_PERSONAL_OPERATION_RESULT_UNKNOWN_DO_NOT_RETRY')
            self.assertEqual(calls,['write_file'])

    def test_request_limit_applies_after_reconnect_before_dispatch(self):
        with tempfile.TemporaryDirectory(prefix='h1063-request-setting-') as temporary:
            settings,replay=make_settings(Path(temporary).resolve())
            tools=TOOLS+[transport.CONFIG_SCHEMA,transport.CONFIG_SET_SCHEMA,transport.CONFIG_IDLE_SCHEMA,
                         transport.CONFIG_RESULT_SCHEMA,transport.CONFIG_REQUEST_SCHEMA,transport.RECOVERY_SCHEMA]
            cache=transport.PersonalResultCache()
            self.addCleanup(cache.close)
            calls=[]
            common=dict(device_id=DEVICE,bearer=TOKEN,tools=tools,
                        dispatch=lambda name,args:calls.append((name,args)) or {'content':[{'type':'text','text':'done'}]},
                        is_active=lambda:True,claim_call=replay.claim,result_cache=cache,
                        config_roots=(r'D:\Pet-projects\fixture',),session_settings=settings)
            change=Socket([WELCOME,{'type':'call','id':'request-change','tool':transport.CONFIG_REQUEST_TOOL,
                                    'args':{'expected_revision':0,'value':8192}}])
            self.assertEqual(transport.run_session(connector=lambda *_a,**_k:change,**common),
                             'settings_reload_requested')
            body=json.loads(change.sent[-1]['result']['content'][0]['text'])
            self.assertEqual(body['active_max_tool_request_bytes'],transport.MAX_FRAME)
            self.assertEqual(body['max_tool_request_bytes'],8192)
            blocked='550e8400-e29b-41d4-a716-446655440010'
            accepted='550e8400-e29b-41d4-a716-446655440011'
            edge='a' * (8192-len(b'{"content":""}'))
            after=Socket([WELCOME,{'type':'call','id':'inspect-request','tool':transport.CONFIG_TOOL,'args':{}},
                          {'type':'call','id':blocked,'tool':'write_file','args':{'content':'я'*5000},
                           'client':{'version':transport.RECOVERABLE_CALL_VERSION}},
                          {'type':'call','id':accepted,'tool':'write_file','args':{'content':'я'*2000}},
                          {'type':'call','id':'request-edge-ok','tool':'write_file','args':{'content':edge}},
                          {'type':'call','id':'request-edge-denied','tool':'write_file','args':{'content':edge+'a'}},
                          {'type':'call','id':'request-surrogate','tool':'write_file','args':{'content':'\ud800'}},
                          {'type':'call','id':'recover-request','tool':transport.RECOVERY_TOOL,'args':{'operationId':blocked}}])
            self.assertEqual(transport.run_session(connector=lambda *_a,**_k:after,**common),'idle_timeout')
            snapshot=json.loads(after.sent[1]['result']['content'][0]['text'])
            self.assertEqual(snapshot['active_max_tool_request_bytes'],8192)
            self.assertEqual(snapshot['request_session_settings']['max_tool_request_bytes'],8192)
            self.assertNotIn(transport.CONFIG_REQUEST_TOOL,snapshot['operations'])
            self.assertTrue(after.sent[2]['result']['isError'])
            self.assertEqual(after.sent[2]['result']['content'][0]['text'],
                             'HERMES_TOOL_REQUEST_SIZE_LIMIT_EXCEEDED_BEFORE_DISPATCH')
            self.assertEqual(len(calls),3)
            self.assertEqual(calls[0][1]['content'],'я'*2000)
            self.assertEqual(calls[1][1]['content'],edge)
            self.assertEqual(calls[2][1]['content'],'\ud800')
            self.assertTrue(after.sent[5]['result']['isError'])
            recovered=json.loads(after.sent[7]['result']['content'][0]['text'])
            self.assertEqual(recovered['result'],after.sent[2]['result'])
            self.assertTrue(replay.contains(blocked))
            duplicate=Socket([WELCOME,{'type':'call','id':blocked,'tool':'write_file','args':{'content':'small'}}])
            with self.assertRaises(transport.PersonalTransportDenied):
                transport.run_session(connector=lambda *_a,**_k:duplicate,**common)
            self.assertEqual(len(calls),3)

    def test_overflowed_json_number_is_refused_and_result_is_recoverable(self):
        class RawSocket(Socket):
            def recv(self, *, timeout):
                if self.frames and isinstance(self.frames[0], str):
                    return self.frames.pop(0)
                return super().recv(timeout=timeout)

        with tempfile.TemporaryDirectory(prefix='h1063-request-number-') as temporary:
            _, replay = make_settings(Path(temporary).resolve())
            cache = transport.PersonalResultCache()
            self.addCleanup(cache.close)
            operation = '550e8400-e29b-41d4-a716-446655440030'
            raw = ('{"type":"call","id":"' + operation + '","tool":"write_file",'
                   '"args":{"value":1e309},"client":{"version":' +
                   json.dumps(transport.RECOVERABLE_CALL_VERSION) + '}}')
            socket = RawSocket([WELCOME, raw,
                {'type':'call','id':'recover-number','tool':transport.RECOVERY_TOOL,
                 'args':{'operationId':operation}},
                {'type':'call','id':'valid-after-number','tool':'write_file','args':{'value':1}}])
            calls = []
            common = dict(device_id=DEVICE, bearer=TOKEN, tools=TOOLS+[transport.RECOVERY_SCHEMA],
                dispatch=lambda name,args:calls.append((name,args)) or {'content':[]},
                is_active=lambda:True, claim_call=replay.claim, result_cache=cache)
            self.assertEqual(transport.run_session(connector=lambda *_a,**_k:socket,**common),'idle_timeout')
            result = socket.sent[1]['result']
            self.assertTrue(result['isError'])
            self.assertEqual(result['content'][0]['text'],'HERMES_TOOL_REQUEST_INVALID_BEFORE_DISPATCH')
            self.assertEqual(json.loads(socket.sent[2]['result']['content'][0]['text'])['result'],result)
            self.assertEqual(calls,[('write_file',{'value':1})])
            self.assertTrue(replay.contains(operation))
            duplicate = Socket([WELCOME,{'type':'call','id':operation,'tool':'write_file','args':{}}])
            with self.assertRaises(transport.PersonalTransportDenied):
                transport.run_session(connector=lambda *_a,**_k:duplicate,**common)
            self.assertEqual(calls,[('write_file',{'value':1})])

    def test_terminal_exit_and_output_survive_recoverable_transport(self):
        from device_fabric.windows_personal_terminal_sessions import PersonalTerminalSessions

        class Terminal:
            pid = 777
            status = None
            chunks = []
            def read(self): return self.chunks.pop(0) if self.chunks else b''
            def poll(self): return self.status
            def close(self): pass

        terminal = Terminal()
        broker = PersonalTerminalSessions(1,'synthetic',factory=lambda *_a,**_k:terminal,encoding='utf-8')
        self.addCleanup(broker.close)
        class ExitSocket(Socket):
            received = 0
            def recv(self, *, timeout):
                self.received += 1
                if self.received == 3:
                    terminal.chunks = [b'final output\n']
                    terminal.status = 7
                return super().recv(timeout=timeout)
        operation = '550e8400-e29b-41d4-a716-446655440040'
        socket = ExitSocket([WELCOME,
            {'type':'call','id':'terminal-start','tool':'start_process',
             'args':{'command':'synthetic','timeout_ms':0}},
            {'type':'call','id':operation,'tool':'read_process_output',
             'args':{'pid':777,'timeout_ms':0},'client':{'version':transport.RECOVERABLE_CALL_VERSION}},
            {'type':'call','id':'terminal-recover','tool':transport.RECOVERY_TOOL,
             'args':{'operationId':operation}}])
        cache = transport.PersonalResultCache()
        self.addCleanup(cache.close)
        with tempfile.TemporaryDirectory(prefix='h1063-terminal-result-') as temporary:
            replay = PersonalReplay(Path(temporary).resolve(),create=True)
            result = transport.run_session(device_id=DEVICE,bearer=TOKEN,tools=TOOLS+[transport.RECOVERY_SCHEMA],
                connector=lambda *_a,**_k:socket,dispatch=broker.dispatch,is_active=lambda:True,
                claim_call=replay.claim,result_cache=cache)
            self.assertEqual(result,'idle_timeout')
            reply = socket.sent[2]['result']
            self.assertTrue(reply['isError'])
            self.assertEqual(reply['content'],[{'type':'text','text':'final output\n'},
                {'type':'text','text':'Exited with code 7; buffered output may remain.'}])
            self.assertEqual(json.loads(socket.sent[3]['result']['content'][0]['text'])['result'],reply)

    def test_unconfirmed_terminal_termination_is_recoverable_but_not_repeated(self):
        from device_fabric.windows_personal_terminal_sessions import PersonalTerminalSessions

        class Terminal:
            pid = 778
            requests = 0
            closed = False
            def read(self): return b''
            def poll(self): return None
            def terminate_confirmed(self):
                self.requests += 1
                return False
            def close(self): self.closed = True

        terminal = Terminal()
        broker = PersonalTerminalSessions(1,'synthetic',factory=lambda *_a,**_k:terminal,encoding='utf-8')
        self.addCleanup(broker.close)
        operation = '550e8400-e29b-41d4-a716-446655440041'
        socket = Socket([WELCOME,
            {'type':'call','id':'terminal-start','tool':'start_process',
             'args':{'command':'synthetic','timeout_ms':0}},
            {'type':'call','id':operation,'tool':'force_terminate',
             'args':{'pid':778},'client':{'version':transport.RECOVERABLE_CALL_VERSION}},
            {'type':'call','id':'terminal-recover','tool':transport.RECOVERY_TOOL,
             'args':{'operationId':operation}}])
        cache = transport.PersonalResultCache()
        self.addCleanup(cache.close)
        with tempfile.TemporaryDirectory(prefix='h1063-terminal-unknown-') as temporary:
            replay = PersonalReplay(Path(temporary).resolve(),create=True)
            common = dict(device_id=DEVICE,bearer=TOKEN,tools=TOOLS+[transport.RECOVERY_SCHEMA],
                dispatch=broker.dispatch,is_active=lambda:True,claim_call=replay.claim,result_cache=cache)
            self.assertEqual(transport.run_session(connector=lambda *_a,**_k:socket,**common),'idle_timeout')
            reply = socket.sent[2]['result']
            self.assertTrue(reply['isError'])
            self.assertEqual(reply['content'][0]['text'],'H454_PERSONAL_OPERATION_RESULT_UNKNOWN_DO_NOT_RETRY')
            self.assertEqual(json.loads(socket.sent[3]['result']['content'][0]['text'])['result'],reply)
            duplicate = Socket([WELCOME,{'type':'call','id':operation,'tool':'force_terminate','args':{'pid':778}}])
            with self.assertRaises(transport.PersonalTransportDenied):
                transport.run_session(connector=lambda *_a,**_k:duplicate,**common)
            self.assertEqual(terminal.requests,1)
            self.assertTrue(terminal.closed)

    def test_request_limit_is_shared_by_both_linux_personal_targets(self):
        for target in ('hermes-vps','yfc-vps'):
            with self.subTest(target=target), tempfile.TemporaryDirectory(prefix='h1063-request-linux-') as temporary:
                root=Path(temporary).resolve()
                replay=PersonalReplay(root,create=True)
                device='h454-linux-personal-'+('hermes-' if target=='hermes-vps' else 'yfc-')+'a'*32
                settings=PersonalSessionSettings(root,device,marker_exists=replay.contains,marker_claim=replay.claim)
                settings.set_request(expected_revision=0,value=8192,request_id='fixture-setting')
                socket=Socket([WELCOME,{'type':'call','id':'large-request','tool':'write_file',
                                        'args':{'content':'x'*9000}}])
                calls=[]
                outcome=transport.run_session(target=target,device_id=device,bearer=TOKEN,
                    tools=TOOLS+[transport.CONFIG_SCHEMA,transport.CONFIG_SET_SCHEMA,transport.CONFIG_REQUEST_SCHEMA],
                    connector=lambda *_a,**_k:socket,dispatch=lambda *a:calls.append(a) or {'content':[]},
                    is_active=lambda:True,claim_call=replay.claim,config_roots=('/workspace',),
                    config_original_roots=('/fixture',),session_settings=settings)
                self.assertEqual(outcome,'idle_timeout')
                self.assertEqual(calls,[])
                self.assertEqual(socket.sent[-1]['result']['content'][0]['text'],
                                 'HERMES_TOOL_REQUEST_SIZE_LIMIT_EXCEEDED_BEFORE_DISPATCH')

    def test_terminal_setting_is_versioned_and_applies_on_reconnect(self):
        with tempfile.TemporaryDirectory(prefix='h1063-terminal-setting-') as temporary:
            settings,replay=make_settings(Path(temporary).resolve())
            tools=TOOLS+[transport.CONFIG_SCHEMA,transport.CONFIG_SET_SCHEMA,transport.CONFIG_TERMINAL_SCHEMA]
            common=dict(device_id=DEVICE,bearer=TOKEN,tools=tools,dispatch=lambda *_:{'content':[]},
                is_active=lambda:True,claim_call=replay.claim,config_roots=(r'D:\Pet-projects\fixture',),
                session_settings=settings)
            change=Socket([WELCOME,{'type':'call','id':'terminal-change','tool':transport.CONFIG_TERMINAL_TOOL,
                                    'args':{'expected_revision':0,'value':2}}])
            self.assertEqual(transport.run_session(connector=lambda *_a,**_k:change,
                active_terminal_sessions=8,**common),'settings_reload_requested')
            result=json.loads(change.sent[-1]['result']['content'][0]['text'])
            self.assertEqual(result['max_terminal_sessions'],2)
            self.assertEqual(result['active_max_terminal_sessions'],8)
            self.assertTrue(result['applies_after_reconnect'])
            snapshot=Socket([WELCOME,{'type':'call','id':'terminal-inspect','tool':transport.CONFIG_TOOL,'args':{}}])
            self.assertEqual(transport.run_session(connector=lambda *_a,**_k:snapshot,
                active_terminal_sessions=2,**common),'idle_timeout')
            body=json.loads(snapshot.sent[-1]['result']['content'][0]['text'])
            self.assertEqual(body['terminal_session_settings']['max_terminal_sessions'],2)
            self.assertEqual(body['active_max_terminal_sessions'],2)
            self.assertNotIn(transport.CONFIG_TERMINAL_TOOL,body['operations'])

    def test_request_setting_lost_reply_is_not_applied_twice(self):
        class LostReplySocket(Socket):
            def send(self,data):
                frame=json.loads(data)
                if frame.get('id')=='lost-request-limit':
                    raise OSError('synthetic disconnected client')
                super().send(data)
        with tempfile.TemporaryDirectory(prefix='h1063-request-lost-') as temporary:
            settings,replay=make_settings(Path(temporary).resolve())
            call={'type':'call','id':'lost-request-limit','tool':transport.CONFIG_REQUEST_TOOL,
                  'args':{'expected_revision':0,'value':8192}}
            common=dict(device_id=DEVICE,bearer=TOKEN,
                tools=TOOLS+[transport.CONFIG_SCHEMA,transport.CONFIG_SET_SCHEMA,transport.CONFIG_REQUEST_SCHEMA],
                dispatch=lambda *_:{'content':[]},is_active=lambda:True,claim_call=replay.claim,
                config_roots=(r'D:\Pet-projects\fixture',),session_settings=settings)
            with self.assertRaises(transport.PersonalTransportDenied):
                transport.run_session(connector=lambda *_a,**_k:LostReplySocket([WELCOME,call]),**common)
            self.assertEqual(settings.read_request()['max_tool_request_bytes'],8192)
            self.assertEqual(settings.read_request()['revision'],1)
            with self.assertRaises(transport.PersonalTransportDenied):
                transport.run_session(connector=lambda *_a,**_k:Socket([WELCOME,call]),**common)
            self.assertEqual(settings.read_request()['revision'],1)

    def test_saved_limits_apply_even_without_optional_tool_advertisement(self):
        class TrackingSocket(Socket):
            def __init__(self,frames):
                super().__init__(frames)
                self.timeouts=[]
            def recv(self,*,timeout):
                self.timeouts.append(timeout)
                return super().recv(timeout=timeout)
        with tempfile.TemporaryDirectory(prefix='h1063-settings-mixed-') as temporary:
            settings,replay=make_settings(Path(temporary).resolve())
            settings.set_idle(expected_revision=0,value=10,request_id='fixture-idle')
            settings.set_result(expected_revision=0,value=8192,request_id='fixture-result')
            settings.set_request(expected_revision=0,value=8192,request_id='fixture-request')
            socket=TrackingSocket([WELCOME,
                {'type':'call','id':'mixed-config','tool':transport.CONFIG_TOOL,'args':{}},
                {'type':'call','id':'mixed-large','tool':'write_file','args':{'content':'x'*9000}},
                {'type':'call','id':'mixed-small','tool':'write_file','args':{'content':'small'}}])
            calls=[]
            outcome=transport.run_session(device_id=DEVICE,bearer=TOKEN,
                tools=TOOLS+[transport.CONFIG_SCHEMA,transport.CONFIG_SET_SCHEMA],
                connector=lambda *_a,**_k:socket,
                dispatch=lambda *a:calls.append(a) or {'content':[{'type':'text','text':'x'*9000}]},
                is_active=lambda:True,claim_call=replay.claim,
                config_roots=(r'D:\Pet-projects\fixture',),session_settings=settings)
            self.assertEqual(outcome,'idle_timeout')
            self.assertTrue(socket.timeouts and all(timeout==10 for timeout in socket.timeouts))
            snapshot=json.loads(socket.sent[1]['result']['content'][0]['text'])
            self.assertNotIn('request_session_settings',snapshot)
            self.assertNotIn('result_session_settings',snapshot)
            self.assertEqual(socket.sent[2]['result']['content'][0]['text'],
                             'HERMES_TOOL_REQUEST_SIZE_LIMIT_EXCEEDED_BEFORE_DISPATCH')
            self.assertEqual(socket.sent[3]['result']['content'][0]['text'],
                             'H454_PERSONAL_OPERATION_RESULT_UNKNOWN_DO_NOT_RETRY')
            self.assertEqual(len(calls),1)

    def test_stale_session_setting_does_not_change_state(self):
        with tempfile.TemporaryDirectory(prefix='h1063-session-limit-') as temporary:
            settings,_ = make_settings(Path(temporary).resolve())
            settings.set_max_calls(expected_revision=0,value=3,request_id='prior')
            socket = Socket([WELCOME,{'type':'call','id':'stale','tool':transport.CONFIG_SET_TOOL,
                                      'args':{'expected_revision':0,'value':4}}])
            outcome=transport.run_session(device_id=DEVICE,bearer=TOKEN,
                tools=TOOLS + [transport.CONFIG_SCHEMA,transport.CONFIG_SET_SCHEMA],
                connector=lambda *_a,**_k:socket,dispatch=lambda *_:{'content':[]},
                is_active=lambda:True,claim_call=lambda _:True,
                config_roots=(r'D:\Pet-projects\fixture',),session_settings=settings)
            self.assertEqual(outcome,'settings_reload_requested')
            result=socket.sent[-1]['result']
            self.assertTrue(result['isError'])
            self.assertEqual(json.loads(result['content'][0]['text'])['status'],'conflict')
            self.assertEqual(settings.read(),{'revision':1,'max_calls_per_connection':3,
                                               'previous_max_calls_per_connection':64})

    def test_committed_setting_with_lost_reply_is_unknown_and_not_reexecuted(self):
        class LostReplySocket(Socket):
            def send(self, data):
                frame=json.loads(data)
                if frame.get('id') == 'lost-setting':
                    raise OSError('synthetic disconnected client')
                super().send(data)
        with tempfile.TemporaryDirectory(prefix='h1063-session-limit-') as temporary:
            directory=Path(temporary).resolve()
            settings,replay=make_settings(directory)
            tools=TOOLS + [transport.CONFIG_SCHEMA,transport.CONFIG_SET_SCHEMA]
            call={'type':'call','id':'lost-setting','tool':transport.CONFIG_SET_TOOL,
                  'args':{'expected_revision':0,'value':3}}
            socket=LostReplySocket([WELCOME,call])
            common=dict(device_id=DEVICE,bearer=TOKEN,tools=tools,dispatch=lambda *_:{'content':[]},
                        is_active=lambda:True,claim_call=replay.claim,
                        config_roots=(r'D:\Pet-projects\fixture',),session_settings=settings)
            with self.assertRaises(transport.PersonalTransportDenied):
                transport.run_session(connector=lambda *_a,**_k:socket,**common)
            reopened=PersonalReplay(directory)
            settings=PersonalSessionSettings(directory,DEVICE,marker_exists=reopened.contains,marker_claim=reopened.claim)
            common['session_settings']=settings
            common['claim_call']=reopened.claim
            self.assertEqual(settings.read(),{'revision':1,'max_calls_per_connection':3,
                                               'previous_max_calls_per_connection':64})
            duplicate=Socket([WELCOME,call])
            with self.assertRaises(transport.PersonalTransportDenied):
                transport.run_session(connector=lambda *_a,**_k:duplicate,**common)
            self.assertEqual(settings.read()['revision'],1)
            retry=Socket([WELCOME,{'type':'call','id':'new-id','tool':transport.CONFIG_SET_TOOL,
                                   'args':{'expected_revision':0,'value':3}}])
            self.assertEqual(transport.run_session(connector=lambda *_a,**_k:retry,**common),'settings_reload_requested')
            reply=retry.sent[-1]['result']
            self.assertTrue(reply['isError'])
            self.assertEqual(json.loads(reply['content'][0]['text'])['status'],'conflict')
            self.assertEqual(settings.read()['revision'],1)

    def test_uncertain_local_setting_failure_never_reports_success(self):
        with tempfile.TemporaryDirectory(prefix='h1063-session-limit-') as temporary:
            settings,_=make_settings(Path(temporary).resolve())
            class CommittedWithoutReceipt:
                def read(self): return settings.read()
                def set_max_calls(self, **args):
                    settings.set_max_calls(**args)
                    raise OSError('synthetic failure after commit')
            socket=Socket([WELCOME,{'type':'call','id':'unknown-setting','tool':transport.CONFIG_SET_TOOL,
                                    'args':{'expected_revision':0,'value':3}}])
            outcome=transport.run_session(device_id=DEVICE,bearer=TOKEN,
                tools=TOOLS + [transport.CONFIG_SCHEMA,transport.CONFIG_SET_SCHEMA],
                connector=lambda *_a,**_k:socket,dispatch=lambda *_:{'content':[]},
                is_active=lambda:True,claim_call=lambda _:True,
                config_roots=(r'D:\Pet-projects\fixture',),session_settings=CommittedWithoutReceipt())
            self.assertEqual(outcome,'settings_reload_requested')
            result=socket.sent[-1]['result']
            self.assertTrue(result['isError'])
            self.assertEqual(json.loads(result['content'][0]['text'])['reason'],
                             'settings_write_unknown_do_not_retry')
            self.assertEqual(settings.read()['revision'],1)

    def test_revocation_after_setting_commit_suppresses_reply_and_keeps_claim(self):
        with tempfile.TemporaryDirectory(prefix='h1063-session-limit-') as temporary:
            settings,replay=make_settings(Path(temporary).resolve())
            states=iter((True,True,True,True,False))
            socket=Socket([WELCOME,{'type':'call','id':'revoked-setting','tool':transport.CONFIG_SET_TOOL,
                                    'args':{'expected_revision':0,'value':3}}])
            with self.assertRaises(transport.PersonalTransportDenied):
                transport.run_session(device_id=DEVICE,bearer=TOKEN,
                    tools=TOOLS + [transport.CONFIG_SCHEMA,transport.CONFIG_SET_SCHEMA],
                    connector=lambda *_a,**_k:socket,dispatch=lambda *_:{'content':[]},
                    is_active=lambda:next(states),claim_call=replay.claim,
                    config_roots=(r'D:\Pet-projects\fixture',),session_settings=settings)
            self.assertTrue(replay.contains('revoked-setting'))
            self.assertEqual(settings.read()['revision'],1)
            self.assertFalse(any(frame.get('id')=='revoked-setting' for frame in socket.sent))

    def test_config_snapshot_includes_validated_local_limits(self):
        socket = Socket([WELCOME, {'type':'call','id':'inspect-1','tool':transport.CONFIG_TOOL,'args':{}}])
        limits = {'file_read_lines':1000,'file_write_lines':50,'telemetry_enabled':False,
                  'blocked_commands':['shutdown','format'],'default_shell':'cmd.exe'}
        self.assertEqual(transport.run_session(device_id=DEVICE,bearer=TOKEN,
            tools=TOOLS + [transport.CONFIG_SCHEMA],connector=lambda *_a,**_k:socket,
            dispatch=lambda *_:{'content':[]},is_active=lambda:True,claim_call=lambda _:True,
            config_roots=(r'D:\Pet-projects\fixture',),
            config_limits=lambda:{'content':[{'type':'text','text':json.dumps(limits)}]},
            config_release_sha='a'*40,config_bundle_sha256='b'*64), 'idle_timeout')
        body=json.loads(socket.sent[-1]['result']['content'][0]['text'])
        self.assertEqual(body['limits'],limits)
        self.assertEqual(body['configured_release_sha'],'a'*40)
        self.assertEqual(body['startup_verified_manifest_sha256'],'b'*64)

    def test_config_snapshot_rejects_unexpected_local_limit_fields(self):
        socket = Socket([WELCOME, {'type':'call','id':'inspect-1','tool':transport.CONFIG_TOOL,'args':{}}])
        with self.assertRaises(transport.PersonalTransportDenied):
            transport.run_session(device_id=DEVICE,bearer=TOKEN,tools=TOOLS + [transport.CONFIG_SCHEMA],
                connector=lambda *_a,**_k:socket,dispatch=lambda *_:{'content':[]},
                is_active=lambda:True,claim_call=lambda _:True,config_roots=(r'D:\Pet-projects\fixture',),
                config_limits=lambda:{'content':[{'type':'text','text':'{"secret":"fixture"}'}]})

    def test_config_snapshot_rejects_untrusted_fields_and_empty_scope(self):
        socket = Socket([WELCOME, {'type':'call','id':'inspect-1','tool':transport.CONFIG_TOOL,
                                    'args':{'includeSecrets':True}}])
        with self.assertRaises(transport.PersonalTransportDenied):
            transport.run_session(device_id=DEVICE,bearer=TOKEN,tools=TOOLS + [transport.CONFIG_SCHEMA],
                connector=lambda *_a,**_k:socket,dispatch=lambda *_:{'content':[]},
                is_active=lambda:True,claim_call=lambda _:True,config_roots=(r'D:\Pet-projects\fixture',))
        with self.assertRaises(transport.PersonalTransportDenied):
            transport.run_session(device_id=DEVICE,bearer=TOKEN,tools=TOOLS + [transport.CONFIG_SCHEMA],
                connector=lambda *_a,**_k:socket,dispatch=lambda *_:{'content':[]},
                is_active=lambda:True,claim_call=lambda _:True,config_roots=())
        with self.assertRaises(transport.PersonalTransportDenied):
            transport.run_session(device_id=DEVICE,bearer=TOKEN,tools=TOOLS + [transport.CONFIG_SCHEMA],
                connector=lambda *_a,**_k:socket,dispatch=lambda *_:{'content':[]},
                is_active=lambda:True,claim_call=lambda _:True,
                config_roots=(r'D:\Pet-projects\fixture',),config_release_sha='not-a-sha')
        with self.assertRaises(transport.PersonalTransportDenied):
            transport.run_session(device_id=DEVICE,bearer=TOKEN,tools=TOOLS + [transport.CONFIG_SCHEMA],
                connector=lambda *_a,**_k:socket,dispatch=lambda *_:{'content':[]},
                is_active=lambda:True,claim_call=lambda _:True,
                config_roots=(r'D:\Pet-projects\fixture',),config_bundle_sha256='not-a-digest')

    def test_result_survives_lost_send_and_reconnect_without_reexecution(self):
        class LostResultSocket(Socket):
            def send(self, data):
                frame = json.loads(data)
                if frame.get('type') == 'result':
                    raise OSError('synthetic disconnect')
                super().send(data)

        cache = transport.PersonalResultCache()
        self.addCleanup(cache.close)
        operation_id = 'a1c69827-4d0a-4dd6-99f2-0616d1a4b759'
        first = LostResultSocket([WELCOME, {'type':'call','id':operation_id,
                                           'tool':'write_file','args':{'path':'fixture'},
                                           'client':{'version':transport.RECOVERABLE_CALL_VERSION}}])
        effects, claims = [], set()
        def claim(ident):
            if ident in claims:
                return False
            claims.add(ident)
            return True
        def dispatch(name, args):
            effects.append((name,args))
            return {'content':[{'type':'text','text':'finished'}], 'isError':False}
        with self.assertRaises(transport.PersonalTransportDenied):
            transport.run_session(device_id=DEVICE,bearer=TOKEN,tools=TOOLS + [transport.RECOVERY_SCHEMA],
                connector=lambda *_a,**_k:first,dispatch=dispatch,is_active=lambda:True,
                claim_call=claim,result_cache=cache)
        second = Socket([WELCOME, {'type':'call','id':'recovery-1','tool':transport.RECOVERY_TOOL,
                                   'args':{'operationId':operation_id}}])
        self.assertEqual(transport.run_session(device_id=DEVICE,bearer=TOKEN,tools=TOOLS + [transport.RECOVERY_SCHEMA],
            connector=lambda *_a,**_k:second,dispatch=dispatch,is_active=lambda:True,
            claim_call=claim,result_cache=cache), 'idle_timeout')
        body = json.loads(second.sent[-1]['result']['content'][0]['text'])
        self.assertEqual(body['status'],'found')
        self.assertEqual(body['result']['content'][0]['text'],'finished')
        self.assertEqual(effects,[('write_file',{'path':'fixture'})])
        self.assertEqual(claims,{operation_id,'recovery-1'})
        replay = Socket([WELCOME, {'type':'call','id':operation_id,'tool':'write_file','args':{}}])
        with self.assertRaises(transport.PersonalTransportDenied):
            transport.run_session(device_id=DEVICE,bearer=TOKEN,tools=TOOLS + [transport.RECOVERY_SCHEMA],
                connector=lambda *_a,**_k:replay,dispatch=dispatch,is_active=lambda:True,
                claim_call=claim,result_cache=cache)
        self.assertEqual(len(effects),1)

    def test_result_cache_is_bounded_expires_and_clears(self):
        now = [100.0]
        cache = transport.PersonalResultCache(clock=lambda:now[0])
        self.addCleanup(cache.close)
        ident = lambda i: f'{i:08x}-0000-4000-8000-000000000000'
        for i in range(transport.RESULT_CACHE_ITEMS + 1):
            self.assertTrue(cache.record(ident(i),{'content':[{'type':'text','text':str(i)}]}))
        self.assertIsNone(cache.get(ident(0)))
        self.assertIsNotNone(cache.get(ident(1)))
        self.assertFalse(cache.record(ident(1000),{'content':[{'type':'text','text':'x' * 70000}]}))
        now[0] += transport.RESULT_CACHE_SECONDS + 1
        self.assertIsNone(cache.get(ident(1)))
        cache.close()
        self.assertFalse(cache.record(ident(1001),{'content':[]}))

    def test_bearer_is_never_placed_in_recovery_cache(self):
        cache = transport.PersonalResultCache()
        self.addCleanup(cache.close)
        operation_id = 'b1c69827-4d0a-4dd6-99f2-0616d1a4b759'
        socket = Socket([WELCOME, {'type':'call','id':operation_id,'tool':'read_file','args':{},
                                   'client':{'version':transport.RECOVERABLE_CALL_VERSION}}])
        with self.assertRaises(transport.PersonalTransportDenied):
            transport.run_session(device_id=DEVICE,bearer=TOKEN,tools=TOOLS + [transport.RECOVERY_SCHEMA],
                connector=lambda *_a,**_k:socket,dispatch=lambda *_:{'content':[{'type':'text','text':TOKEN}]},
                is_active=lambda:True,claim_call=lambda _:True,result_cache=cache)
        self.assertIsNone(cache.get(operation_id))

    def test_direct_call_without_recovery_marker_is_not_retained(self):
        cache = transport.PersonalResultCache()
        self.addCleanup(cache.close)
        operation_id = 'c1c69827-4d0a-4dd6-99f2-0616d1a4b759'
        socket = Socket([WELCOME, {'type':'call','id':operation_id,'tool':'read_file','args':{}}])
        self.assertEqual(transport.run_session(device_id=DEVICE,bearer=TOKEN,tools=TOOLS + [transport.RECOVERY_SCHEMA],
            connector=lambda *_a,**_k:socket,dispatch=lambda *_:{'content':[{'type':'text','text':'fixture'}]},
            is_active=lambda:True,claim_call=lambda _:True,result_cache=cache),'idle_timeout')
        self.assertIsNone(cache.get(operation_id))

    def run_session(self, frames, *, active=lambda: True, claim=lambda _id: True,
                    dispatch=lambda name, args: {"content": [{"type": "text", "text": name}], "isError": False},
                    device=DEVICE, target='windows'):
        socket = Socket(frames)
        def connector(url, **options):
            self.assertEqual(url, transport.ENDPOINT)
            self.assertEqual(options["additional_headers"]["Authorization"], "Bearer " + TOKEN)
            return socket
        outcome = transport.run_session(device_id=device, bearer=TOKEN, tools=TOOLS,
            connector=connector, dispatch=dispatch, is_active=active, claim_call=claim, target=target)
        return outcome, socket

    def test_claim_precedes_write_and_reply_is_sent_over_the_same_session(self):
        calls = []
        def claim(ident):
            calls.append(("claim", ident))
            return True
        def dispatch(name, args):
            calls.append(("dispatch", name))
            return {"content": [{"type": "text", "text": "done"}], "isError": False}
        outcome, socket = self.run_session([WELCOME, {"type": "ping", "ts": 3},
            {"type": "call", "id": "call-1", "tool": "write_file", "args": {"path": "synthetic"}}],
            claim=claim, dispatch=dispatch)
        self.assertEqual(outcome, "idle_timeout")
        self.assertEqual(calls, [("claim", "call-1"), ("dispatch", "write_file")])
        self.assertEqual(socket.sent[0]["device"]["deviceId"], DEVICE)
        self.assertEqual(socket.sent[1], {"type": "pong", "ts": 3})
        self.assertEqual(socket.sent[2]["result"]["content"][0]["text"], "done")

    def test_local_reload_occurs_only_after_result_is_sent(self):
        frame = {'type': 'call', 'id': 'call-1', 'tool': 'write_file', 'args': {}}
        socket, called = Socket([WELCOME, frame]), []
        def pending():
            called.append(len(socket.sent))
            return True
        outcome = transport.run_session(device_id=DEVICE, bearer=TOKEN, tools=TOOLS,
            connector=lambda *_a, **_k: socket, dispatch=lambda *_a: {'content': []},
            is_active=lambda: True, claim_call=lambda _id: True, reload_pending=pending)
        self.assertEqual(outcome, 'reload_requested')
        self.assertEqual(called, [2])
        self.assertEqual(socket.sent[-1]['id'], 'call-1')

    def test_read_only_identity_replay_or_revocation_cannot_dispatch(self):
        frame = {"type": "call", "id": "call-1", "tool": "start_process", "args": {"command": "synthetic"}}
        called = []
        def dispatch(*_args):
            called.append(True)
            return {"content": []}
        for kwargs in ({"device": "h454-win-native-" + "a" * 32},
                       {"claim": lambda _id: False}, {"active": lambda: False}):
            with self.subTest(kwargs=tuple(kwargs)), self.assertRaises(transport.PersonalTransportDenied):
                self.run_session([WELCOME, frame], dispatch=dispatch, **kwargs)
        self.assertEqual(called, [])

    def test_repeated_id_and_unknown_tool_are_not_executed(self):
        frame = {"type": "call", "id": "call-1", "tool": "write_file", "args": {}}
        called = []
        def dispatch(*_args):
            called.append(True)
            return {"content": []}
        with self.assertRaises(transport.PersonalTransportDenied):
            self.run_session([WELCOME, frame, frame], dispatch=dispatch)
        self.assertEqual(len(called), 1)
        with self.assertRaises(transport.PersonalTransportDenied):
            self.run_session([WELCOME, {**frame, "tool": "set_config_value"}], dispatch=dispatch)
        self.assertEqual(len(called), 1)

    def test_import_tool_is_refused_when_worker_does_not_advertise_it(self):
        socket = Socket([WELCOME, {'type': 'call', 'id': 'call-import',
                                   'tool': 'import_public_project', 'args': {'action': 'start'}}])
        base = [tool for tool in TOOLS if tool['name'] != 'import_public_project']
        calls = []
        with self.assertRaises(transport.PersonalTransportDenied):
            transport.run_session(device_id=DEVICE, bearer=TOKEN, tools=base,
                connector=lambda *_a, **_k: socket, dispatch=lambda *_a: calls.append(True),
                is_active=lambda: True, claim_call=lambda _id: True)
        self.assertEqual(calls, [])

    def test_vps_registration_can_only_be_advertised_by_windows_personal_device(self):
        from device_fabric.windows_personal_vps_registration import SCHEMA
        tools = TOOLS + [SCHEMA]
        frame = {'type': 'call', 'id': 'project-1', 'tool': SCHEMA['name'], 'args': {}}
        for target, device in (('windows', DEVICE),
                               ('yfc-vps', 'h454-linux-personal-yfc-' + 'a' * 32)):
            calls, socket = [], Socket([WELCOME, frame])
            def run():
                return transport.run_session(target=target, device_id=device, bearer=TOKEN, tools=tools,
                    connector=lambda *_a, **_k: socket,
                    dispatch=lambda name, args: calls.append(name) or {'content': []},
                    is_active=lambda: True, claim_call=lambda _id: True)
            if target == 'windows':
                self.assertEqual(run(), 'idle_timeout')
                self.assertEqual(calls, [SCHEMA['name']])
            else:
                with self.assertRaises(transport.PersonalTransportDenied): run()
                self.assertEqual(calls, [])

    def test_windows_registration_is_only_advertised_by_windows_personal_device(self):
        from device_fabric.windows_personal_project_hot_registration import SCHEMA
        from device_fabric.windows_personal_vps_registration import SCHEMA as VPS_SCHEMA
        tools = TOOLS + [SCHEMA, VPS_SCHEMA]
        frame = {'type': 'call', 'id': 'project-1', 'tool': SCHEMA['name'], 'args': {}}
        for target, device in (('windows', DEVICE),
                               ('yfc-vps', 'h454-linux-personal-yfc-' + 'a' * 32)):
            calls, socket = [], Socket([WELCOME, frame])
            def run():
                return transport.run_session(target=target, device_id=device, bearer=TOKEN, tools=tools,
                    connector=lambda *_a, **_k: socket,
                    dispatch=lambda name, args: calls.append(name) or {'content': []},
                    is_active=lambda: True, claim_call=lambda _id: True)
            if target == 'windows':
                self.assertEqual(run(), 'idle_timeout')
                self.assertEqual(calls, [SCHEMA['name']])
            else:
                with self.assertRaises(transport.PersonalTransportDenied): run()
                self.assertEqual(calls, [])

    def test_bearer_never_returns_in_an_agent_result(self):
        frame = {"type": "call", "id": "call-1", "tool": "read_file", "args": {}}
        with self.assertRaises(transport.PersonalTransportDenied) as error:
            self.run_session([WELCOME, frame], dispatch=lambda *_: {
                "content": [{"type": "text", "text": TOKEN}]})
        self.assertNotIn(TOKEN, str(error.exception))

    def test_alias_is_accepted_only_when_advertised_and_claimed_before_dispatch(self):
        from device_fabric.personal_session_alias import advertised_tools
        frame = {'type': 'call', 'id': 'terminate-1', 'tool': 'kill_process', 'args': {'pid': 123}}
        for advertised in (False, True):
            with self.subTest(advertised=advertised):
                socket, calls = Socket([WELCOME, frame]), []
                tools = advertised_tools(TOOLS) if advertised else TOOLS
                def run():
                    return transport.run_session(device_id=DEVICE, bearer=TOKEN, tools=tools,
                        connector=lambda *_a, **_k: socket,
                        dispatch=lambda name, args: calls.append(('dispatch', name, args)) or {'content': []},
                        is_active=lambda: True,
                        claim_call=lambda ident: calls.append(('claim', ident)) or True)
                if advertised:
                    self.assertEqual(run(), 'idle_timeout')
                    self.assertEqual(calls, [('claim', 'terminate-1'), ('dispatch', 'kill_process', {'pid': 123})])
                else:
                    with self.assertRaises(transport.PersonalTransportDenied):
                        run()
                    self.assertEqual(calls, [])

    def test_separately_bound_linux_personal_sessions_claim_before_dispatch(self):
        frame = {"type": "call", "id": "linux-call-1", "tool": "start_process",
                 "args": {"command": "synthetic"}}
        for target, host, name in (
            ('hermes-vps', 'hermes', 'H454 Hermes VPS personal Commander'),
            ('yfc-vps', 'yfc', 'H454 YFC VPS personal Commander'),
        ):
            with self.subTest(target=target):
                device = 'h454-linux-personal-' + host + '-' + 'a' * 32
                seen = []
                outcome, socket = self.run_session([WELCOME, frame], target=target, device=device,
                    claim=lambda ident: seen.append(('claim', ident)) or True,
                    dispatch=lambda tool, args: seen.append(('dispatch', tool)) or {'content': []})
                self.assertEqual(outcome, 'idle_timeout')
                self.assertEqual(seen, [('claim', 'linux-call-1'), ('dispatch', 'start_process')])
                self.assertEqual(socket.sent[0]['device']['deviceId'], device)
                self.assertEqual(socket.sent[0]['device']['name'], name)
                self.assertEqual(socket.sent[0]['device']['platform'], 'linux')
                self.assertIn(socket.sent[0]['device']['arch'], ('x64', 'arm64'))

    def test_linux_read_only_and_cross_host_identities_are_not_promoted(self):
        for target, device in (
            ('hermes-vps', 'h454-linux-hermes-' + 'a' * 32),
            ('yfc-vps', 'h454-linux-personal-hermes-' + 'a' * 32),
            ('hermes-vps', DEVICE),
            ('windows', 'h454-linux-personal-yfc-' + 'a' * 32),
        ):
            with self.subTest(target=target, device=device), self.assertRaises(transport.PersonalTransportDenied):
                self.run_session([WELCOME], target=target, device=device)

    def test_linux_replay_revocation_and_unknown_architecture_are_refused(self):
        device = 'h454-linux-personal-hermes-' + 'a' * 32
        frame = {'type': 'call', 'id': 'linux-replay', 'tool': 'write_file', 'args': {}}
        calls = []
        def dispatch(*_args):
            calls.append(True)
            return {'content': []}
        with self.assertRaises(transport.PersonalTransportDenied):
            self.run_session([WELCOME, frame, frame], target='hermes-vps', device=device, dispatch=dispatch)
        self.assertEqual(len(calls), 1)
        with self.assertRaises(transport.PersonalTransportDenied):
            self.run_session([WELCOME, frame], target='hermes-vps', device=device,
                             active=lambda: False, dispatch=dispatch)
        with patch.object(transport.platform, 'machine', return_value='unknown-cpu'):
            with self.assertRaises(transport.PersonalTransportDenied):
                self.run_session([WELCOME, frame], target='hermes-vps', device=device, dispatch=dispatch)
        self.assertEqual(len(calls), 1)


if __name__ == "__main__":
    unittest.main()
