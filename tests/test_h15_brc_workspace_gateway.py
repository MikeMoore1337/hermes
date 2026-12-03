"""H15 #454: fail-closed server patch and generated TypeScript execution."""
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch
from types import SimpleNamespace
from scripts.h15_brc_workspace_gateway import apply, AuditError
REGISTRY = Path(__file__).resolve().parents[1] / "deploy/h15/workspace-registry.json"

class H15WorkspaceMcpTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        p = self.root / "packages/relay/src/mcp"
        p.mkdir(parents=True)
        self.server = p / "server.ts"
        self.module = p / "hermes-workspaces.ts"
        self.server.write_text(
            "import { pinnedToolCatalog } from './hermes-tool-catalog.js';\n"
            "      ...pinnedToolCatalog().map(t => ({ ...t, inputSchema: withDeviceId(t.inputSchema) }))] };\n"
            "    const out = await invokeTool(hub, store, ctx, name, args as Record<string, unknown> | undefined);\n")
        (p / "hermes-policy.ts").write_text("export function isPermittedRemoteTool() {}\n")
        (p / "hermes-tool-catalog.ts").write_text("export function pinnedToolCatalog() {}\n")
        control = patch("scripts.h15_brc_workspace_gateway.evaluate")
        control.start()
        self.addCleanup(control.stop)

    def test_patch_serverside_and_no_fixed_id(self):
        result = apply(self.root, REGISTRY)
        self.assertFalse(result["live_deployment"])
        content = self.server.read_text()
        self.assertIn("listUserDevices(hub, store, ctx.userId)", content)
        self.assertLess(content.index("name === 'resolve_workspace'"), content.index("const out = await invokeTool"))
        self.assertIn("name === 'get_recent_tool_calls'", content)
        self.assertIn("recentToolCalls(args ?? {}, store, ctx.userId,", content)
        self.assertNotIn("h15-win-05be75515428", self.module.read_text())

    def test_duplicate_refused_without_changes(self):
        apply(self.root, REGISTRY)
        prior = self.server.read_bytes()
        with self.assertRaises(AuditError):
            apply(self.root, REGISTRY)
        self.assertEqual(prior, self.server.read_bytes())

    def test_oversized_operation_template_is_denied_before_write(self):
        real_stat = Path.stat
        def bounded_stat(path, *args, **kwargs):
            result = real_stat(path, *args, **kwargs)
            if path.name == 'hermes-operations.template.ts':
                return SimpleNamespace(st_mode=result.st_mode, st_size=52 * 1024 + 1)
            return result
        with patch.object(Path, 'stat', bounded_stat):
            with self.assertRaisesRegex(AuditError, 'unsafe_operation_template'):
                apply(self.root, REGISTRY)
        self.assertFalse(self.module.exists())

    def test_oversized_support_template_is_denied_before_write(self):
        real_stat = Path.stat
        def bounded_stat(path, *args, **kwargs):
            result = real_stat(path, *args, **kwargs)
            if path.name == 'hermes-support.template.ts':
                return SimpleNamespace(st_mode=result.st_mode, st_size=18 * 1024 + 1)
            return result
        with patch.object(Path, 'stat', bounded_stat):
            with self.assertRaisesRegex(AuditError, 'unsafe_support_template'):
                apply(self.root, REGISTRY)
        self.assertFalse(self.module.exists())

    def test_oversized_workspace_template_is_denied_before_write(self):
        real_stat = Path.stat
        def bounded_stat(path, *args, **kwargs):
            result = real_stat(path, *args, **kwargs)
            if path.name == 'hermes-workspaces.template.ts':
                return SimpleNamespace(st_mode=result.st_mode, st_size=64 * 1024 + 1)
            return result
        with patch.object(Path, 'stat', bounded_stat):
            with self.assertRaisesRegex(AuditError, 'unsafe_workspace_template'):
                apply(self.root, REGISTRY)
        self.assertFalse(self.module.exists())

    def test_missing_config_update_handler_is_denied_before_write(self):
        real_read=Path.read_text
        def altered_read(path,*args,**kwargs):
            content=real_read(path,*args,**kwargs)
            if path.name == 'hermes-operations.template.ts':
                return content.replace('export async function updatePersonalConfig',
                                       'export async function missingPersonalConfig')
            return content
        with patch.object(Path,'read_text',altered_read):
            with self.assertRaisesRegex(AuditError,'operation_template_drift'):
                apply(self.root,REGISTRY)
        self.assertFalse(self.module.exists())

    def test_duplicate_support_article_id_is_denied_before_write(self):
        real_read=Path.read_text
        def altered_read(path,*args,**kwargs):
            content=real_read(path,*args,**kwargs)
            if path.name == 'hermes-support.template.ts':
                return content.replace("{id:'resources', title:", "{id:'directory', title:")
            return content
        with patch.object(Path,'read_text',altered_read):
            with self.assertRaisesRegex(AuditError,'support_article_catalog_drift'):
                apply(self.root,REGISTRY)
        self.assertFalse(self.module.exists())

    def test_source_drift_denied(self):
        self.server.write_text(self.server.read_text().replace("const out = await invokeTool", "const bad = await invokeTool"))
        with self.assertRaisesRegex(AuditError, "gateway_source_marker_drift"):
            apply(self.root, REGISTRY)
        self.assertFalse(self.module.exists())

    def test_permission_widening_denied(self):
        p = self.root / "packages/relay/src/mcp/hermes-policy.ts"
        p.write_text("export function isPermittedRemoteTool() {} 'resolve_workspace'\n")
        with self.assertRaisesRegex(AuditError, "remote_invocation_policy_unreviewed"):
            apply(self.root, REGISTRY)

    def test_wrong_registry_denied(self):
        obj = json.loads(REGISTRY.read_text())
        obj["workspace_root"] = "/host-private"
        bad = self.root / "bad.json"
        bad.write_text(json.dumps(obj))
        with self.assertRaises(AuditError):
            apply(self.root, bad)

    def test_wrong_sha_denied(self):
        with self.assertRaises(AuditError):
            apply(self.root, REGISTRY, "0" * 40)

    def test_support_catalog_and_owner_bound_sanitized_outcome(self):
        node = shutil.which('node')
        if not node:
            self.skipTest('Node unavailable')
        version = subprocess.run([node, '--version'], capture_output=True, text=True, check=True).stdout.strip()
        if int(version.removeprefix('v').split('.')[0]) < 24:
            self.skipTest('Node 24 required')
        apply(self.root, REGISTRY)
        module = self.root / 'packages/relay/src/mcp/hermes-support.ts'
        code = r"""
const assert=require('node:assert/strict'), api=require(process.argv[1]);
const entries=[]; let paused=0, token='current', liveToken='current', liveOwner='owner', liveId='mine', online=true, terminations=0, failAudit=false, afterAudit=()=>{};
const store={getDevice:id=>id==='mine'?{device_id:id,user_id:'owner',name:'Synthetic device',paused,token_hash:token}:{device_id:id,user_id:'other'},
 audit:row=>{if(failAudit) throw Error('SYNTHETIC_AUDIT_FAILURE');entries.push(row);afterAudit()}};
const socket={get hermesAuthTokenHash(){return liveToken},readyState:1,terminate(){terminations++;this.readyState=2}};
const hub={get:id=>id==='mine' && online?{ownerId:liveOwner,info:{deviceId:liveId},socket}:undefined};
const shutdown=()=>api.supportAction('shutdown',{deviceId:'mine'},store,'owner',[],hub);
const review=(args,owner='owner')=>api.supportAction('review_device_call',
  {operation:'shutdown',deviceId:'mine',...args},store,owner,[],
  {get(){throw Error('review must not inspect the socket')}});
const beforePause=review();
assert.equal(beforePause.status,'ok');
assert.equal(beforePause.operation,'shutdown');
assert.equal(beforePause.deviceId,'mine');
assert.equal(beforePause.scope,'new_remote_calls_to_this_device');
assert.equal(beforePause.approval,'owner_pause_required');
assert.equal(review({},'other').reason,'device_unavailable');
assert.equal(review({operation:'start_process'}).reason,'invalid_arguments');
assert.equal(review({approved:true}).reason,'invalid_arguments');
assert.equal(review({operation:undefined}).reason,'invalid_arguments');
const ready=shutdown();
assert.equal(ready.status,'owner_action_required'); assert.equal(ready.approval,'not_observed');
assert.equal(ready.changed_by_tool,false); assert.equal(ready.host_power,'unchanged');
assert.equal(ready.deviceName,'Synthetic device');
assert.equal(api.supportAction('shutdown',{deviceId:'foreign'},store,'owner').reason,'device_unavailable');
assert.equal(api.supportAction('shutdown',{deviceId:'mine',approved:true},store,'owner').reason,'invalid_arguments');
paused=1;
const afterPause=review();
assert.equal(afterPause.approval,'paused_grant_observed');
assert.equal(afterPause.grant_state,'paused');
assert.equal(Object.hasOwn(afterPause,'token_hash'),false);
assert.equal(entries.length,0);
assert.equal(terminations,0);
liveToken='revoked';assert.equal(shutdown().transport,'identity_or_grant_unverified');assert.equal(terminations,0);
liveToken='current';liveOwner='other';assert.equal(shutdown().transport,'identity_or_grant_unverified');assert.equal(terminations,0);
liveOwner='owner';liveId='different';assert.equal(shutdown().transport,'identity_or_grant_unverified');assert.equal(terminations,0);
liveId='mine';const terminate=socket.terminate;
failAudit=true;const noAudit=shutdown();failAudit=false;
assert.equal(noAudit.transport,'audit_unavailable');assert.equal(noAudit.audit,'unavailable');assert.equal(terminations,0);
afterAudit=()=>{paused=0};const changedGrant=shutdown();afterAudit=()=>{};paused=1;
assert.equal(changedGrant.transport,'identity_or_grant_unverified');assert.equal(terminations,0);
afterAudit=()=>{socket.readyState=3};const closedDuringAudit=shutdown();afterAudit=()=>{};socket.readyState=1;
assert.equal(closedDuringAudit.status,'access_disabled');assert.equal(closedDuringAudit.transport,'socket_closed_observed');
assert.equal(terminations,0);
socket.terminate=()=>{throw Error('SECRET_FIXTURE')};
const failed=shutdown();assert.equal(failed.status,'disconnect_unconfirmed');
assert.equal(failed.transport,'disconnect_request_failed');assert.ok(!JSON.stringify(failed).includes('SECRET_FIXTURE'));
socket.terminate=terminate;const pending=shutdown();
assert.equal(pending.status,'disconnect_unconfirmed');assert.equal(pending.transport,'disconnect_requested');
assert.equal(pending.changed_by_tool,true);assert.equal(pending.grant_changed_by_tool,false);assert.equal(terminations,1);
assert.equal(pending.audit,'intent_recorded');assert.equal(pending.audit_scope,'disconnect_intent_only_not_confirmed_closure');
assert.equal(entries.length,4);assert.ok(entries.every(row=>row.tool==='shutdown_request' && row.device_id==='mine'));
entries.length=0;
assert.equal(shutdown().transport,'disconnect_pending');assert.equal(terminations,1);
socket.readyState=3;const disabled=shutdown();
assert.equal(disabled.status,'access_disabled');assert.equal(disabled.grant_state,'paused');
assert.equal(disabled.in_flight_calls,'may_continue');assert.equal(disabled.transport,'socket_closed_observed');
assert.equal(disabled.changed_by_tool,false);assert.match(disabled.recovery,/Resume/);
assert.ok(Number.isSafeInteger(disabled.observed_at_ms));
assert.equal(disabled.observation,'grant_snapshot_may_change');
online=false;assert.equal(shutdown().transport,'no_live_socket_observed');online=true;socket.readyState=1;
assert.equal(api.supportAction('shutdown',{deviceId:'mine'},store,'owner').status,'disconnect_unconfirmed');
paused='invalid';
assert.equal(api.supportAction('shutdown',{deviceId:'mine'},store,'owner').reason,'device_state_unavailable');
paused=0;
assert.equal(review().approval,'owner_pause_required');
const search=api.supportAction('search_remote_support',{query:'operation unknown result'},store,'owner');
assert.equal(search.status,'ok'); assert.equal(search.diagnosis,'not_performed');
assert.ok(search.articles.some(item=>item.articleId==='unknown-result'));
assert.ok(api.supportAction('search_remote_support',{query:'почему устройство отключилось'},store,'owner')
 .articles.some(item=>item.articleId==='device-offline'));
assert.ok(api.supportAction('search_remote_support',{query:'operation_synthetic_result'},store,'owner')
 .articles.some(item=>item.articleId==='unknown-result'));
assert.ok(api.supportAction('search_remote_support',
 {query:'HERMES_TERMINAL_SESSION_LIMIT_REACHED_BEFORE_START'},store,'owner')
 .articles.some(item=>item.articleId==='resources'));
for (const query of ['HERMES_TOOL_REQUEST_SIZE_LIMIT_EXCEEDED_BEFORE_DISPATCH',
                     'HERMES_TOOL_REQUEST_INVALID_BEFORE_DISPATCH','operation_device_busy']) {
 const found=api.supportAction('search_remote_support',{query},store,'owner');
 assert.equal(found.status,'ok');assert.equal(found.diagnosis,'not_performed');
 assert.ok(found.articles.some(item=>item.articleId===(query==='operation_device_busy'
   ? 'recoverable-device-busy' : 'request-arguments-refused')));
}
const requestHelp=api.supportAction('read_remote_support_article',{articleId:'request-arguments-refused'},store,'owner');
assert.match(requestHelp.article.action,/same operation ID/);
assert.match(requestHelp.article.action,/only after confirming the prior result/);
assert.match(requestHelp.article.action,/Do not retry an unknown outcome/);
const article=api.supportAction('read_remote_support_article',{articleId:'unknown-result'},store,'owner');
assert.match(article.article.action,/Do not retry automatically/);
const observe=(deviceId,online,snapshotPaused)=>api.supportAction('read_remote_support_article',
 {articleId:'device-offline',deviceId},store,'owner',[{deviceId,online,paused:snapshotPaused}],hub);
assert.equal(observe('mine',false,false).observation.state,'offline');
assert.equal(observe('mine',false,false).observation.cause,'unknown');
assert.equal(observe('mine',true,false).observation.responsiveness,'NOT_VERIFIED');
liveToken='revoked';
assert.equal(observe('mine',true,false).reason,'observation_unavailable');
liveToken='current'; liveOwner='other';
assert.equal(observe('mine',true,false).reason,'observation_unavailable');
liveOwner='owner';
assert.equal(api.supportAction('read_remote_support_article',{articleId:'device-offline',deviceId:'mine'},
 store,'owner',[{deviceId:'mine',online:true,paused:false}]).reason,'observation_unavailable');
assert.equal(observe('foreign',false,false).reason,'device_unavailable');
paused=1;
assert.equal(observe('mine',false,true).observation.cause,'device_grant_paused');
assert.equal(observe('mine',false,false).reason,'observation_unavailable');
paused='invalid';
assert.equal(observe('mine',false,true).reason,'observation_unavailable');
paused=0;
assert.equal(api.supportAction('report_remote_support_outcome',
 {articleId:'unknown-result',outcome:'resolved',deviceId:'foreign'},store,'owner').reason,'device_unavailable');
assert.equal(api.supportAction('report_remote_support_outcome',
 {articleId:'unknown-result',outcome:'resolved',notes:'SECRET'},store,'owner').reason,'invalid_arguments');
assert.equal(entries.length,0);
const report=api.supportAction('report_remote_support_outcome',
 {articleId:'unknown-result',outcome:'unresolved',deviceId:'mine'},store,'owner');
assert.equal(report.status,'ok'); assert.equal(report.external_transmission,false);
assert.equal(entries.length,1); assert.equal(entries[0].user_id,'owner');
assert.equal(entries[0].error,'SUPPORT_unknown-result_unresolved');
assert.ok(!JSON.stringify(entries).includes('SECRET'));
"""
        result = subprocess.run([node, '-e', code, str(module)], capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_real_typescript_runtime(self):
        node = shutil.which("node")
        compiler = shutil.which("tsc")
        if not node:
            self.skipTest("Node absent")
        apply(self.root, REGISTRY)
        if compiler:
            dest = self.root / "out"
            comp = subprocess.run(
                [compiler, "--strict", "--target", "ES2022", "--module", "commonjs",
                 "--skipLibCheck", "--outDir", str(dest), str(self.module)],
                capture_output=True, text=True, timeout=20)
            self.assertEqual(comp.returncode, 0, comp.stderr + comp.stdout)
            module = dest / "hermes-workspaces.js"
        else:
            version = subprocess.run([node, "--version"], capture_output=True, text=True, check=True).stdout.strip()
            if int(version.removeprefix('v').split('.')[0]) < 24:
                self.skipTest("TypeScript compiler or Node 24 required")
            module = self.module
        js = """
const assert=require('node:assert/strict'),api=require(process.argv[1]);
(async () => {
const auditRows=[
 {device_id:'mine',tool:'write_file',ts:20,ok:0,ms:9,error:'CALL_TIMEOUT',args_hash:'SECRET_ARGUMENT_HASH'},
 {device_id:'transferred',tool:'read_file',ts:19,ok:0,ms:4,error:'CALL_TIMEOUT'},
 {device_id:'mine',tool:'SECRET_TOOL_NAME',ts:18,ok:0,ms:1,error:'SECRET_ERROR'},
 {device_id:'mine',tool:'write_file',ts:17,ok:0,ms:8,error:'RESULT_UNKNOWN_DO_NOT_RETRY'},
];
const auditStore={recentAudit:(user,limit)=>{assert.equal(user,'owner');assert.equal(limit,100);return auditRows},
 getDevice:id=>id==='mine'?{user_id:'owner',paused:0,token_hash:'hash-1'}:id==='paused'?{user_id:'owner',paused:1}:
  id==='transferred'?{user_id:'another'}:undefined,
 getUser:id=>id==='owner'?{id,username:'owner-name',password_hash:'SECRET_PASSWORD_HASH'}:undefined};
const recent=api.recentToolCalls({},auditStore,'owner');
assert.equal(recent.status,'ok'); assert.equal(recent.entries.length,3);
assert.equal(recent.operation_result_available,false);
assert.equal(recent.entries[0].error_category,'CALL_TIMEOUT');
assert.equal(recent.entries[0].status,'unknown');
assert.equal(recent.entries[1].tool,'other'); assert.equal(recent.entries[1].error_category,'OTHER');
assert.equal(recent.entries[2].status,'unknown');
const stats=api.usageSnapshot({},auditStore,'owner',[
 {deviceId:'mine',online:true,paused:false},{deviceId:'paused',online:true,paused:true}]);
assert.deepEqual(stats.calls,{total:3,success:0,error:1,unknown:2});
assert.deepEqual(stats.calls_by_device,[{deviceId:'mine',total:3,success:0,error:1,unknown:2}]);
assert.deepEqual(stats.call_durations,{scope:'relay_audit_elapsed_ms_not_device_execution_time',
 success:{samples:0,min_ms:null,max_ms:null,mean_ms:null},
 error:{samples:1,min_ms:1,max_ms:1,mean_ms:1},
 unknown:{samples:2,min_ms:8,max_ms:9,mean_ms:8}});
assert.deepEqual(stats.error_categories,[{category:'CALL_TIMEOUT',count:1},{category:'OTHER',count:1},
 {category:'RESULT_UNKNOWN_DO_NOT_RETRY',count:1}]);
assert.ok(!JSON.stringify(stats.error_categories).includes('SECRET'));
const multiRows=[...auditRows,{device_id:'second',tool:'read_file',ts:16,ok:1,ms:1,error:null}];
const multiStore={...auditStore,recentAudit:()=>multiRows,
 getDevice:id=>id==='second'?{user_id:'owner'}:auditStore.getDevice(id)};
const multiStats=api.usageSnapshot({},multiStore,'owner',[]);
assert.deepEqual(multiStats.calls_by_device,[{deviceId:'mine',total:3,success:0,error:1,unknown:2},
 {deviceId:'second',total:1,success:1,error:0,unknown:0}]);
assert.deepEqual(multiStats.call_durations.success,{samples:1,min_ms:1,max_ms:1,mean_ms:1});
assert.ok(!JSON.stringify(multiStats.calls_by_device).includes('transferred'));
const durationStore={...auditStore,recentAudit:()=>[
 {device_id:'mine',tool:'read_file',ts:20,ok:1,ms:Number.MAX_SAFE_INTEGER,error:null},
 {device_id:'mine',tool:'read_file',ts:19,ok:1,ms:Number.MAX_SAFE_INTEGER-2,error:null},
 ...[null,-1,1.5,'100'].map(ms=>({device_id:'mine',tool:'read_file',ts:18,ok:1,ms,error:null})),
 {device_id:'transferred',tool:'read_file',ts:17,ok:1,ms:0,error:null}]};
assert.deepEqual(api.usageSnapshot({},durationStore,'owner',[]).call_durations.success,
 {samples:2,min_ms:Number.MAX_SAFE_INTEGER-2,max_ms:Number.MAX_SAFE_INTEGER,mean_ms:Number.MAX_SAFE_INTEGER-1});
const lastRelayTouch=Date.now()-4000;
const selected=api.usageSnapshot({deviceId:'mine'},multiStore,'owner',[
 {deviceId:'mine',online:true,paused:false,lastSeen:lastRelayTouch},{deviceId:'second',online:true,paused:false},
 {deviceId:'transferred',online:true,paused:false}]);
assert.equal(selected.selected_device,'mine');
assert.deepEqual(selected.calls,{total:3,success:0,error:1,unknown:2});
assert.deepEqual(selected.calls_by_device,[{deviceId:'mine',total:3,success:0,error:1,unknown:2}]);
assert.deepEqual(selected.call_durations,stats.call_durations);
assert.equal(selected.availability.paired,1);assert.equal(selected.availability.snapshot_omissions,0);
assert.equal(selected.availability.uptime,'NO_DATA');
assert.equal(selected.selected_device_observation.state,'connected');
assert.equal(selected.selected_device_observation.responsiveness,'NOT_VERIFIED');
assert.equal(selected.selected_device_observation.last_relay_touch_ms,lastRelayTouch);
for (const lastSeen of [null,-1,1.5,'100',Date.now()+60000])
 assert.equal(api.usageSnapshot({deviceId:'mine'},multiStore,'owner',[
  {deviceId:'mine',online:true,paused:false,lastSeen}]).selected_device_observation.last_relay_touch_ms,null);
assert.equal(api.usageSnapshot({deviceId:'mine'},multiStore,'owner',[]).selected_device_observation.state,'NO_DATA');
const conflictingSelected=api.usageSnapshot({deviceId:'mine'},multiStore,'owner',[
 {deviceId:'mine',online:true,paused:false},{deviceId:'mine',online:false,paused:false}]);
assert.equal(conflictingSelected.selected_device_observation.state,'NO_DATA');
assert.equal(conflictingSelected.selected_device_observation.last_relay_touch_ms,null);
assert.equal(conflictingSelected.availability.online,0);
assert.equal(conflictingSelected.availability.paired,0);
assert.equal(conflictingSelected.availability.snapshot_omissions,2);
assert.equal(api.usageSnapshot({deviceId:'paused'},multiStore,'owner',[
 {deviceId:'paused',online:false,paused:true}]).selected_device_observation.state,'paused');
assert.equal(api.usageSnapshot({deviceId:'mine'},multiStore,'owner',[
 {deviceId:'mine',online:false,paused:false}]).selected_device_observation.state,'offline');
assert.deepEqual(selected.error_categories,stats.error_categories);
assert.equal(api.usageSnapshot({deviceId:'transferred'},multiStore,'owner',[]).reason,'device_unavailable');
for (const bad of [{deviceId:''},{deviceId:'../secret'},{deviceId:1},{deviceId:null},{extra:'secret'}])
 assert.equal(api.usageSnapshot(bad,multiStore,'owner',[]).reason,'invalid_arguments');
const ambiguousStore={...auditStore,recentAudit:()=>[
 {device_id:'mine',tool:'write_file',ts:15,ok:0,ms:2,error:'UNKNOWN_TOOL'}]};
const ambiguousAudit=api.recentToolCalls({},ambiguousStore,'owner');
assert.equal(ambiguousAudit.entries[0].status,'unknown');
assert.equal(ambiguousAudit.entries[0].error_category,'UNKNOWN_TOOL');
assert.equal(api.usageSnapshot({},ambiguousStore,'owner',[]).calls.unknown,1);
const conflictStore={...auditStore,recentAudit:()=>[
 {device_id:'mine',tool:'set_config_value',ts:16,ok:0,ms:2,error:'RESULT_UNKNOWN_DO_NOT_RETRY'}]};
const conflict=api.recentToolCalls({},conflictStore,'owner');
assert.equal(conflict.entries[0].tool,'set_config_value');
assert.equal(conflict.entries[0].status,'unknown');
assert.equal(conflict.entries[0].error_category,'RESULT_UNKNOWN_DO_NOT_RETRY');
const shutdownAudit={...auditStore,recentAudit:()=>[
 {device_id:'mine',tool:'shutdown_request',ts:16,ok:1,ms:null,error:null}]};
assert.equal(api.recentToolCalls({},shutdownAudit,'owner').entries[0].tool,'shutdown_request');
const supportAudit={...auditStore,recentAudit:()=>[
 {device_id:'mine',tool:'support_outcome',ts:16,ok:1,ms:null,error:'SUPPORT_unknown-result_unresolved'},
 {device_id:'mine',tool:'support_outcome',ts:15,ok:1,ms:null,error:'SUPPORT_recoverable-device-busy_not_attempted'},
 {device_id:'mine',tool:'support_outcome',ts:14,ok:1,ms:null,error:'SUPPORT_secret-value_resolved'},
 {device_id:'transferred',tool:'support_outcome',ts:13,ok:1,ms:null,error:'SUPPORT_unknown-result_resolved'},
 {device_id:null,tool:'support_outcome',ts:12,ok:1,ms:null,error:'SUPPORT_device-offline_resolved'},
 {device_id:null,tool:'support_outcome',ts:11,ok:1,ms:null,error:'SUPPORT_secret-value_resolved'}]};
const supportHistory=api.recentToolCalls({},supportAudit,'owner').entries;
assert.equal(supportHistory.length,4);assert.equal(supportHistory[0].tool,'support_outcome');
assert.deepEqual(supportHistory[0].reported_support_outcome,{articleId:'unknown-result',outcome:'unresolved'});
assert.deepEqual(supportHistory[1].reported_support_outcome,{articleId:'recoverable-device-busy',outcome:'not_attempted'});
assert.equal(supportHistory[2].reported_support_outcome,null);
assert.equal(supportHistory[3].deviceId,null);
assert.deepEqual(supportHistory[3].reported_support_outcome,{articleId:'device-offline',outcome:'resolved'});
assert.equal(api.recentToolCalls({deviceId:'mine'},supportAudit,'owner').entries.length,3);
assert.equal(api.usageSnapshot({},supportAudit,'owner',[]).calls.total,3);
assert.ok(!JSON.stringify(supportHistory).includes('secret-value'));
assert.equal(stats.availability.online,1); assert.equal(stats.availability.uptime,'NO_DATA');
assert.equal(stats.model_quota,'NOT_MEASURED');
const connectedAt=Date.now()-5000;
const connections=api.usageSnapshot({},auditStore,'owner',[
 {deviceId:'mine',online:true,paused:false}, {deviceId:'transferred',online:true,paused:false},
 {deviceId:'mine',online:true,paused:true}],
 {get:id=>({ownerId:'owner',connectedAt,socket:{hermesAuthTokenHash:'hash-1'}})});
assert.equal(connections.availability.current_connections.length,1);
assert.equal(connections.availability.current_connections[0].deviceId,'mine');
assert.equal(connections.availability.current_connections[0].connected_since_ms,connectedAt);
assert.ok(connections.availability.current_connections[0].continuous_connection_ms>=5000);
assert.equal(connections.availability.paired,1);
assert.equal(connections.availability.online,1);
assert.equal(connections.availability.paused,0);
assert.equal(connections.availability.snapshot_omissions,2);
assert.equal(connections.availability.counts_scope,'rechecked_owner_grants_matching_snapshot');
assert.equal(connections.availability.uptime,'NO_DATA');
const duplicate=api.usageSnapshot({},auditStore,'owner',[
 {deviceId:'mine',online:true,paused:false},{deviceId:'mine',online:true,paused:false}]);
assert.equal(duplicate.availability.paired,1);
assert.equal(duplicate.availability.online,1);
const pausedStore={...auditStore,getDevice:id=>id==='mine'?{user_id:'owner',paused:1}:undefined};
const pausedRace=api.usageSnapshot({},pausedStore,'owner',[{deviceId:'mine',online:true,paused:false}],
 {get:id=>({ownerId:'owner',connectedAt})});
assert.equal(pausedRace.availability.current_connections.length,0);
assert.equal(pausedRace.availability.paired,0);
assert.equal(pausedRace.availability.snapshot_omissions,1);
const malformedStore={...auditStore,getDevice:()=>({user_id:'owner',paused:'false'})};
const malformed=api.usageSnapshot({},malformedStore,'owner',[{deviceId:'mine',online:true,paused:true}]);
assert.equal(malformed.availability.paired,0);
assert.equal(malformed.availability.snapshot_omissions,1);
const rotatedStore={...auditStore,getDevice:()=>({user_id:'owner',paused:0,token_hash:'new-hash'})};
const staleSocket=api.usageSnapshot({},rotatedStore,'owner',[{deviceId:'mine',online:true,paused:false}],
 {get:()=>({ownerId:'owner',connectedAt,socket:{hermesAuthTokenHash:'old-hash'}})});
assert.equal(staleSocket.availability.online,0);
assert.equal(staleSocket.availability.current_connections.length,0);
assert.equal(staleSocket.availability.snapshot_omissions,1);
const staleOffline=api.usageSnapshot({deviceId:'mine'},auditStore,'owner',
 [{deviceId:'mine',online:false,paused:false}],
 {get:()=>({ownerId:'owner',connectedAt,socket:{hermesAuthTokenHash:'hash-1'}})});
assert.equal(staleOffline.selected_device_observation.state,'NO_DATA');
assert.equal(staleOffline.availability.paired,0);
assert.equal(staleOffline.availability.snapshot_omissions,1);
const identity=api.viewerIdentity({},auditStore,'owner',[
 {deviceId:'mine',name:'Mine',online:true,paused:false},
 {deviceId:'transferred',name:'Other owner',online:true,paused:false},
 {deviceId:'mine',name:'Invalid\\nname',online:true,paused:false}]);
assert.equal(identity.user.username,'owner-name'); assert.ok(!JSON.stringify(identity).includes('SECRET_'));
assert.equal(identity.device_grants.length,1); assert.equal(identity.device_grants[0].deviceId,'mine');
assert.equal(identity.grant_scope,'registered_devices_not_effective_os_permissions');
assert.equal(identity.device_grants[0].online,null);
assert.equal(identity.connection_scope,'rechecked_relay_snapshot_not_device_responsiveness');
const identityDevice={deviceId:'mine',name:'Mine',online:true,paused:false};
const liveHub={get:()=>({ownerId:'owner',socket:{hermesAuthTokenHash:'hash-1'}})};
assert.equal(api.viewerIdentity({},auditStore,'owner',[identityDevice],liveHub).device_grants[0].online,true);
assert.equal(api.viewerIdentity({},auditStore,'owner',[identityDevice],
 {get:()=>({ownerId:'owner',socket:{hermesAuthTokenHash:'old-hash'}})}).device_grants[0].online,null);
assert.equal(api.viewerIdentity({},auditStore,'owner',[{...identityDevice,online:false}],liveHub).device_grants[0].online,null);
assert.equal(api.viewerIdentity({},auditStore,'owner',[{...identityDevice,online:false}],
 {get:()=>undefined}).device_grants[0].online,false);
assert.equal(api.viewerIdentity({},auditStore,'owner',[identityDevice,identityDevice],liveHub).device_grants.length,1);
assert.equal(api.viewerIdentity({},malformedStore,'owner',[{...identityDevice,paused:true}],liveHub).device_grants.length,0);
assert.equal(api.viewerIdentity({},pausedStore,'owner',[
 {deviceId:'mine',name:'Mine',online:true,paused:false}]).device_grants.length,0);
assert.equal(api.viewerIdentity({extra:'SECRET'},auditStore,'owner').reason,'invalid_arguments');
assert.ok(!JSON.stringify(recent).includes('SECRET_'));
assert.equal(api.recentToolCalls({deviceId:'transferred'},auditStore,'owner').reason,'device_unavailable');
assert.equal(api.recentToolCalls({deviceId:'mine',limit:1},auditStore,'owner').entries.length,1);
for(const bad of [{limit:0},{limit:101},{limit:1.5},{deviceId:'../secret'},{extra:'secret'}])
 assert.equal(api.recentToolCalls(bad,auditStore,'owner').reason,'invalid_arguments');
const win={name:'H15 Windows permanent sandbox',deviceId:'h15-win-05be75515428',online:true,paused:false};
const other={name:'H15 YFC VPS sandbox',deviceId:'h15-yfc-c6ee0d53e858',online:true,paused:false};
const personal={name:'H454 Windows personal Commander',deviceId:'h454-win-personal-'+'a'.repeat(32),platform:'win32',online:true,paused:false};
const linuxPersonal={name:'H454 Hermes VPS personal Commander',deviceId:'h454-linux-personal-hermes-'+'a'.repeat(32),platform:'linux',online:true,paused:false};
const gitResolvedFixture={schema:1,status:'resolved',scope:'native-personal',root:'/projects/financial-horizon',
 deviceId:linuxPersonal.deviceId,origin:null,branch:null,git_verified:false,verification_required_before_write:true};
const observed={schema:1,status:'observed',head:'a'.repeat(40),branch:'main',detached:false,
 origin:'https://github.com/example/project.git',origin_status:'public_https'};
const marker=data=>'Process exited with code 0\\nH1063_GIT_METADATA='+Buffer.from(JSON.stringify(data)).toString('base64')+'\\n';
let gitCalls=[];
const gitInvoke=async(tool,args)=>{gitCalls.push({tool,args});return {ok:true,result:{content:[{type:'text',text:marker(observed)}]}}};
const gitEnriched=await api.addPersonalGitObservation(gitResolvedFixture,[linuxPersonal],gitInvoke);
assert.equal(gitEnriched.git_metadata_status,'observed_not_attested');
assert.equal(gitEnriched.head,observed.head); assert.equal(gitEnriched.origin,observed.origin);
assert.equal(gitEnriched.git_verified,false); assert.equal(gitEnriched.verification_required_before_write,true);
assert.equal(gitCalls.length,1); assert.equal(gitCalls[0].tool,'start_process');
assert.ok(gitCalls[0].args.command.length<=4096);
assert.ok(gitCalls[0].args.command.startsWith('/usr/bin/python3 -I -c '));
assert.ok(!gitCalls[0].args.command.includes('financial-horizon'));
const unsafe=await api.addPersonalGitObservation(gitResolvedFixture,[linuxPersonal],async()=>({ok:true,result:{content:[{type:'text',text:marker({...observed,origin:'https://user:SECRET_FIXTURE@github.com/x/y.git'})}]}}));
assert.equal(unsafe.git_metadata_status,'unavailable'); assert.ok(!JSON.stringify(unsafe).includes('SECRET_FIXTURE'));
const unsafeBranch=await api.addPersonalGitObservation(gitResolvedFixture,[linuxPersonal],async()=>({ok:true,result:{content:[{type:'text',text:marker({...observed,branch:'main\\n'})}]}}));
assert.equal(unsafeBranch.git_metadata_status,'unavailable');
const spoof=await api.addPersonalGitObservation({...gitResolvedFixture,deviceId:'another-device'},[linuxPersonal],gitInvoke);
assert.equal(spoof.git_metadata_status,'unavailable'); assert.equal(gitCalls.length,1);
const windowsObserved=await api.addPersonalGitObservation({...gitResolvedFixture,root:'D:\\\\Pet-projects\\\\financial-horizon',deviceId:personal.deviceId},[personal],gitInvoke);
assert.equal(windowsObserved.git_metadata_status,'observed_not_attested'); assert.equal(gitCalls.length,2);
assert.ok(gitCalls[1].args.command.startsWith('"C:\\\\Windows\\\\System32\\\\WindowsPowerShell'));
assert.ok(gitCalls[1].args.command.length<=4096);
let personalCalls=[];
const personalInfo=async(tool,args)=>{personalCalls.push({tool,args});return {ok:true,result:{content:[{type:'text',text:'size: 0\\nisDirectory: true\\nisFile: false'}]}}};
for (const [project,expected] of [['hermes windows','hermes-windows-original'],['yfc-windows','yfc-windows-original']]) {
 const out=await api.personalWindowsProjectAction({project},[personal],personalInfo);
 assert.equal(out.status,'resolved'); assert.equal(out.workspace,expected); assert.equal(out.git_verified,false);
 assert.equal(out.origin,null); assert.equal(out.deviceId,personal.deviceId);
}
assert.equal(personalCalls.length,2); assert.equal(personalCalls[0].tool,'get_file_info');
assert.equal((await api.personalWindowsProjectAction({project:'hermes-windows'},[personal],async()=>({ok:true,result:{isError:true,content:[{type:'text',text:'denied'}]}}))).reason,'personal_project_unavailable');
assert.equal((await api.personalWindowsProjectAction({project:'hermes-windows'},[personal],async()=>({ok:true,result:{content:[{type:'text',text:'isDirectory: false'}]}}))).reason,'personal_project_unavailable');
assert.equal((await api.personalWindowsProjectAction({project:'hermes-windows'},[{...personal,online:false}],personalInfo)).reason,'personal_device_unavailable');
assert.equal((await api.personalWindowsProjectAction({project:'unknown'},[personal],personalInfo)).reason,'unknown_workspace');
assert.equal(personalCalls.length,2);
const personalCatalog=api.listApprovedWorkspaces([personal]);
const enriched=await api.addPersonalWindowsWorkspaces(personalCatalog,[personal],personalInfo);
assert.deepEqual(enriched.workspaces.map(w=>w.name),['yfc-dev','hermes-windows-original','yfc-windows-original']);
assert.equal(enriched.workspaces[1].deviceId,personal.deviceId);
assert.equal(enriched.workspaces[1].git_verified,false);
assert.equal((await api.personalWindowsProjectAction({project:enriched.workspaces[1].name},[personal],personalInfo)).status,'resolved');
const selective=async(_tool,args)=>args.path.endsWith('hermes')
 ? {ok:true,result:{isError:true,content:[{type:'text',text:'denied'}]}} : personalInfo(_tool,args);
const partialPersonal=await api.addPersonalWindowsWorkspaces(personalCatalog,[personal],selective);
assert.deepEqual(partialPersonal.workspaces.map(w=>w.name),['yfc-dev','yfc-windows-original']);
const unreachable=await api.addPersonalWindowsWorkspaces(personalCatalog,[{...personal,online:false}],async()=>{throw Error('unexpected')});
assert.deepEqual(unreachable,personalCatalog);
const deduped=await api.addPersonalWindowsWorkspaces(enriched,[personal],personalInfo);
assert.equal(deduped.workspaces.length,3);
const job='a'.repeat(32), importCalls=[];
const importInvoke=async(tool,args)=>{importCalls.push({tool,args}); return {ok:true,result:{content:[{type:'text',text:JSON.stringify({status:'started',job_id:job,workspace:'new-project',secret:'discard'})}]}};};
const imported=await api.importPublicProject({action:'start',repository:'owner/repo',workspace:'new-project'},[personal],importInvoke);
assert.equal(imported.status,'started'); assert.equal(imported.secret,undefined); assert.equal(importCalls[0].tool,'import_public_project');
assert.equal(importCalls[0].args.deviceId,personal.deviceId);
assert.equal((await api.importPublicProject({action:'start',repository:'owner/repo',workspace:'../escape'},[personal],importInvoke)).status,'refused');
assert.equal((await api.importPublicProject({action:'status',job_id:job},[{...personal,online:false}],importInvoke)).reason,'personal_device_unavailable');
assert.equal(importCalls.length,1);
const statusInvoke=async()=>({ok:true,result:{content:[{type:'text',text:JSON.stringify({status:'installed',job_id:job,workspace:'new-project',head:'b'.repeat(40),branch:'main'})}]}});
assert.equal((await api.importPublicProject({action:'status',job_id:job},[personal],statusInvoke)).status,'installed');
const spoofInvoke=async()=>({ok:true,result:{content:[{type:'text',text:JSON.stringify({status:'installed',job_id:job,workspace:'../escape',head:'b'.repeat(40),branch:'main'})}]}});
assert.equal((await api.importPublicProject({action:'status',job_id:job},[personal],spoofInvoke)).reason,'import_call_failed');
const vpsArgs={target:'yfc-vps',name:'fixture',path:'/opt/fixture',mode:'plan'}, vpsCalls=[];
const vpsPlan=async(tool,args)=>{vpsCalls.push({tool,args});return {ok:true,result:{content:[{type:'text',text:JSON.stringify({status:'plan_pass'})}]}};};
assert.equal((await api.connectOriginalVpsProject(vpsArgs,[personal],vpsPlan)).status,'plan_pass');
assert.equal(vpsCalls[0].tool,'connect_original_vps_project'); assert.equal(vpsCalls[0].args.deviceId,personal.deviceId);
assert.equal((await api.connectOriginalVpsProject({...vpsArgs,name:'../bad'},[personal],vpsPlan)).status,'refused');
assert.equal((await api.connectOriginalVpsProject(vpsArgs,[{...personal,online:false}],vpsPlan)).reason,'personal_device_unavailable');
assert.equal(vpsCalls.length,1);
const vpsApplied=async()=>({ok:true,result:{content:[{type:'text',text:JSON.stringify({status:'applied',backup:'project-registration-'+'a'.repeat(32)})}]}});
const applied=await api.connectOriginalVpsProject({...vpsArgs,mode:'execute'},[personal],vpsApplied);
assert.equal(applied.status,'applied'); assert.equal(applied.workspace,'fixture-yfc-vps-original'); assert.equal(applied.verification_required,true);
const vpsInterrupted=async()=>{throw Error('network interrupted');};
assert.equal((await api.connectOriginalVpsProject({...vpsArgs,mode:'execute'},[personal],vpsInterrupted)).reason,'operation_unconfirmed_do_not_retry');
const winArgs={path:'D:/Pet-projects/example',mode:'plan'}, winCalls=[];
const winPlan=async(tool,args)=>{winCalls.push({tool,args});return {ok:true,result:{content:[{type:'text',text:JSON.stringify({status:'plan_pass'})}]}};};
assert.equal((await api.connectOriginalWindowsProject(winArgs,[personal],winPlan)).status,'plan_pass');
assert.equal(winCalls[0].tool,'connect_original_windows_project'); assert.equal(winCalls[0].args.deviceId,personal.deviceId);
assert.equal(winCalls[0].args.path,'D:\\\\Pet-projects\\\\example');
assert.equal((await api.connectOriginalWindowsProject({...winArgs,path:'D:\\\\Pet-projects\\\\example'},[personal],winPlan)).status,'plan_pass');
assert.equal((await api.connectOriginalWindowsProject({...winArgs,path:'D:/Pet-projects/vault'},[personal],winPlan)).status,'refused');
assert.equal((await api.connectOriginalWindowsProject(winArgs,[{...personal,online:false}],winPlan)).reason,'personal_device_unavailable');
assert.equal(winCalls.length,2);
const winApplied=async()=>({ok:true,result:{content:[{type:'text',text:JSON.stringify({status:'applied',backup:'project-registration-'+'a'.repeat(32)})}]}});
const winResult=await api.connectOriginalWindowsProject({...winArgs,mode:'execute'},[personal],winApplied);
assert.equal(winResult.status,'applied'); assert.equal(winResult.device_reconnecting,true); assert.equal(winResult.verification_required,true);
assert.equal((await api.connectOriginalWindowsProject({...winArgs,mode:'execute'},[personal],vpsInterrupted)).reason,'operation_unconfirmed_do_not_retry');
const winBusy=async()=>({ok:true,result:{content:[{type:'text',text:JSON.stringify({status:'refused',reason:'active_sessions'})}]}});
assert.equal((await api.connectOriginalWindowsProject({...winArgs,mode:'execute'},[personal],winBusy)).reason,'active_sessions');
const hermesVps={name:'H15 Hermes VPS sandbox',deviceId:'h15-hermes-'+'b'.repeat(12),platform:'linux/docker',online:true,paused:false};
const yfcVps={...other,platform:'linux/docker'};
const hermesOriginal={name:'H454 Hermes VPS personal Commander',deviceId:'h454-linux-personal-hermes-'+'c'.repeat(32),platform:'linux',online:true,paused:false};
const yfcOriginal={name:'H454 YFC VPS personal Commander',deviceId:'h454-linux-personal-yfc-'+'d'.repeat(32),platform:'linux',online:true,paused:false};
const winRoots=['D:/Pet-projects/yfc-dev','D:/Pet-projects/financial-horizon','D:/Pet-projects/hermes','D:/Pet-projects/your-fitness-coach'];
const winEnv=roots=>`Process 42 exited with code 0\\nGIT_CONFIG_COUNT=${roots.length}\\n`+
 roots.map((root,i)=>`GIT_CONFIG_KEY_${i}=safe.directory\\nGIT_CONFIG_VALUE_${i}=${root}\\n`).join('');
const manyWinRoots=['D:/Pet-projects/yfc-dev',...Array.from({length:15},(_,i)=>'D:/Pet-projects/project-'+String(i).padStart(2,'0'))];
const manyWinInvoke=async tool=>({ok:true,result:{content:[{type:'text',text:tool==='get_file_info'
 ? 'isDirectory: true' : winEnv(manyWinRoots)}]}});
assert.equal((await api.discoveredPersonalWorkspaceAction({project:'project-14-windows'},[personal],manyWinInvoke)).status,'resolved');
const tooManyWinInvoke=async()=>({ok:true,result:{content:[{type:'text',text:winEnv([...manyWinRoots,'D:/Pet-projects/project-15'])}]}});
assert.equal((await api.discoveredPersonalWorkspaceAction({project:'project-14-windows'},[personal],tooManyWinInvoke)).reason,'personal_discovery_unavailable');
const personalDevices=[personal,hermesOriginal,yfcOriginal], discoveryCalls=[];
const discoveryInvoke=async(tool,args)=>{
 discoveryCalls.push({tool,args});
 if(tool==='get_file_info') return {ok:true,result:{content:[{type:'text',text:'isDirectory: true'}]}};
 const text=args.deviceId===personal.deviceId ? winEnv(winRoots)
   : args.deviceId===hermesOriginal.deviceId ? 'Process started with PID 9 (shell: /bin/sh)\\nInitial output:\\nH454_ROOTS=2|/workspace|/projects/demo|||\\n'
   : 'Process started with PID 10 (shell: /bin/sh)\\nInitial output:\\nH454_ROOTS=2|/workspace|/projects/coach|||\\n';
 return {ok:true,result:{content:[{type:'text',text}]}};
};
const personalDiscovered=await api.addDiscoveredPersonalWorkspaces(api.listApprovedWorkspaces(personalDevices),personalDevices,discoveryInvoke);
assert.equal(personalDiscovered.personal_discovery,'complete');
for (const expected of ['financial-horizon-windows-original','hermes-windows-original','yfc-windows-original',
                        'demo-hermes-vps-original','coach-yfc-vps-original'])
 assert.ok(personalDiscovered.workspaces.find(w=>w.name===expected),expected);
assert.equal(discoveryCalls.length,3);
assert.equal(discoveryCalls.find(call=>call.args.deviceId===personal.deviceId).args.command,'set GIT_CONFIG');
const preferred=await api.preferPersonalWorkspace({project:'fh'},personalDevices,discoveryInvoke);
assert.equal(preferred.status,'resolved'); assert.equal(preferred.root,'D:\\\\Pet-projects\\\\financial-horizon');
assert.equal(preferred.scope,'native-personal'); assert.equal(preferred.git_verified,false);
assert.equal(preferred.verification_required_before_write,true);
assert.equal((await api.preferPersonalWorkspace({project:'YFC'},personalDevices,discoveryInvoke)).root,
 'D:\\\\Pet-projects\\\\your-fitness-coach');
assert.equal((await api.preferPersonalWorkspace({project:'demo'},personalDevices,discoveryInvoke)).root,'/projects/demo');
assert.equal(await api.preferPersonalWorkspace({project:'financial-horizon-sandbox'},personalDevices,discoveryInvoke),null);
assert.equal(api.resolveApprovedWorkspace({project:'fh-sandbox'},[win,personal]).scope,'sandbox');
assert.equal(await api.preferPersonalWorkspace({project:'hermes-vps-dev'},personalDevices,discoveryInvoke),null);
assert.equal((await api.preferPersonalWorkspace({project:'fh'},[win],discoveryInvoke)).reason,
 'personal_device_unavailable_use_explicit_sandbox');
assert.equal((await api.preferPersonalWorkspace({project:'fh'},[{...personal,online:false}],discoveryInvoke)).reason,
 'personal_device_unavailable_use_explicit_sandbox');
assert.equal((await api.preferPersonalWorkspace({project:'fh'},[personal,{...personal}],discoveryInvoke)).reason,
 'personal_discovery_unavailable');
assert.equal((await api.preferPersonalWorkspace({project:'fh'},[{...personal,deviceId:'invalid'}],discoveryInvoke)).reason,
 'personal_discovery_unavailable');
const missingDirectory=async(tool,args)=>tool==='get_file_info' ? {ok:false} : discoveryInvoke(tool,args);
assert.equal((await api.preferPersonalWorkspace({project:'fh'},personalDevices,missingDirectory)).reason,'personal_project_unavailable');
assert.equal((await api.preferPersonalWorkspace({project:'not-configured'},personalDevices,discoveryInvoke)).reason,
 'personal_project_unavailable_use_explicit_sandbox');
const duplicateInvoke=async(tool,args)=> args.deviceId===yfcOriginal.deviceId
 ? {ok:true,result:{content:[{type:'text',text:'H454_ROOTS=2|/workspace|/projects/demo|||\\n'}]}}
 : discoveryInvoke(tool,args);
const ambiguous=await api.preferPersonalWorkspace({project:'demo'},personalDevices,duplicateInvoke);
assert.equal(ambiguous.reason,'ambiguous_personal_workspace'); assert.equal(ambiguous.candidates.length,2);
const incompleteInvoke=async(tool,args)=>args.deviceId===yfcOriginal.deviceId
 ? {ok:false} : discoveryInvoke(tool,args);
assert.equal((await api.preferPersonalWorkspace({project:'fh'},personalDevices,incompleteInvoke)).reason,
 'personal_discovery_unavailable');
let dynamic=await api.discoveredPersonalWorkspaceAction({project:'financial-horizon-windows'},personalDevices,discoveryInvoke);
assert.equal(dynamic.root,'D:\\\\Pet-projects\\\\financial-horizon'); assert.equal(dynamic.git_verified,false);
for (const project of ['FH Windows','fh-windows','Financial Horizon Windows Original']) {
 const result=await api.discoveredPersonalWorkspaceAction({project},personalDevices,discoveryInvoke);
 assert.equal(result.root,dynamic.root);
 assert.equal(result.deviceId,personal.deviceId);
 assert.deepEqual(discoveryCalls.at(-1),{tool:'get_file_info',args:{path:result.root,deviceId:personal.deviceId}});
 assert.equal(await api.preferPersonalWorkspace({project},personalDevices,discoveryInvoke),null);
}
const staleExplicit=await api.discoveredPersonalWorkspaceAction({project:'FH Windows'},personalDevices,missingDirectory);
assert.equal(staleExplicit.reason,'personal_project_unavailable');
assert.equal(staleExplicit.root,undefined);
const configRoot=(access_path,original_path=access_path)=>({access_path,original_path});
const windowsConfig=async()=>({status:'ok',roots:winRoots.map(root=>configRoot(root))});
let verifiedDirectories=0;
const directoryOnly=async(tool)=>{
 assert.equal(tool,'get_file_info');
 verifiedDirectories++;
 return {ok:true,result:{content:[{type:'text',text:'isDirectory: true'}]}};
};
assert.equal((await api.discoveredPersonalWorkspaceAction({project:'FH Windows'},personalDevices,directoryOnly,windowsConfig)).root,dynamic.root);
const linuxConfig=async()=>({status:'ok',roots:[configRoot('/workspace','/srv/synthetic-main'),
 configRoot('/projects/demo','/srv/synthetic-demo')]});
assert.equal((await api.discoveredPersonalWorkspaceAction({project:'demo Hermes VPS'},personalDevices,directoryOnly,linuxConfig)).root,'/projects/demo');
assert.equal(verifiedDirectories,2);
for (const snapshot of [
 {status:'refused',reason:'config_unavailable'},
 {status:'refused',reason:'config_busy'},
 {status:'ok',roots:[configRoot(winRoots[0]),configRoot(winRoots[1],winRoots[2])]},
 {status:'ok',roots:[configRoot(winRoots[0]),configRoot('D:/Pet-projects/.artifacts')]},
]) {
 const result=await api.discoveredPersonalWorkspaceAction({project:'FH Windows'},personalDevices,
   directoryOnly,async()=>snapshot);
 assert.equal(result.reason,'personal_discovery_unavailable');
}
assert.equal(verifiedDirectories,2);
dynamic=await api.discoveredPersonalWorkspaceAction({project:'demo-hermes-vps'},personalDevices,discoveryInvoke);
assert.equal(dynamic.root,'/projects/demo'); assert.equal(dynamic.deviceId,hermesOriginal.deviceId);
assert.equal((await api.discoveredPersonalWorkspaceAction({project:'demo Hermes VPS'},personalDevices,discoveryInvoke)).root,'/projects/demo');
assert.equal((await api.discoveredPersonalWorkspaceAction({project:'random'},personalDevices,discoveryInvoke)).reason,'unknown_workspace');
for (const bad of [winEnv(['D:/Pet-projects/yfc-dev','D:/Pet-projects/second-brain-workspace']),
 winEnv(['D:/Pet-projects/yfc-dev','D:/Pet-projects/yfc-dev/sub']),
 winEnv(['D:/Pet-projects/yfc-dev','D:/Pet-projects/vault']),
 winEnv(['D:/Pet-projects/yfc-dev','D:/Pet-projects/hermes/.artifacts']),
 winEnv(['D:/Pet-projects/yfc-dev','D:/Pet-projects/financial-horizon']).replace('safe.directory','unsafe'),
 winEnv(['D:/Pet-projects/yfc-dev','D:/Pet-projects/financial-horizon'])+'GIT_CONFIG_COUNT=2\\n']) {
 const response=async()=>({ok:true,result:{content:[{type:'text',text:bad}]}});
 assert.equal((await api.discoveredPersonalWorkspaceAction({project:'financial-horizon-windows'},[personal],response)).reason,'personal_discovery_unavailable');
}
const badLinux=async()=>({ok:true,result:{content:[{type:'text',text:'H454_ROOTS=2|/workspace|/projects/../private|||\\n'}]}});
assert.equal((await api.discoveredPersonalWorkspaceAction({project:'demo-hermes-vps'},[hermesOriginal],badLinux)).reason,'personal_discovery_unavailable');
const ambiguousRoots=winEnv(['D:/Pet-projects/yfc-dev','D:/Pet-projects/team1/demo','D:/Pet-projects/team2/demo']);
const ambiguousInvoke=async()=>({ok:true,result:{content:[{type:'text',text:ambiguousRoots}]}});
assert.equal((await api.discoveredPersonalWorkspaceAction({project:'demo-windows'},[personal],ambiguousInvoke)).reason,'ambiguous_workspace');
const ambiguousCatalog=await api.addDiscoveredPersonalWorkspaces(api.listApprovedWorkspaces([personal]),[personal],ambiguousInvoke);
assert.ok(!ambiguousCatalog.workspaces.some(w=>w.name==='demo-windows-original'));
assert.equal((await api.discoveredPersonalWorkspaceAction({project:'demo-hermes-vps'},[{...hermesOriginal,online:false}],discoveryInvoke)).reason,'personal_device_unavailable');
assert.equal((await api.discoveredPersonalWorkspaceAction({project:'missing-windows'},[personal],discoveryInvoke)).reason,'personal_project_unavailable');
const unavailable=await api.addDiscoveredPersonalWorkspaces(api.listApprovedWorkspaces([]),[],async()=>{throw Error('unexpected')});
assert.equal(unavailable.personal_discovery,'unavailable');
for (const [alias,device,workspace] of [
 ['reminder-bot',hermesOriginal,'reminder-bot-vps-original'],
 ['fit-mini-app',yfcOriginal,'fit-mini-app-vps-original']]) {
 const out=api.resolveApprovedWorkspace({project:alias},[device]);
 assert.equal(out.status,'resolved'); assert.equal(out.workspace,workspace); assert.equal(out.root,'/workspace');
 assert.equal(out.deviceId,device.deviceId); assert.equal(out.scope,'native-personal');
 assert.equal(out.git_verified,false); assert.equal(out.origin,null); assert.equal(out.verification_required_before_write,true);
 for (const devices of [[],[{...device,online:false}],[{...device,paused:true}],
   [{...device,platform:'linux/docker'}],[{...device,deviceId:'h454-linux-native-'+'e'.repeat(32)}],[device,device]]) {
   assert.equal(api.resolveApprovedWorkspace({project:alias},devices).reason,'personal_vps_device_unavailable');
 }
}
const originalCatalog=api.listApprovedWorkspaces([hermesOriginal,yfcOriginal]);
assert.equal(originalCatalog.status,'catalog'); assert.equal(originalCatalog.workspaces.length,2);
assert.equal(originalCatalog.workspaces.find(w=>w.name==='reminder-bot-vps-original').deviceId,hermesOriginal.deviceId);
assert.equal(api.listApprovedWorkspaces([{...yfcOriginal,online:false}]).workspaces[0].device_status,'offline');
for (const [query,device,root,sparse] of [
 ['hermes vps dev',hermesVps,'/workspace/projects/hermes-vps-dev',false],
 ['yfc-vps-dev',yfcVps,'/workspace/projects/yfc-vps-dev',true]]) {
 const out=api.resolveApprovedWorkspace({project:query},[device]);
 assert.equal(out.status,'resolved'); assert.equal(out.root,root); assert.equal(out.scope,'sandbox');
 assert.equal(out.deviceId,device.deviceId); assert.equal(out.sparse,sparse);
 assert.equal(out.git_verified,false); assert.equal(out.verification_required_before_write,true);
 for (const devices of [[],[{...device,online:false}],[{...device,paused:true}],
   [{...device,platform:'linux'}],[{...device,deviceId:'h15-other-'+'b'.repeat(12)}],[device,device]])
   assert.equal(api.resolveApprovedWorkspace({project:query},devices).reason,'vps_device_unavailable');
}
const vpsCatalog=api.listApprovedWorkspaces([hermesVps,yfcVps]);
assert.equal(vpsCatalog.status,'catalog'); assert.equal(vpsCatalog.workspaces.length,2);
assert.equal(vpsCatalog.workspaces.find(w=>w.name==='yfc-vps-dev').sparse,true);
assert.equal(api.listApprovedWorkspaces([{...hermesVps,online:false}]).workspaces[0].device_status,'offline');
const resolvedPersonal=api.resolveApprovedWorkspace({project:'YFC dev'},[win,personal]);
assert.equal(resolvedPersonal.status,'resolved');
assert.equal(resolvedPersonal.root,'D:\\\\Pet-projects\\\\yfc-dev');
assert.equal(resolvedPersonal.scope,'native-personal');
assert.equal(resolvedPersonal.deviceId,personal.deviceId);
assert.equal(resolvedPersonal.git_verified,false);
assert.equal(resolvedPersonal.verification_required_before_write,true);
assert.equal(api.resolveApprovedWorkspace({project:'yfc'},[win,personal]).scope,'sandbox');
assert.equal(api.listApprovedWorkspaces([win,personal]).workspaces.find(w=>w.name==='yfc-dev').deviceId,personal.deviceId);
assert.equal(api.listApprovedWorkspaces([personal]).workspaces.length,1);
for (const devices of [[],[{...personal,online:false}],[{...personal,paused:true}],
  [{...personal,platform:'linux'}],[{...personal,deviceId:'h454-win-native-'+'a'.repeat(32)}],
  [personal,personal]])
  assert.equal(api.resolveApprovedWorkspace({project:'yfc-dev'},devices).reason,'personal_device_unavailable');
assert.equal(api.listApprovedWorkspaces([win,other]).workspaces.length,5);
assert.equal(api.listApprovedWorkspaces([win,other]).workspaces.every(w=>w.process_execution_verified===false),true);
assert.equal(api.resolveApprovedWorkspace({project:'YFC'},[win]).root,'/workspace/projects/your-fitness-coach');
assert.equal(api.resolveApprovedWorkspace({project:'adt'},[win]).workspace,'ai-development-toolkit');
assert.equal(api.resolveApprovedWorkspace({project:'fh'},[win]).root,'/workspace/projects/financial-horizon');
assert.equal(api.resolveApprovedWorkspace({project:'Second_Brain'},[win]).workspace,'second-brain');
assert.equal(api.resolveApprovedWorkspace({project:'hermes'},[win]).git_verified,false);
assert.equal(api.resolveApprovedWorkspace({project:'hermes'},[win]).process_execution_verified,false);
for (const args of [{project:'../../private'}, {project:'random'}, {project:'yfc',deviceId:'forced'}, {}])
 assert.equal(api.resolveApprovedWorkspace(args,[win]).status,'refused');
for (const devices of [[],[other],[{...win,online:false}],[{...win,paused:true}],[win,win]])
 assert.equal(api.resolveApprovedWorkspace({project:'yfc'},devices).status,'refused');
assert.equal(api.listApprovedWorkspaces([other]).workspaces.length,0);
let dispatched=[];
const output={status:'verified',workspace:'new-project',root:'/workspace/projects/new-project',
 origin:'https://github.com/MikeMoore1337/new-project.git',branch:'main',head:'a'.repeat(40)};
const invoke=async (tool,args) => { dispatched.push({tool,args}); return {ok:true,result:{content:[{type:'text',text:'Process started with PID 42 (shell: /bin/sh)\\nInitial output:\\n'+JSON.stringify(output)}]}}; };
const added=await api.sandboxProjectAction({project:'new-project'},[win],invoke);
assert.equal(added.status,'resolved'); assert.equal(added.git_verified,true);
assert.equal(dispatched[0].tool,'start_process'); assert.equal(dispatched[0].args.deviceId,win.deviceId);
const resolved=await api.sandboxProjectAction({project:'new-project'},[win],invoke);
assert.equal(resolved.workspace,'new-project');
assert.equal((await api.sandboxProjectAction({project:'../escape'},[win],invoke)).status,'refused');
assert.equal((await api.sandboxProjectAction({project:'new-project'},[other],invoke)).status,'refused');
assert.equal(dispatched.length,2);
const waiting=await api.sandboxProjectAction({project:'new-project'},[win],async()=>({ok:true,result:{content:[{type:'text',text:'Process started with PID 42 (shell: /bin/sh)'}]}}));
assert.equal(waiting.status,'pending'); assert.equal(waiting.process_id,42);
const missing=await api.sandboxProjectAction({project:'new-project'},[win],async()=>({ok:true,result:{isError:true,content:[{type:'text',text:'Process 42 exited with code 2\\nOutput:\\n'+JSON.stringify({status:'refused',reason:'project_not_found'})}]}}));
assert.equal(missing.reason,'project_not_found');
const exited=await api.sandboxProjectAction({project:'new-project'},[win],async()=>({ok:true,result:{content:[{type:'text',text:'Process 42 exited with code 0\\nOutput:\\n'+JSON.stringify(output)}]}}));
assert.equal(exited.status,'resolved');
const listPayload={status:'catalog',projects:[output],incomplete:false};
const listInvoke=async()=>({ok:true,result:{content:[{type:'text',text:'Process 42 exited with code 0\\nOutput:\\n'+JSON.stringify(listPayload)}]}});
const wrap=row=>async()=>({ok:true,result:{content:[{type:'text',text:'Process 42 exited with code 0\\nOutput:\\n'+JSON.stringify(row)}]}});
const withExtra=await api.addDiscoveredWorkspaces(api.listApprovedWorkspaces([win]),[win],listInvoke);
assert.equal(withExtra.discovery_status,'complete'); assert.equal(withExtra.workspaces.length,6);
const manyProjects=Array.from({length:20},(_,i)=>({...output,repository:'new-project',workspace:`many-${i}`,root:`/workspace/projects/many-${i}`,branch:'feature-'+ 'a'.repeat(220)}));
assert.ok(JSON.stringify(manyProjects).length>8192);
const manyResult=await api.addDiscoveredWorkspaces(api.listApprovedWorkspaces([win]),[win],wrap({status:'catalog',projects:manyProjects,incomplete:false}));
assert.equal(manyResult.discovery_status,'complete'); assert.equal(manyResult.workspaces.length,25);
const excessive=await api.addDiscoveredWorkspaces(api.listApprovedWorkspaces([win]),[win],wrap({status:'catalog',projects:Array(33).fill(output),incomplete:false}));
assert.equal(excessive.discovery_status,'unavailable');
assert.equal(withExtra.workspaces[5].name,'new-project'); assert.equal(withExtra.workspaces[5].git_verified,true);
const worktree={...output,workspace:'feature-worktree',repository:'new-project',root:'/workspace/projects/feature-worktree',branch:'feature'};
const worktreeInvoke=async()=>({ok:true,result:{content:[{type:'text',text:'Process 42 exited with code 0\\nOutput:\\n'+JSON.stringify(worktree)}]}});
assert.equal((await api.sandboxProjectAction({project:'feature-worktree'},[win],worktreeInvoke)).status,'resolved');
const worktreeList=async()=>({ok:true,result:{content:[{type:'text',text:'Process 42 exited with code 0\\nOutput:\\n'+JSON.stringify({status:'catalog',projects:[worktree],incomplete:false})}]}});
const worktreeResult=await api.addDiscoveredWorkspaces(api.listApprovedWorkspaces([win]),[win],worktreeList);
assert.equal(worktreeResult.discovery_status,'complete'); assert.equal(worktreeResult.workspaces[5].name,'feature-worktree');
const external={...output,repository:'Project_Name.v2',origin:'https://github.com/Other-Owner/Project_Name.v2.git'};
assert.equal((await api.sandboxProjectAction({project:'new-project'},[win],wrap(external))).status,'resolved');
const externalCatalog=await api.addDiscoveredWorkspaces(api.listApprovedWorkspaces([win]),[win],wrap({status:'catalog',projects:[external],incomplete:false}));
assert.equal(externalCatalog.workspaces[5].origin,external.origin);
for (const bad of [
 {...external,origin:'https://token@github.com/Other-Owner/Project_Name.v2.git'},
 {...external,origin:'https://github.com.evil.invalid/Other-Owner/Project_Name.v2.git'},
 {...external,origin:'https://github.com/Other-Owner/Project_Name.v2.git?token=x'},
 {...external,repository:'different'}]) {
 assert.equal((await api.sandboxProjectAction({project:'new-project'},[win],wrap(bad))).status,'refused');
 const listed=await api.addDiscoveredWorkspaces(api.listApprovedWorkspaces([win]),[win],wrap({status:'catalog',projects:[bad],incomplete:false}));
 assert.equal(listed.discovery_status,'incomplete'); assert.equal(listed.workspaces.length,5);
}
const detached={...worktree,branch:null,detached:true};
const detachedInvoke=async()=>({ok:true,result:{content:[{type:'text',text:'Process 42 exited with code 0\\nOutput:\\n'+JSON.stringify(detached)}]}});
assert.equal((await api.sandboxProjectAction({project:'feature-worktree'},[win],detachedInvoke)).detached,true);
const fakeDetached={...detached,detached:false};
const fakeInvoke=async()=>({ok:true,result:{content:[{type:'text',text:'Process 42 exited with code 0\\nOutput:\\n'+JSON.stringify(fakeDetached)}]}});
assert.equal((await api.sandboxProjectAction({project:'feature-worktree'},[win],fakeInvoke)).status,'refused');
const partial=await api.addDiscoveredWorkspaces(api.listApprovedWorkspaces([win]),[win],async()=>({ok:true,result:{content:[{type:'text',text:'Process started with PID 42 (shell: /bin/sh)'}]}}));
assert.equal(partial.discovery_status,'pending'); assert.equal(partial.workspaces.length,5);
const offline=await api.addDiscoveredWorkspaces(api.listApprovedWorkspaces([{...win,online:false}]),[{...win,online:false}],async()=>{throw Error('unexpected call')});
assert.equal(offline.discovery_status,'unavailable'); assert.equal(offline.workspaces.length,5);
console.log('H15_454_TS_RUNTIME=PASS');
})().catch(e=>{console.error(e);process.exit(1)});
"""
        # The full contract exceeds Windows' command-line length limit.
        script = self.root / 'workspace-contract.cjs'
        script.write_text(js.replace('require(process.argv[1])', 'require(process.argv[2])'), encoding='utf-8')
        proc = subprocess.run([node, str(script), str(module)],
                              capture_output=True, text=True, timeout=15)
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        self.assertIn("H15_454_TS_RUNTIME=PASS", proc.stdout)

if __name__ == "__main__":
    unittest.main()
