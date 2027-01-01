"""#371: MCP tool policy must be enforced at BOTH gateway boundaries."""
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from scripts.h15_brc_harden_gateway import (
    apply, SERVER, INVOKE, POLICY, CATALOG, SERVER_IMPORT, SERVER_LIST, INVOKE_MARKER,
    STATIC_LIST_MARKER, GRANT_MARKER, GRANT_PATCH, ERROR_MARKER, ERROR_PATCH, AUDIT_SUCCESS_MARKER,
    WINDOWS_ORIGINAL_TERMINAL_GATE,
)
from scripts.h15_remote_commander_candidate_audit import AuditError

SERVER_SOURCE = SERVER_IMPORT + "\n" + SERVER_LIST + "\n" + STATIC_LIST_MARKER + "\n"
INVOKE_SOURCE = (
    "import { createHash } from 'node:crypto';\n"
    "export function invokeTool() {\n" + INVOKE_MARKER + "\n" + GRANT_MARKER
    + "\n  store.audit({ " + AUDIT_SUCCESS_MARKER + " });\n  try {} catch (err) {\n" + ERROR_MARKER
    + "\n    store.audit({ error: message });\n"
    + "    return { ok: false, message: `Relay error: ${message}` };\n  }\n}\n"
)


class GatewayPolicyTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        for name, data in ((SERVER, SERVER_SOURCE), (INVOKE, INVOKE_SOURCE)):
            f = self.root / name
            f.parent.mkdir(parents=True, exist_ok=True)
            f.write_text(data, encoding="utf-8")
        guard = patch(
            "scripts.h15_brc_harden_gateway.evaluate",
            return_value={"status": "SOURCE_PIN_VERIFIED"},
        )
        guard.start()
        self.addCleanup(guard.stop)

    def test_gateway_filters_advertisement_and_execution_independently(self):
        verdict = apply(self.root)
        server = (self.root / SERVER).read_text(encoding="utf-8")
        invoke = (self.root / INVOKE).read_text(encoding="utf-8")
        policy = (self.root / POLICY).read_text(encoding="utf-8")
        catalog = (self.root / CATALOG).read_text(encoding="utf-8")
        self.assertIn("isPermittedRemoteTool(t.name, {})", server)
        self.assertIn("pinnedToolCatalog()", server)
        self.assertIn("pinnedToolCatalog", catalog)
        self.assertIn("HERMES_PINNED_READ_SCHEMA_CHANGED", catalog)
        self.assertIn("HERMES_PINNED_PID_SCHEMA_CHANGED", catalog)
        self.assertIn("HERMES_PINNED_SEARCH_PAGE_SCHEMA_CHANGED", catalog)
        self.assertIn("URL reads are disabled", catalog)
        self.assertIn("compiledAgentSchema", catalog)
        self.assertIn("isPermittedRemoteTool(t.name, {})", catalog)
        self.assertIn("HERMES_PINNED_TOOL_CATALOG_MISSING_OR_DUPLICATE", catalog)
        self.assertIn("isPermittedRemoteTool(tool, args)", invoke)
        self.assertIn("HERMES_REMOTE_TOOL_DENIED", invoke)
        self.assertIn(GRANT_PATCH, invoke)
        self.assertIn(GRANT_PATCH + WINDOWS_ORIGINAL_TERMINAL_GATE, invoke)
        self.assertIn("const hermesRequestedDeviceId = args.deviceId", invoke)
        self.assertIn("hermesRequestedDeviceId !== deviceId || !isPermittedRemoteTool(tool, { ...args, deviceId })", invoke)
        self.assertNotIn(GRANT_MARKER, invoke)
        self.assertIn("HERMES_DEVICE_GRANT_REVOKED", invoke)
        self.assertIn("grant.user_id !== ctx.userId", invoke)
        self.assertIn("hermesAuthTokenHash", invoke)
        self.assertIn(ERROR_PATCH, invoke)
        self.assertIn("error: safeCode", invoke)
        self.assertIn("RESULT_UNKNOWN_DO_NOT_RETRY", invoke)
        self.assertNotIn("error: message", invoke)
        self.assertNotIn("Relay error: ${message}", invoke)
        self.assertIn("args.isUrl === true", policy)
        self.assertIn("'start_process'", policy)
        self.assertNotIn("'set_config_value'", policy)
        self.assertNotIn("'send_file_transfer'", policy)
        self.assertFalse(verdict["production_ready"])

    def test_refuse_repeat_patch(self):
        apply(self.root)
        with self.assertRaisesRegex(AuditError, "policy_already_present"):
            apply(self.root)

    def test_unconfirmed_remote_errors_warn_against_retry_without_leaking_details(self):
        node = shutil.which('node')
        if not node:
            self.skipTest('Node unavailable')
        apply(self.root)
        code = r"""
const assert = require('node:assert/strict'), fs = require('node:fs');
const source = fs.readFileSync(process.argv[1], 'utf8');
const start = source.indexOf('    const message = err instanceof Error');
const end = source.indexOf('    store.audit(', start);
const match = source.slice(end).match(/message: (`Relay error: .*?`)/);
assert.ok(start >= 0 && end > start && match);
const classify = new Function('err', source.slice(start, end) + '\nreturn ' + match[1]);
for (const kind of ['UNKNOWN_TOOL', 'CALL_TIMEOUT', 'DEVICE_DISCONNECTED', 'DEVICE_REPLACED',
                    'DEVICE_HEARTBEAT_EXPIRED', 'RELAY_SHUTDOWN', 'untrusted']) {
  const result = classify(Error(kind + ': SECRET_TEST_VALUE'));
  assert.match(result, /RESULT_UNKNOWN_DO_NOT_RETRY/);
  assert.ok(!result.includes('SECRET_TEST_VALUE'));
}
"""
        result = subprocess.run([node, '-e', code, str(self.root / INVOKE)],
                                capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_import_policy_accepts_only_personal_windows_device(self):
        node = shutil.which('node')
        compiler = shutil.which('tsc')
        if not node:
            self.skipTest('Node unavailable')
        apply(self.root)
        module = self.root / POLICY
        if compiler:
            dest = self.root / 'policy-out'
            compiled = subprocess.run([compiler, '--strict', '--target', 'ES2022', '--module', 'commonjs',
                                       '--outDir', str(dest), str(module)], capture_output=True, text=True, timeout=20)
            self.assertEqual(compiled.returncode, 0, compiled.stderr + compiled.stdout)
            module = dest / 'hermes-policy.js'
        else:
            version = subprocess.run([node, '--version'], capture_output=True, text=True, check=True).stdout.strip()
            if int(version.removeprefix('v').split('.')[0]) < 24:
                self.skipTest('TypeScript compiler or Node 24 required')
        code = """const assert=require('node:assert/strict'), p=require(process.argv[1]);
assert.equal(p.isPermittedRemoteTool('import_public_project',{deviceId:'h454-win-personal-'+'a'.repeat(32)}),true);
assert.equal(p.isPermittedRemoteTool('connect_original_vps_project',{deviceId:'h454-win-personal-'+'a'.repeat(32)}),true);
assert.equal(p.isPermittedRemoteTool('connect_original_windows_project',{deviceId:'h454-win-personal-'+'a'.repeat(32)}),true);
for(const args of [{},{deviceId:'h15-win-'+'a'.repeat(12)},{deviceId:'h454-win-native-'+'a'.repeat(32)}])
  for(const name of ['import_public_project','connect_original_vps_project','connect_original_windows_project'])
    assert.equal(p.isPermittedRemoteTool(name,args),false);
const windows={deviceId:'h454-win-personal-'+'a'.repeat(32)};
const host={deviceId:'hc4-win-'+'a'.repeat(32)};
const start={...host,shell:'powershell',command:'echo hello',timeout_ms:2000};
assert.equal(p.isPermittedRemoteTool('start_process',start),true);
assert.equal(p.isPermittedRemoteTool('start_process',{...start,shell:'cmd'}),true);
for(const extra of [{shell:'runas'},{elevated:true},{cwd:'other'},{deviceId:'hc4-win-invalid'},
                    {grant:'untrusted'},{timeout_ms:-1},{command:''}])
  assert.equal(p.isPermittedRemoteTool('start_process',{...start,...extra}),false);
assert.equal(p.isPermittedRemoteTool('interact_with_process',{...host,pid:1,input:'ok'}),true);
for(const tool of ['read_process_output','force_terminate'])
  assert.equal(p.isPermittedRemoteTool(tool,{...host,pid:1}),true);
for(const tool of ['read_file','kill_process','write_file','list_processes','list_sessions'])
  assert.equal(p.isPermittedRemoteTool(tool,{...host,pid:1}),false);
const linux={deviceId:'h454-linux-personal-hermes-'+'a'.repeat(32)};
for (const tool of ['start_process','interact_with_process']) {
  assert.equal(p.isPermittedRemoteTool(tool,windows),false);
  assert.equal(p.isPermittedRemoteTool(tool,linux),true);
  assert.equal(p.isPermittedRemoteTool(tool,{}),true);
}
for (const tool of ['get_file_info','read_file','force_terminate'])
  assert.equal(p.isPermittedRemoteTool(tool,windows),true);
"""
        # Exercise the actual post-resolution guard with deviceId removed
        # from the outbound payload, as happens on the BRC transport.
        code += """
const {isWindowsPersonalTerminalExcluded,isPermittedRemoteTool}=p;
function selected(tool,rawArgs,deviceId) {
  const args={...rawArgs}, hermesRequestedDeviceId=args.deviceId;
  if (!isPermittedRemoteTool(tool,args)) return false;
  delete args.deviceId;
""" + WINDOWS_ORIGINAL_TERMINAL_GATE + """
  return true;
}
const targets=[host.deviceId,'hc4-win-'+'b'.repeat(32),linux.deviceId,windows.deviceId,undefined];
const hc2='hc2-lin-'+'2'.repeat(32);
const exercise={command:'hermes-test',timeout_ms:4000};
const actions=[['start_process',exercise],['read_file',{path:'hc2-probe.txt'}],
  ['get_file_info',{path:'hc2-probe.txt'}],
  ['edit_block',{file_path:'hc2-probe.txt',old_string:'before',new_string:'after'}],
  ['start_search',{path:'.',pattern:'after',searchType:'content'}]];
for (const [tool,payload] of actions) {
  assert.equal(selected(tool,{...payload,deviceId:hc2},hc2),true);
  for (const other of [...targets,'hc2-lin-'+'3'.repeat(32)]) {
    assert.equal(selected(tool,{...payload,deviceId:hc2},other)===true,false);
    assert.equal(selected(tool,{...payload,deviceId:other},hc2)===true,false);
  }
  for(const extra of [{deviceId:'hc2-lin-invalid'},{grant:'bad'},{cwd:'.'},{shell:'cmd'}])
    assert.equal(selected(tool,{...payload,deviceId:hc2,...extra},hc2)===true,false);
}
for (const extra of [{command:'sh'},{timeout_ms:0},{timeout_ms:1.5},{timeout_ms:30001}])
  assert.equal(selected('start_process',{...exercise,deviceId:hc2,...extra},hc2)===true,false);
assert.equal(selected('read_file',{deviceId:hc2,path:'../other'},hc2)===true,false);
assert.equal(selected('kill_process',{deviceId:hc2,pid:1},hc2)===true,false);
for(const [tool,payload] of [['start_process',start],['interact_with_process',{pid:2,input:'ok'}],
                            ['read_process_output',{pid:2}],['force_terminate',{pid:2}]]) {
  for(const requested of targets) for(const effective of targets) {
    if(!requested?.startsWith('hc4-win-') && !effective?.startsWith('hc4-win-')) continue;
    assert.equal(selected(tool,{...payload,deviceId:requested},effective)===true,requested===effective);
  }
}
"""
        result = subprocess.run([node, '-e', code, str(module)], capture_output=True, text=True, timeout=15)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_source_drift_refused_without_changes(self):
        f = self.root / SERVER
        altered = SERVER_SOURCE.replace("if (!merged.has(t.name))", "if (unreviewed())")
        f.write_text(altered, encoding="utf-8")
        with self.assertRaisesRegex(AuditError, "relay_policy_source_changed"):
            apply(self.root)
        self.assertEqual(f.read_text(encoding="utf-8"), altered)
        self.assertFalse((self.root / POLICY).exists())
        self.assertFalse((self.root / CATALOG).exists())

    def test_missing_device_grant_contract_fails_closed_without_writes(self):
        f = self.root / INVOKE
        altered = INVOKE_SOURCE.replace(GRANT_MARKER, 'unreviewedAuthorization()')
        f.write_text(altered, encoding='utf-8')
        with self.assertRaisesRegex(AuditError, 'relay_policy_source_changed'):
            apply(self.root)
        self.assertEqual(f.read_text(encoding='utf-8'), altered)
        self.assertFalse((self.root / POLICY).exists())
        self.assertFalse((self.root / CATALOG).exists())

    def test_unreviewed_error_reporting_fails_closed(self):
        f = self.root / INVOKE
        altered = INVOKE_SOURCE.replace(ERROR_MARKER, 'unsafeErrorReporting()')
        f.write_text(altered, encoding='utf-8')
        with self.assertRaisesRegex(AuditError, 'relay_policy_source_changed'):
            apply(self.root)
        self.assertEqual(f.read_text(encoding='utf-8'), altered)
        self.assertFalse((self.root / POLICY).exists())

    def test_bad_sha_refused(self):
        with self.assertRaisesRegex(AuditError, "unreviewed_upstream_sha"):
            apply(self.root, sha="f" * 40)

    def test_symlinked_gateway_source_refused(self):
        p = self.root / INVOKE
        p.unlink()
        target = self.root / "victim"
        target.write_text(INVOKE_SOURCE, encoding="utf-8")
        p.symlink_to(target)
        with self.assertRaisesRegex(AuditError, "relay_policy_path_unsafe"):
            apply(self.root)
        self.assertEqual(target.read_text(encoding="utf-8"), INVOKE_SOURCE)


if __name__ == "__main__":
    unittest.main()
