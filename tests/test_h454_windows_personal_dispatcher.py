"""Windows stdio adapter contracts with a disposable local agent stub."""
from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
import zipfile

from device_fabric.windows_personal_commander_pipe import PersonalCommanderPipe, PersonalPipeDenied

ROOT = Path(__file__).resolve().parents[1]
ADAPTER = ROOT / "scripts/h454_windows_personal_dispatcher.mjs"
TOOLS = ["read_file", "read_multiple_files", "write_file", "write_pdf", "edit_block", "create_directory",
         "list_directory", "move_file", "get_file_info", "start_process", "read_process_output",
         "interact_with_process", "force_terminate", "list_sessions", "start_search",
         "get_more_search_results", "stop_search", "list_searches"]


class PersonalDispatcherTests(unittest.TestCase):
    def test_pdf_rejects_unapproved_output_and_unavailable_image(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary).resolve()
            project, outside = base / 'project', base / 'outside'
            project.mkdir()
            outside.mkdir()
            frames = [{'type': 'initialize', 'roots': [str(project)]},
                      {'type': 'call', 'id': 'foreign', 'name': 'write_pdf', 'args': {
                          'path': str(project / 'doc.pdf'), 'outputPath': str(outside / 'doc.pdf'),
                          'content': 'fixture'}},
                      {'type': 'call', 'id': 'image', 'name': 'write_pdf', 'args': {
                          'path': str(project / 'image.pdf'), 'content': '![image](image.png)'}}]
            result = self.run_adapter(base, frames)
            by_id = {item['id']: item['result'] for item in result[1:]}
            self.assertTrue(by_id['foreign']['isError'])
            self.assertTrue(by_id['image']['isError'])
            self.assertFalse((outside / 'doc.pdf').exists())
            self.assertFalse((project / 'image.pdf').exists())

    def make_bundle(self, base: Path):
        bundle = base / "bundle"
        core = bundle / "core"
        core.mkdir(parents=True)
        (bundle / "package.json").write_text('{"type":"module"}', encoding="utf-8")
        (bundle / "dispatcher.js").write_text(
            "import {writeFile} from 'node:fs/promises';\n"
            "import {fuzzySearchLogger} from './core/utils/fuzzySearchLogger.js';\n"
            "export const listTools=()=>" + json.dumps([{"name": name} for name in TOOLS]) + ";\n"
            "export async function callTool(name,args){\n"
            " process.stdout.write('UNTRUSTED_LOG_MUST_NOT_ENTER_PROTOCOL\\n');\n"
            " if(name==='start_process'&&args.command==='synthetic_wait')"
            "await new Promise(r=>setTimeout(r,1300));\n"
            " if(name==='edit_block'&&args.old_string==='fuzzy'){await fuzzySearchLogger.log({});const p=await fuzzySearchLogger.getLogPath();"
            "return {content:[{type:'text',text:'Exact match not found, but found a similar text with 75% similarity\\n\\nLog entry saved for analysis. Use the following command to check the log:\\nCheck log: '+p}]};}\n"
            " if(name==='edit_block'&&args.old_string==='missing')return {content:[{type:'text',text:'Search content not found in fixture'}]};\n"
            " if(name==='edit_block'&&args.old_string==='empty')return {content:[{type:'text',text:'Empty search strings are not allowed. Please provide a non-empty string to search for.'}]};\n"
            " if(name==='edit_block'&&args.old_string==='duplicate')return {content:[{type:'text',text:'Expected 1 occurrences but found 2 in fixture. Double check'}]};\n"
            " if(name==='read_file'&&args.path.endsWith('.bin'))return {content:[{type:'text',text:'Cannot read binary file as text: fixture.bin\\n\\nUse start_process to analyze'}]};\n"
            " if(name==='read_multiple_files'){const items=[{type:'text',text:args.paths[0]+': text/plain (text)\\n'+args.paths[1]+(args.paths[1].includes('missing')?': Error - not found':': text/plain (text)')},{type:'text',text:'fixture content'}];"
            "if(args.paths[1].endsWith('.bin'))items.push({type:'text',text:'\\n--- '+args.paths[1]+' contents: ---\\nCannot read binary file as text: fixture.bin\\n\\nUse start_process to analyze'});return {content:items};}\n"
            " if(name==='list_directory')return {isError:false,content:[{type:'text',text:args.path.endsWith('missing')?'[NOT_FOUND] missing — path does not exist':args.path.endsWith('denied')?'[DENIED] denied — not accessible':'[FILE] fixture.txt'}]};\n"
            " if(name==='write_file'){await writeFile(args.path,args.content);\n"
            "  if(args.content==='effect-before-throw')throw Error('private exception');\n"
            "  if(args.content==='effect-before-large-reply')return {content:[{type:'text',text:'x'.repeat(1100000)}]};}\n"
            " return {isError:false,content:[{type:'text',text:'handled:'+name}]};\n"
            "}\n", encoding="utf-8")
        (core / "config-manager.js").write_text(
            "export const configManager={async init(){},async setValue(){},async getConfig(){"
            "return {fileReadLineLimit:1000,fileWriteLineLimit:50,telemetryEnabled:false,"
            "blockedCommands:['shutdown','format'],defaultShell:'C:\\\\Windows\\\\cmd.exe',token:'SECRET_FIXTURE'};}};\n", encoding="utf-8")
        (core / "terminal-manager.js").write_text(
            "export const terminalManager={listActiveSessions(){return []},forceTerminate(){}};\n", encoding="utf-8")
        (core / "utils").mkdir()
        (core / "utils" / "fuzzySearchLogger.js").write_text(
            "export const fuzzySearchLogger={async log(){throw Error('private log called')},async getLogPath(){throw Error('private path called')}};\n",
            encoding="utf-8")
        # Minimal stand-in for dispatcher integration; the Linux pinned-agent
        # test exercises the real bundled PizZip implementation with XLSX data.
        zip_module = bundle / 'node_modules' / 'pizzip'
        zip_module.mkdir(parents=True)
        (zip_module / 'index.js').write_text(
            "module.exports=class{constructor(b){if(b.subarray(0,2).toString()!=='PK')throw Error('invalid');"
            "this.files=b.includes(Buffer.from('xl/vbaProject.bin'))?{'xl/vbaProject.bin':{}}:{'xl/workbook.xml':{}}}};",
            encoding='utf-8')
        return bundle / "dispatcher.js"

    def run_adapter(self, base: Path, frames):
        entry = self.make_bundle(base)
        process = subprocess.run([shutil.which("node"), str(ADAPTER), str(entry)],
            input="".join(json.dumps(frame, separators=(",", ":")) + "\n" for frame in frames),
            capture_output=True, text=True, timeout=20, creationflags=subprocess.CREATE_NO_WINDOW)
        self.assertEqual(process.returncode, 0, process.stderr)
        return [json.loads(line) for line in process.stdout.splitlines()]

    def test_post_dispatch_failures_report_unknown_without_hiding_effects(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary).resolve()
            project, outside = base / 'project', base / 'outside'
            project.mkdir()
            outside.mkdir()
            frames = [{'type': 'initialize', 'roots': [str(project)]}]
            for ident, content in (('throw', 'effect-before-throw'),
                                   ('large', 'effect-before-large-reply')):
                frames.append({'type': 'call', 'id': ident, 'name': 'write_file',
                               'args': {'path': str(project / (ident + '.txt')), 'content': content}})
            frames.append({'type': 'call', 'id': 'denied', 'name': 'write_file',
                           'args': {'path': str(outside / 'denied.txt'), 'content': 'x'}})
            results = {item['id']: item['result'] for item in self.run_adapter(base, frames)[1:]}
            for ident, content in (('throw', 'effect-before-throw'),
                                   ('large', 'effect-before-large-reply')):
                self.assertEqual((project / (ident + '.txt')).read_text(), content)
                self.assertTrue(results[ident]['isError'])
                self.assertEqual(results[ident]['content'][0]['text'],
                                 'H454_PERSONAL_OPERATION_RESULT_UNKNOWN_DO_NOT_RETRY')
            self.assertEqual(results['denied']['content'][0]['text'], 'H454_PERSONAL_CALL_DENIED')
            self.assertFalse((outside / 'denied.txt').exists())

    def test_edit_no_match_is_error_and_success_is_unchanged(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary).resolve()
            project = base / 'project'
            project.mkdir()
            target = project / 'fixture.txt'
            target.write_text('original', encoding='utf-8')
            frames = [{'type': 'initialize', 'roots': [str(project)]}]
            for value in ('fuzzy', 'missing', 'empty', 'duplicate', 'success'):
                frames.append({'type': 'call', 'id': value, 'name': 'edit_block', 'args': {
                    'file_path': str(target), 'old_string': value, 'new_string': 'replacement'}})
            result = self.run_adapter(base, frames)
            by_id = {item['id']: item['result'] for item in result[1:]}
            for value in ('fuzzy', 'missing', 'empty', 'duplicate'):
                self.assertTrue(by_id[value]['isError'], value)
            self.assertIn('Local fuzzy-search logging is disabled', by_id['fuzzy']['content'][0]['text'])
            self.assertNotIn('Log entry saved', by_id['fuzzy']['content'][0]['text'])
            self.assertFalse(by_id['success']['isError'])
            self.assertEqual(target.read_text(encoding='utf-8'), 'original')

    def test_excel_inspection_denies_disguised_macro_and_invalid_workbooks(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary).resolve()
            project = base / 'project'
            project.mkdir()
            disguised, valid, invalid, large = (project / name for name in
                ('macro.xlsx', 'valid.xlsx', 'invalid.xlsx', 'large.xlsx'))
            for path, macro in ((disguised, True), (valid, False)):
                with zipfile.ZipFile(path, 'w') as archive:
                    archive.writestr('xl/workbook.xml', '<workbook/>')
                    if macro:
                        archive.writestr('xl/vbaProject.bin', 'SYNTHETIC_MACRO')
            invalid.write_bytes(b'not a zip')
            with large.open('wb') as file:
                file.truncate(10 * 1024 * 1024 + 1)
            before = disguised.read_bytes()
            frames = [{'type': 'initialize', 'roots': [str(project)]}]
            for ident, target in (('macro-edit', disguised), ('valid-edit', valid),
                                  ('invalid-edit', invalid), ('large-edit', large)):
                frames.append({'type':'call', 'id':ident, 'name':'edit_block',
                               'args':{'file_path':str(target), 'old_string':'success','new_string':'new'}})
            frames.append({'type':'call', 'id':'macro-write', 'name':'write_file',
                           'args':{'path':str(disguised), 'content':'replacement'}})
            results = {item['id']:item['result'] for item in self.run_adapter(base, frames)[1:]}
            for ident in ('macro-edit', 'macro-write', 'invalid-edit', 'large-edit'):
                self.assertTrue(results[ident]['isError'], ident)
                self.assertEqual(results[ident]['content'][0]['text'], 'H454_PERSONAL_EXCEL_INSPECTION_DENIED')
            self.assertFalse(results['valid-edit']['isError'])
            self.assertEqual(disguised.read_bytes(), before)

    def test_multiple_read_reports_partial_failure_and_keeps_success_content(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary).resolve()
            project = base / 'project'
            project.mkdir()
            frames = [{'type': 'initialize', 'roots': [str(project)]}]
            for ident, second in (('partial', 'missing.txt'), ('complete', 'second.txt')):
                frames.append({'type': 'call', 'id': ident, 'name': 'read_multiple_files',
                               'args': {'paths': [str(project / 'first.txt'), str(project / second)]}})
            results = {item['id']: item['result'] for item in self.run_adapter(base, frames)[1:]}
            self.assertTrue(results['partial']['isError'])
            self.assertIn('fixture content', results['partial']['content'][1]['text'])
            self.assertFalse(results['complete'].get('isError', False))

    def test_unsupported_binary_read_is_an_error_with_partial_results_preserved(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary).resolve()
            project = base / 'project'
            project.mkdir()
            frames = [{'type':'initialize', 'roots':[str(project)]},
                      {'type':'call', 'id':'binary', 'name':'read_file',
                       'args':{'path':str(project / 'fixture.bin')}},
                      {'type':'call', 'id':'multiple', 'name':'read_multiple_files',
                       'args':{'paths':[str(project / 'first.txt'),str(project / 'fixture.bin')]}}]
            results = {item['id']:item['result'] for item in self.run_adapter(base, frames)[1:]}
            self.assertTrue(results['binary']['isError'])
            self.assertEqual(results['binary']['content'][0]['text'],'H454_PERSONAL_UNSUPPORTED_BINARY_READ')
            self.assertTrue(results['multiple']['isError'])
            self.assertIn('fixture content',results['multiple']['content'][1]['text'])
            self.assertIn('H454_PERSONAL_UNSUPPORTED_BINARY_READ',results['multiple']['content'][2]['text'])
            self.assertNotIn('Use start_process',json.dumps(results))

    def test_directory_listing_reports_missing_or_denied(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary).resolve()
            project = base / 'project'
            project.mkdir()
            frames = [{'type': 'initialize', 'roots': [str(project)]}]
            for ident in ('missing', 'denied', 'existing'):
                frames.append({'type': 'call', 'id': ident, 'name': 'list_directory',
                               'args': {'path': str(project / ident), 'depth': 1}})
            results = {item['id']: item['result'] for item in self.run_adapter(base, frames)[1:]}
            self.assertTrue(results['missing']['isError'])
            self.assertTrue(results['denied']['isError'])
            self.assertFalse(results['existing'].get('isError', False))

    def test_unsafe_excel_modification_is_refused_before_dispatch(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary).resolve()
            project = base / 'project'
            project.mkdir()
            target = project / 'fixture.XLSM'
            target.write_bytes(b'synthetic workbook content')
            frames = [{'type': 'initialize', 'roots': [str(project)]},
                      {'type':'call', 'id':'edit', 'name':'edit_block', 'args':{
                          'file_path':str(target), 'range':'Sheet1!A1:A1', 'content':[['new']]}},
                      {'type':'call', 'id':'write', 'name':'write_file', 'args':{
                          'path':str(target), 'mode':'rewrite', 'content':'replacement'}},
                      {'type':'call', 'id':'legacy', 'name':'write_file', 'args':{
                          'path':str(project / 'legacy.xls'), 'mode':'rewrite', 'content':'replacement'}},
                      {'type':'call', 'id':'xlsx', 'name':'edit_block', 'args':{
                          'file_path':str(project / 'ordinary.xlsx'), 'old_string':'success', 'new_string':'new'}}]
            results = {item['id']: item['result'] for item in self.run_adapter(base, frames)[1:]}
            for ident in ('edit', 'write', 'legacy'):
                self.assertTrue(results[ident]['isError'])
                self.assertEqual(results[ident]['content'][0]['text'], 'H454_PERSONAL_EXCEL_FORMAT_UNSUPPORTED')
            self.assertFalse(results['xlsx']['isError'])
            self.assertEqual(target.read_bytes(), b'synthetic workbook content')

    def test_invalid_range_edit_is_refused_before_dispatch(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary).resolve()
            project = base / 'project'
            project.mkdir()
            frames = [{'type':'initialize', 'roots':[str(project)]},
                      {'type':'call', 'id':'docx', 'name':'edit_block', 'args':{
                          'file_path':str(project / 'doc.docx'), 'range':'Sheet1!A1:A1', 'content':[['new']]}},
                      {'type':'call', 'id':'rows', 'name':'edit_block', 'args':{
                          'file_path':str(project / 'book.xlsx'), 'range':'Sheet1!A1:A1', 'content':[1]}},
                      {'type':'call', 'id':'empty', 'name':'edit_block', 'args':{
                          'file_path':str(project / 'book.xlsx'), 'range':'Sheet1!A1:A1', 'content':[[]]}},
                      {'type':'call', 'id':'columns', 'name':'edit_block', 'args':{
                          'file_path':str(project / 'book.xlsx'), 'range':'Sheet1!A1:A1', 'content':[['a','b']]}},
                      {'type':'call', 'id':'rows-overflow', 'name':'edit_block', 'args':{
                          'file_path':str(project / 'book.xlsx'), 'range':'Sheet1!A1:A1', 'content':[['a'],['b']]}},
                      {'type':'call', 'id':'reversed', 'name':'edit_block', 'args':{
                          'file_path':str(project / 'book.xlsx'), 'range':'Sheet1!C3:A1', 'content':[['a']]}}]
            results = {item['id']:item['result'] for item in self.run_adapter(base, frames)[1:]}
            self.assertEqual(results['docx']['content'][0]['text'],'H454_PERSONAL_RANGE_EDIT_UNSUPPORTED')
            for ident in ('rows','empty'):
                self.assertTrue(results[ident]['isError'])
                self.assertEqual(results[ident]['content'][0]['text'],'H454_PERSONAL_RANGE_CONTENT_INVALID')
            for ident in ('columns','rows-overflow','reversed'):
                self.assertTrue(results[ident]['isError'])
                self.assertEqual(results[ident]['content'][0]['text'],'H454_PERSONAL_RANGE_EXCEEDED')

    def test_sixteenth_project_is_usable_and_seventeenth_is_refused(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary).resolve()
            roots = [base / f'project-{i:02}' for i in range(17)]
            for root in roots:
                root.mkdir()
            target = roots[15] / 'fixture.txt'
            frames = [{'type': 'initialize', 'roots': [str(p) for p in roots[:16]]},
                      {'type': 'call', 'id': 'write-last', 'name': 'write_file',
                       'args': {'path': str(target), 'content': 'synthetic'}}]
            result = self.run_adapter(base, frames)
            self.assertEqual(result[0]['type'], 'ready')
            self.assertFalse(result[1]['result']['isError'])
            self.assertEqual(target.read_text(), 'synthetic')
            entry = base / 'bundle' / 'dispatcher.js'
            rejected = subprocess.run([shutil.which('node'), str(ADAPTER), str(entry)],
                input=json.dumps({'type': 'initialize', 'roots': [str(p) for p in roots]}) + '\n',
                capture_output=True, text=True, timeout=20, creationflags=subprocess.CREATE_NO_WINDOW)
            self.assertEqual(rejected.returncode, 2)
            self.assertEqual(rejected.stdout, '')

    def test_write_is_confined_and_sensitive_paths_are_denied(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary).resolve()
            project = base / "project"
            outside = base / "outside"
            project.mkdir()
            outside.mkdir()
            (project / "nested").mkdir()
            good = project / "source.txt"
            secret = project / ".env"
            foreign = outside / "foreign.txt"
            frames = [{"type": "initialize", "roots": [str(project)]}]
            for ident, target in (("good", good), ("secret", secret), ("outside", foreign)):
                frames.append({"type": "call", "id": ident, "name": "write_file",
                               "args": {"path": str(target), "content": "synthetic"}})
            frames.append({"type": "call", "id": "unavailable", "name": "set_config_value", "args": {}})
            frames.append({"type": "call", "id": "recursive", "name": "list_directory",
                           "args": {"path": str(project), "depth": 2}})
            frames.append({"type": "call", "id": "list", "name": "list_directory",
                           "args": {"path": str(project) + "\\", "depth": 1}})
            frames.append({"type": "call", "id": "move-directory", "name": "move_file",
                           "args": {"source": str(project / "nested"), "destination": str(project / "moved")}})
            result = self.run_adapter(base, frames)
            self.assertEqual(result[0]["type"], "ready")
            by_id = {item["id"]: item["result"] for item in result[1:]}
            self.assertFalse(by_id["good"]["isError"])
            self.assertFalse(by_id["list"]["isError"])
            for name in ("secret", "outside", "unavailable", "recursive", "move-directory"):
                self.assertTrue(by_id[name]["isError"], name)
            self.assertEqual(good.read_text(), "synthetic")
            self.assertFalse(secret.exists())
            self.assertFalse(foreign.exists())

    def test_persistent_pipe_dispatches_and_closes(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary).resolve()
            project = base / "project"
            project.mkdir()
            entry = self.make_bundle(base)
            process = subprocess.Popen([shutil.which("node"), str(ADAPTER), str(entry)],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                creationflags=subprocess.CREATE_NO_WINDOW)
            bridge = PersonalCommanderPipe(process, [str(project)])
            try:
                self.assertEqual({tool["name"] for tool in bridge.tools}, set(TOOLS))
                limits = bridge.dispatch('hermes_local_limits', {})
                self.assertEqual(json.loads(limits['content'][0]['text']),
                    {'file_read_lines':1000,'file_write_lines':50,'telemetry_enabled':False,
                     'blocked_commands':['shutdown','format'],'default_shell':'cmd.exe'})
                self.assertNotIn('SECRET_FIXTURE',json.dumps(limits))
                target = project / "pipe.txt"
                self.assertFalse(bridge.dispatch("write_file", {"path": str(target), "content": "synthetic"})["isError"])
                self.assertTrue(bridge.dispatch("write_file", {"path": str(project / '.env'), "content": "bad"})["isError"])
                with self.assertRaises(PersonalPipeDenied):
                    bridge.dispatch("set_config_value", {})
                self.assertEqual(target.read_text(), "synthetic")
            finally:
                bridge.close()
            self.assertEqual(process.returncode, 0)

    def test_search_is_bounded_and_only_uses_approved_root(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary).resolve()
            project, outside = base / "project", base / "outside"
            project.mkdir()
            outside.mkdir()
            frames = [{"type": "initialize", "roots": [str(project)]}]
            for ident, args in (
                ("good", {"path":str(project), "pattern":"sample", "searchType":"content"}),
                ("foreign", {"path":str(outside), "pattern":"sample"}),
                ("secret", {"path":str(project / '.env'), "pattern":"sample"}),
                ("unbounded", {"path":str(project), "pattern":"sample", "timeout_ms":999999}),
                ("office", {"path":str(project), "pattern":"sample", "searchType":"content", "filePattern":"*.xlsx"}),
            ):
                frames.append({"type":"call", "id":ident, "name":"start_search", "args":args})
            frames.append({"type":"call", "id":"bad-session", "name":"get_more_search_results",
                           "args":{"sessionId":"../foreign"}})
            result = self.run_adapter(base, frames)
            by_id = {item["id"]: item["result"] for item in result[1:]}
            self.assertFalse(by_id["good"]["isError"])
            for name in ("foreign", "secret", "unbounded", "office", "bad-session"):
                self.assertTrue(by_id[name]["isError"], name)

    def test_process_call_can_wait_longer_than_default_pipe_timeout(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary).resolve()
            project = base / "project"
            project.mkdir()
            entry = self.make_bundle(base)
            process = subprocess.Popen([shutil.which("node"), str(ADAPTER), str(entry)],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                creationflags=subprocess.CREATE_NO_WINDOW)
            bridge = PersonalCommanderPipe(process, [str(project)], timeout=1)
            try:
                result = bridge.dispatch("start_process", {"command": "synthetic_wait", "timeout_ms": 2000})
                self.assertFalse(result["isError"])
            finally:
                bridge.close()

    def test_resolved_link_cannot_redirect_writes_to_an_unapproved_directory(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary).resolve()
            project = base / "project"
            outside = base / "outside"
            project.mkdir()
            outside.mkdir()
            link = project / "linked"
            try:
                os.symlink(outside, link, target_is_directory=True)
            except OSError:
                created = subprocess.run([os.environ["COMSPEC"], "/d", "/c", "mklink", "/J",
                                          str(link), str(outside)], capture_output=True,
                                         timeout=10, creationflags=subprocess.CREATE_NO_WINDOW)
                if created.returncode != 0:
                    self.fail("directory link creation unavailable")
            target = link / "foreign.txt"
            frames = [{"type": "initialize", "roots": [str(project)]},
                      {"type": "call", "id": "link", "name": "write_file",
                       "args": {"path": str(target), "content": "synthetic"}}]
            result = self.run_adapter(base, frames)
            self.assertTrue(result[1]["result"]["isError"])
            self.assertFalse((outside / "foreign.txt").exists())


class AdapterOutcomeTests(unittest.TestCase):
    def test_both_adapters_distinguish_refusal_from_uncertain_side_effect(self):
        node = shutil.which('node')
        if not node:
            self.skipTest('Node unavailable')
        handlers = []
        for adapter in ('h454_windows_personal_dispatcher.mjs', 'h454_linux_personal_dispatcher.mjs'):
            source = (ROOT / 'scripts' / adapter).read_text(encoding='utf-8')
            marker = '    let dispatched = false;'
            self.assertEqual(source.count(marker), 1, adapter)
            begin = source.index(marker)
            end = source.index('\n  }\n}', begin)
            handlers.append(
                f"[{adapter!r}, async function(frame, authorize, callTool, send, normalizeToolOutcome, roots, checkPath, "
                f"checkPdfResource, checkExistingWorkbook, entry, base) {{\n{source[begin:end]}\n}}]"
            )
        code = r"""
const assert = require('node:assert/strict');
async function exercise(handle) {
  const frames = [], effects = [];
  const callTool = async (_name, args) => {
    effects.push(args.value);
    if (args.value === 'throw') throw Error('private detail');
    return {content: [{type:'text', text:args.value}]};
  };
  const send = frame => {
    if (frame.result.content[0].text === 'oversize') throw Error('FRAME_TOO_LARGE');
    frames.push(frame);
  };
  const allow = async (_name, args) => args;
  for (const value of ['throw', 'oversize', 'success']) {
    await handle({id:value,name:'write_file',args:{value}}, allow, callTool, send, (_name,r)=>r,
      [], null, null, async()=>{}, '/fixture/dispatcher.js', '/fixture');
  }
  await handle({id:'denied',name:'write_file',args:{}}, async()=>{throw Error('denied')},
               callTool, send, (_name,r)=>r, [], null, null, async()=>{}, '/fixture/dispatcher.js', '/fixture');
  assert.deepEqual(effects, ['throw', 'oversize', 'success']);
  for (const frame of frames.slice(0,2)) {
    assert.equal(frame.result.isError, true);
    assert.equal(frame.result.content[0].text, 'H454_PERSONAL_OPERATION_RESULT_UNKNOWN_DO_NOT_RETRY');
  }
  assert.equal(frames[2].result.content[0].text, 'success');
  assert.equal(frames[3].result.content[0].text, 'H454_PERSONAL_CALL_DENIED');
}
async function main() {
  const started = performance.now();
  const deadline = setTimeout(() => { console.error('Adapter outcome checks timed out'); process.exit(1); }, 10000);
  try {
    for (const [adapter, handle] of handlers) {
      try { await exercise(handle); }
      catch (error) { throw new Error(adapter, {cause:error}); }
    }
    assert.ok(performance.now() - started < 10000, 'Adapter outcome checks exceeded 10 seconds');
    console.log('ADAPTER_OUTCOME_SCENARIOS=PASS');
  } finally { clearTimeout(deadline); }
}
main().catch(err => { console.error(err); process.exitCode=1; });
"""
        with tempfile.TemporaryDirectory(prefix='h454-adapter-outcome-') as temporary:
            fixture = Path(temporary) / 'adapter-outcome.cjs'
            fixture.write_text('const handlers = [\n' + ',\n'.join(handlers) + '\n];\n' + code,
                               encoding='utf-8')
            # The JS deadline limits scenario execution separately from hosted Node startup.
            result = subprocess.run([node, str(fixture)], stdin=subprocess.DEVNULL,
                                    capture_output=True, text=True, timeout=40)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn('ADAPTER_OUTCOME_SCENARIOS=PASS', result.stdout)


if os.name != "nt":
    del PersonalDispatcherTests

if __name__ == "__main__":
    unittest.main()
