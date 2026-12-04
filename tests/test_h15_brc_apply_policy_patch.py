"""Hermes #371 scoped hardening of immutable, untrusted BRC source."""
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from scripts.h15_brc_apply_policy_patch import (
    apply, DENIED_TOOLS, REMOTE_URL_DENIED,
)
from scripts.h15_remote_commander_candidate_audit import AuditError


ORIGINAL = """import { getConfig, setConfigValue } from './core/tools/config.js';
const TOOL_HANDLERS = {
  get_config: () => getConfig(),
  set_config_value: (a) => setConfigValue(a),
  get_recent_tool_calls: (a) => handlers.handleGetRecentToolCalls(a),
  start_process: (a) => handlers.handleStartProcess(a),
  read_file: (a) => handlers.handleReadFile(a),
  write_file: (a) => handlers.handleWriteFile(a),
  write_pdf: (a) => handlers.handleWritePdf(a),
  create_directory: (a) => handlers.handleCreateDirectory(a),
  move_file: (a) => handlers.handleMoveFile(a),
  edit_block: (a) => handlers.handleEditBlock(a),
  prepare_file_transfer: (a) => handlers.handlePrepareFileTransfer(a),
  send_file_transfer: (a) => handlers.handleSendFileTransfer(a),
  receive_file_transfer: (a) => handlers.handleReceiveFileTransfer(a),
};
let cachedDefs: ToolDefinition[] | null = null;
t.name in TOOL_HANDLERS
export async function callTool(name: string, args: Args): Promise<ToolResult> {
  const handler = TOOL_HANDLERS[name];
  if (!handler) { return error; }
  try {
    const result = (await handler(args ?? {})) as ToolResult;
    return result;
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    return { content: [{ type: 'text', text: `Error in ${name}: ${message}` }], isError: true };
  }
}
"""

EDIT = """async function edit() {
    if (count > 0 && count !== expectedReplacements) {
        return {
            content: [{type: 'text', text: 'Expected occurrences mismatch'}],
        };
    }
        await writeFile(filePath, newContent);
    return writeReplacement();
}
async function rangeEdit() {
                await handler.editRange!(validatedPath!, parsed.range!, content, parsed.options);
}
"""

FILESYSTEM = """import fs from "fs/promises";
export async function writeFile(filePath: string, content: string, mode: 'rewrite' | 'append' = 'rewrite'): Promise<void> {
    await handler.write(validPath, content, mode);
}
    const content = await runWithAbortableTimeout(
        (signal) => fs.readFile(validPath, { encoding: 'utf8', signal }),
        READ_OPERATION_TIMEOUT_MS,
        `Internal read for ${filePath}`
    );
    const info: Record<string, any> = {
        created: fileInfo.created ?? fallbackInfo.created,
    };

    // Add type-specific metadata from file handler
    return info;
"""

FILESYSTEM_HANDLERS = """export async function handleReadMultipleFiles(args) {
    const fileResults = await readMultipleFiles(args.paths);
    const contentItems = [];
    return { content: contentItems };
}
export async function handleWriteFile(args) { return args; }
"""

BINARY = """import fs from "fs/promises";
class BinaryFileHandler {
    async read(filePath: string, options?: ReadOptions): Promise<FileResult> {
        const instructions = this.getBinaryInstructions(filePath);

        return {
            content: instructions,
            mimeType: 'text/plain',
            metadata: {
                isBinary: true
            }
        };
    }
    async write() { throw new Error('unchanged'); }
}
"""

EXCEL = """import ExcelJS from 'exceljs';
const FILE_SIZE_LIMIT = 10 * 1024 * 1024;
export class ExcelFileHandler implements FileHandler {
    async write(path: string, content: any, mode?: 'rewrite' | 'append'): Promise<void> {
    }
    async editRange(path: string, range: string, content: any, options?: Record<string, any>): Promise<EditResult> {
        const cellRange = range;
        if (!Array.isArray(content)) {
            throw new Error('invalid content');
        }
        if (cellRange) {
            const { startRow, startCol } = this.parseCellRange(cellRange);
        }
    }
}
"""

DOCX = """import PizZip from 'pizzip';
async function edit() {
            // Also check headers/footers for the search string
            let targetPretty = pretty;
            let targetFile = 'word/document.xml';
            let matchCount = countOccurrences(pretty, oldStr);

            // If not found in document.xml, search through headers/footers
            if (matchCount === 0) {
                const xmlFiles = ['word/header1.xml', 'word/header2.xml', 'word/header3.xml',
                    'word/footer1.xml', 'word/footer2.xml', 'word/footer3.xml'];
                for (const xmlPath of xmlFiles) {
                    const f = zip.file(xmlPath);
                    if (!f) continue;
                    const partPretty = prettyPrintXml(f.asText());
                    const c = countOccurrences(partPretty, oldStr);
                    if (c > 0) {
                        targetPretty = partPretty;
                        targetFile = xmlPath;
                        matchCount = c;
                        break;
                    }
                }
            }
            // Apply replacement
            let edited = targetPretty;
            // Compact and repack
            const compacted = compactXml(edited);
            zip.file(targetFile, compacted);
}
"""

TERMINAL = """import { spawn } from 'child_process';
const MAX_WAIT_OUTPUT_CHARS = 2 * 1024 * 1024;
class TerminalManager {
  async executeCommand() {
    const childProcess = spawn(spawnConfig.executable, spawnConfig.args, spawnOptions);
    const outputEvents: OutputEvent[] = [];
    let exitReason = 'timeout';
    const resolveOnce = (result: CommandExecutionResult) => {
        if (resolved) return;
        resolved = true;
    };
    result.timingInfo = {
      outputEvents: outputEvents.length > 0 ? outputEvents : undefined
    };
    childProcess.stdout.on('data', (data: any) => {
        if (collectTiming) {
          outputEvents.push({
            source: 'stdout',
          });
        }
        if (collectTiming && outputEvents.length > 0) {
          outputEvents[outputEvents.length - 1].matchedPattern = 'quick_pattern';
        }
    });
    childProcess.stderr.on('data', (data: any) => {
        if (collectTiming) {
          outputEvents.push({
            source: 'stderr',
          });
        }
    });
      childProcess.on('exit', (code: any) => {
        exitReason = 'process_exit';
        resolveOnce({
          pid: childProcess.pid!,
          output,
          isBlocked: false
        });
      });
  }
  forceTerminate(pid: number): boolean {
    const session = this.sessions.get(pid);
    session.process.kill('SIGINT');
    setTimeout(() => {
          if (this.sessions.has(pid)) {
            session.process.kill('SIGKILL');
          }
    }, 1000);
    return true;
  }
  listActiveSessions() { return []; }
}
"""

PROCESS_TOOLS = """import { terminalManager, MAX_BUFFERED_OUTPUT_CHARS } from '../terminal-manager.js';
export async function startProcess() {
  return {
    content: [{
      type: "text",
      text: `Process started with PID ${result.pid} (shell: ${shellUsed})\\nInitial output:\\n${result.output}${statusMessage}${timingMessage}`
    }],
  };
}
function formatTimingInfo(timing: any): string {
  let msg = '';
  if (timing.outputEvents && timing.outputEvents.length > 0) {
    msg += `\\n  Output Events (${timing.outputEvents.length} total):\\n`;
  }
  return msg;
}
export async function readProcessOutput() {
    processStateMessage = `\\n✅ Process completed with exit code ${result.exitCode}${runtimeStr}`;
  return {
    content: [{
      type: "text",
      text: `${statusMessage}\\n\\n${responseText}${processStateMessage}${timingMessage}`
    }],
  };
}
export async function interactWithProcess() {
  const outputEvents: any[] = [];
            if (verbose_timing) {
              outputEvents.push({
                source: 'periodic_poll',
              });
            }
              if (verbose_timing && outputEvents.length > 0) {
                outputEvents[outputEvents.length - 1].matchedPattern = 'periodic_check';
              }
  const timingInfo = {
        outputEvents: outputEvents.length > 0 ? outputEvents : undefined
  };
}
export async function forceTerminate(args: unknown): Promise<ServerResult> {
  const success = terminalManager.forceTerminate(pid);
  return {
    content: [{ text: success ? `Successfully initiated termination of session ${pid}`
      : `No active session found for PID ${pid}` }],
  };
}
export async function listSessions() { return []; }
"""

TYPES = """export interface CommandExecutionResult {
  pid: number;
  output: string;
  isBlocked: boolean;
}
export interface TimingInfo {
  outputEvents?: OutputEvent[];
}
"""

SEARCH_MANAGER = """        if (!session.isComplete && !session.process.killed) {
          session.process.kill('SIGTERM');
        }
      if (session.totalMatches > 0) {
        session.isError = false;
      }
      const tailCount = Math.abs(offset);
      const tailResults = allResults.slice(-tailCount);
        hasMoreResults: false, // Tail always returns what's available
  terminateSearch(sessionId) {
    const session = this.sessions.get(sessionId);
\x20\x20\x20\x20
    if (!session) {
      return false;
    }

    if (!session.process.killed) {
      session.process.kill('SIGTERM');
    }

    // Don't delete session immediately - let user read final results
    // It will be cleaned up by cleanup process
\x20\x20\x20\x20
    return true;
  }
"""
SEARCH_HANDLERS = """export async function handleStartSearch(args) {
    output += `${result.isComplete ? 'COMPLETED' : 'RUNNING'}`;
      output += `\\n✅ Search completed.`;
    return {
      content: [{ type: "text", text: output }],
    };
}
export async function handleGetMoreSearchResults(args) {
    const results = searchManager.readSearchResults(
      parsed.data.sessionId, parsed.data.offset, parsed.data.length);
    output += `${results.isComplete ? 'COMPLETED' : 'IN PROGRESS'}`;
      output += `Showing last ${results.returnedCount} results\\n\\n`;
    if (results.isComplete) {
        showCompleted();
    }
      output += `\\n✅ Search completed.`;
      if (results.wasIncomplete) {
        permissionWarning();
      }
    return {
      content: [{ type: "text", text: output }],
    };
}
export async function handleStopSearch(args) {
  if (success) {
    return { content: [{type: "text", text: `Search session ${parsed.data.sessionId} terminated successfully.`}] };
  } else {
      return {
        content: [{
          type: "text",
          text: `Search session ${parsed.data.sessionId} not found or already completed.`
        }],
      };
  }
}
export async function handleListSearches() {
  if (sessions.length === 0) return {content:[{type:"text",text:"No active searches."}]};
  let output = `Active Searches (${sessions.length}):\\n\\n`;
  return {content:[{type:"text",text:output}]};
}
"""


class BrcHardeningTests(unittest.TestCase):
    def test_offline_bundle_distributes_patched_agent_sources(self):
        workflow = (Path(__file__).resolve().parents[1] /
                    ".github/workflows/h15-remote-commander-candidate.yml").read_text(encoding="utf-8")
        paths = workflow.split('cat > "$bundle/EXPECTED_PATHS.txt" <<\'PATHS\'\n', 1)[1].split('\n          PATHS', 1)[0]
        for path in ("packages/agent/src/core/tools/edit.ts", "packages/agent/src/core/tools/filesystem.ts",
                     "packages/agent/src/core/handlers/filesystem-handlers.ts",
                     "packages/agent/src/core/tools/improved-process-tools.ts", "packages/agent/src/core/terminal-manager.ts",
                     "packages/agent/src/core/types.ts",
                     "packages/agent/src/core/utils/files/binary.ts",
                     "packages/agent/src/core/utils/files/docx.ts",
                     "packages/agent/src/core/utils/files/excel.ts",
                     "packages/agent/src/core/search-manager.ts",
                     "packages/agent/src/core/handlers/search-handlers.ts"):
            self.assertIn(path, [line.strip() for line in paths.splitlines()])

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.dispatcher = self.root / "packages/agent/src/dispatcher.ts"
        self.dispatcher.parent.mkdir(parents=True)
        self.dispatcher.write_text(ORIGINAL, encoding="utf-8")
        self.edit = self.root / "packages/agent/src/core/tools/edit.ts"
        self.edit.parent.mkdir(parents=True)
        self.edit.write_text(EDIT, encoding="utf-8")
        self.filesystem = self.root / "packages/agent/src/core/tools/filesystem.ts"
        self.filesystem.write_text(FILESYSTEM, encoding="utf-8")
        self.filesystem_handlers = self.root / "packages/agent/src/core/handlers/filesystem-handlers.ts"
        self.filesystem_handlers.parent.mkdir(parents=True)
        self.filesystem_handlers.write_text(FILESYSTEM_HANDLERS, encoding="utf-8")
        self.binary = self.root / "packages/agent/src/core/utils/files/binary.ts"
        self.binary.parent.mkdir(parents=True)
        self.binary.write_text(BINARY, encoding="utf-8")
        self.excel = self.binary.parent / "excel.ts"
        self.excel.write_text(EXCEL, encoding="utf-8")
        self.docx = self.binary.parent / "docx.ts"
        self.docx.write_text(DOCX, encoding="utf-8")
        self.terminal = self.root / "packages/agent/src/core/terminal-manager.ts"
        self.terminal.write_text(TERMINAL, encoding="utf-8")
        self.types = self.root / "packages/agent/src/core/types.ts"
        self.types.write_text(TYPES, encoding="utf-8")
        self.process_tools = self.root / "packages/agent/src/core/tools/improved-process-tools.ts"
        self.process_tools.write_text(PROCESS_TOOLS, encoding="utf-8")
        self.search = self.root / "packages/agent/src/core/search-manager.ts"
        self.search.write_text(SEARCH_MANAGER, encoding="utf-8")
        self.search_handlers = self.root / "packages/agent/src/core/handlers/search-handlers.ts"
        self.search_handlers.parent.mkdir(parents=True, exist_ok=True)
        self.search_handlers.write_text(SEARCH_HANDLERS, encoding="utf-8")
        guard = patch("scripts.h15_brc_apply_policy_patch.evaluate", return_value={
            "status": "SOURCE_PIN_VERIFIED"
        })
        guard.start()
        self.addCleanup(guard.stop)

    def test_search_list_labels_retained_sessions_without_calling_them_active(self):
        apply(self.root)
        handler=self.search_handlers.read_text(encoding="utf-8")
        self.assertIn('No retained search sessions.',handler)
        self.assertIn('Retained Search Sessions (${sessions.length}):',handler)
        self.assertNotIn('No active searches.',handler)

    def test_search_tail_page_is_bounded_and_refreshes_last_read(self):
        apply(self.root)
        manager=self.search.read_text(encoding="utf-8")
        handlers=self.search_handlers.read_text(encoding="utf-8")
        self.assertIn('allResults.slice(tailStart, tailStart + length)',manager)
        self.assertIn('session.lastReadTime = Date.now();',manager)
        self.assertIn('tailStart + tailResults.length < allResults.length',manager)
        self.assertIn('HERMES_SEARCH_PAGE_INVALID',handlers)
        self.assertIn('parsed.data.length > 1000',handlers)
        self.assertIn('More results remain in the requested tail window.',handlers)

    def test_missing_or_finished_search_returns_error_without_changing_message(self):
        apply(self.root)
        handler=self.search_handlers.read_text(encoding="utf-8")
        stop=handler[handler.index("export async function handleStopSearch("):]
        self.assertIn('isError: true,\n        content: [{', stop)
        self.assertIn('not found, already finished, or termination could not be requested.', stop)
        self.assertIn('Termination requested for search session', stop)
        manager=self.search.read_text(encoding="utf-8")
        self.assertIn('!session || session.isComplete || session.process.killed',manager)
        self.assertIn("const accepted = session.process.kill('SIGTERM');",manager)
        self.assertIn("HERMES_SEARCH_CANCELLED: results may be incomplete.",manager)
        self.assertIn("return accepted;",manager)

    def test_changed_stop_search_failure_branch_is_not_patched(self):
        self.search_handlers.write_text(SEARCH_HANDLERS.replace('not found or already completed.',
                                                               'unexpected stop response.'), encoding="utf-8")
        paths=(self.dispatcher,self.edit,self.filesystem,self.filesystem_handlers,self.binary,
               self.terminal,self.types,self.process_tools,self.search,self.search_handlers)
        before={p:p.read_bytes() for p in paths}
        with self.assertRaisesRegex(AuditError,"unreviewed_search_stop_handler"):
            apply(self.root)
        self.assertEqual({p:p.read_bytes() for p in paths},before)

    def test_changed_search_inputs_refuse_before_any_source_write(self):
        for target, original in ((self.search, SEARCH_MANAGER), (self.search_handlers, SEARCH_HANDLERS)):
            with self.subTest(path=target.name):
                target.write_text(original.replace("isComplete", "unexpectedState"), encoding="utf-8")
                paths = (self.dispatcher, self.edit, self.filesystem, self.terminal, self.process_tools,
                         self.search, self.search_handlers)
                before = {p: p.read_bytes() for p in paths}
                with self.assertRaisesRegex(AuditError, "unreviewed_search_timeout"):
                    apply(self.root)
                self.assertEqual({p: p.read_bytes() for p in paths}, before)
                target.write_text(original, encoding="utf-8")

    def test_patch_removes_policy_mutation_and_external_file_host(self):
        result = apply(self.root)
        new = self.dispatcher.read_text(encoding="utf-8")
        for name in DENIED_TOOLS:
            self.assertNotIn("  " + name + ":", new)
        self.assertIn("  start_process:", new)
        self.assertIn("  write_file:", new)
        self.assertIn("a.isUrl === true", new)
        self.assertIn(REMOTE_URL_DENIED, new)
        self.assertFalse(result["production_ready"])
        self.assertEqual(result["live_execution"], "DENIED")

    def test_sensitive_config_reads_removed_but_real_file_and_shell_remain(self):
        result = apply(self.root)
        patched = self.dispatcher.read_text(encoding="utf-8")
        self.assertIn("get_config", result["blocked_tools"])
        self.assertIn("get_recent_tool_calls", result["blocked_tools"])
        self.assertNotIn("import { getConfig", patched)
        self.assertNotIn("  get_config:", patched)
        self.assertNotIn("  get_recent_tool_calls:", patched)
        self.assertIn("  start_process:", patched)
        self.assertIn("  write_file:", patched)

    def test_changed_config_read_handler_rejected_atomically(self):
        changed = ORIGINAL.replace(
            "  get_config: () => getConfig(),",
            "  get_config: () => unexpectedConfig(),",
        )
        self.dispatcher.write_text(changed, encoding="utf-8")
        with self.assertRaisesRegex(AuditError, "hardened_handler_pattern_missing"):
            apply(self.root)
        self.assertEqual(self.dispatcher.read_text(encoding="utf-8"), changed)

    def test_second_patching_is_rejected(self):
        apply(self.root)
        with self.assertRaisesRegex(AuditError, "hardened_handler_pattern_missing"):
            apply(self.root)

    def test_upstream_changed_handler_is_rejected_without_writing(self):
        old = ORIGINAL.replace(
            "  send_file_transfer: (a) => handlers.handleSendFileTransfer(a),",
            "  send_file_transfer: (a) => unknownHandler(a),",
        )
        self.dispatcher.write_text(old, encoding="utf-8")
        # This patch intentionally supports only explicit known handler
        # locations; a new handler of the same name still gets removed,
        # whereas an unexpected name must fail.
        old = old.replace(
            "  send_file_transfer: (a) => unknownHandler(a),",
            "  alternate_transfer: (a) => unknownHandler(a),",
        )
        self.dispatcher.write_text(old, encoding="utf-8")
        with self.assertRaisesRegex(AuditError, "hardened_handler_pattern_missing"):
            apply(self.root)
        self.assertEqual(self.dispatcher.read_text(encoding="utf-8"), old)

    def test_symlinked_dispatcher_refused(self):
        self.dispatcher.unlink()
        target = self.root / "src.txt"
        target.write_text(ORIGINAL, encoding="utf-8")
        self.dispatcher.symlink_to(target)
        with self.assertRaisesRegex(AuditError, "unsafe_dispatcher"):
            apply(self.root)

    def test_remote_url_handler_change_denied(self):
        source = ORIGINAL.replace(
            "  read_file: (a) => handlers.handleReadFile(a),",
            "  read_file: (a) => proxyFile(a),",
        )
        self.dispatcher.write_text(source, encoding="utf-8")
        with self.assertRaisesRegex(AuditError, "unreviewed_dispatcher_change"):
            apply(self.root)

    def test_edit_conflict_is_error_and_success_branch_is_preserved(self):
        apply(self.root)
        actual = self.edit.read_text(encoding="utf-8")
        from scripts.h15_brc_apply_policy_patch import range_edit_errors
        expected = range_edit_errors(EDIT.replace("        return {\n", "        return {\n            isError: true,\n"))
        expected = expected.replace('await writeFile(filePath, newContent);',
                                    "await writeFile(filePath, newContent, 'rewrite', {path: validPath, content});")
        self.assertEqual(actual, expected)
        self.assertIn("return writeReplacement();", actual)
        self.assertIn("h1063RangeResult.success !== true", actual)

    def test_changed_range_handler_refuses_before_any_source_write(self):
        changed = EDIT.replace("await handler.editRange!", "await unsafeRange!")
        self.edit.write_text(changed, encoding="utf-8")
        with self.assertRaisesRegex(AuditError, "unreviewed_range_edit_handler"):
            apply(self.root)
        self.assertEqual(self.dispatcher.read_text(encoding="utf-8"), ORIGINAL)
        self.assertEqual(self.edit.read_text(encoding="utf-8"), changed)

    def test_docx_changed_handler_refuses_before_writing_other_files(self):
        changed = DOCX.replace("zip.file(targetFile, compacted)", "zip.file(targetFile, other)")
        self.docx.write_text(changed, encoding="utf-8")
        with self.assertRaisesRegex(AuditError, "unreviewed_docx_handler"):
            apply(self.root)
        self.assertEqual(self.dispatcher.read_text(encoding="utf-8"), ORIGINAL)
        self.assertEqual(self.docx.read_text(encoding="utf-8"), changed)
        changed_parts = DOCX.replace('if (matchCount === 0)', 'if (matchCount < 1)')
        self.docx.write_text(changed_parts, encoding="utf-8")
        with self.assertRaisesRegex(AuditError, "unreviewed_docx_part_search"):
            apply(self.root)
        self.assertEqual(self.dispatcher.read_text(encoding="utf-8"), ORIGINAL)
        self.assertEqual(self.docx.read_text(encoding="utf-8"), changed_parts)
        changed_raw = DOCX.replace('let edited = targetPretty;', 'let edited = changed;')
        self.docx.write_text(changed_raw, encoding="utf-8")
        with self.assertRaisesRegex(AuditError, "unreviewed_docx_raw_edit"):
            apply(self.root)
        self.assertEqual(self.dispatcher.read_text(encoding="utf-8"), ORIGINAL)
        self.assertEqual(self.docx.read_text(encoding="utf-8"), changed_raw)
        self.docx.write_text(DOCX, encoding="utf-8")
        apply(self.root)
        result = self.docx.read_text(encoding="utf-8")
        self.assertLess(result.index('HERMES_DOCX_INVALID_EDITED_XML'), result.index('zip.file(targetFile, compacted)'))
        self.assertIn("h1063ExcelRequire('saxes')", result)
        self.assertIn('HERMES_DOCX_MULTIPLE_PARTS_MATCH', result)
        self.assertIn('HERMES_DOCX_PART_LIMIT', result)
        self.assertIn('HERMES_DOCX_RAW_MATCH_UNAVAILABLE', result)
        self.assertIn('HERMES_DOCX_RAW_ENCODING_UNSUPPORTED', result)
        self.assertIn('let edited = targetRaw;', result)

    def test_excel_range_bounds_are_enforced_and_drift_fails_closed(self):
        changed = EXCEL.replace("this.parseCellRange(cellRange)", "this.parseCellRange(other)")
        self.excel.write_text(changed, encoding="utf-8")
        with self.assertRaisesRegex(AuditError, "unreviewed_excel_range_handler"):
            apply(self.root)
        self.assertEqual(self.dispatcher.read_text(encoding="utf-8"), ORIGINAL)
        self.assertEqual(self.excel.read_text(encoding="utf-8"), changed)
        self.excel.write_text(EXCEL, encoding="utf-8")
        apply(self.root)
        result = self.excel.read_text(encoding="utf-8")
        self.assertIn("HERMES_EXCEL_RANGE_EXCEEDED", result)
        self.assertEqual(result.count("HERMES_EXCEL_FORMAT_UNSUPPORTED"), 2)
        self.assertEqual(result.count("await h1063InspectExistingWorkbook(path)"), 2)
        self.assertIn("HERMES_EXCEL_INSPECTION_DENIED", result)
        self.assertIn("actual > count", result)
        self.assertIn("cellRange.toUpperCase()", result)

    def test_excel_dependency_drift_is_refused_before_writing(self):
        changed = EXCEL.replace("import ExcelJS from 'exceljs';", "import ExcelJS from 'different';")
        self.excel.write_text(changed, encoding="utf-8")
        with self.assertRaisesRegex(AuditError, "unreviewed_excel_range_handler"):
            apply(self.root)
        self.assertEqual(self.dispatcher.read_text(encoding="utf-8"), ORIGINAL)
        self.assertEqual(self.excel.read_text(encoding="utf-8"), changed)

    def test_patch_marks_ambiguous_epoch_without_removing_created_field(self):
        apply(self.root)
        actual = self.filesystem.read_text(encoding="utf-8")
        self.assertIn("info.created instanceof Date && info.created.getTime() === 0", actual)
        self.assertIn("info.created = null;", actual)
        self.assertIn("info.createdStatus = 'unavailable_or_epoch';", actual)
        self.assertIn("return info;", actual)

    def test_binary_read_is_bounded_and_other_methods_are_unchanged(self):
        apply(self.root)
        actual = self.binary.read_text(encoding="utf-8")
        self.assertIn("HERMES_BINARY_PAGE_INVALID", actual)
        self.assertIn("HERMES_BINARY_READ_DENIED", actual)
        self.assertIn("length > 8192", actual)
        self.assertIn("metadataVersion", actual)
        self.assertNotIn("content: instructions", actual)
        self.assertIn("async write() { throw new Error('unchanged'); }", actual)
        handlers = self.filesystem_handlers.read_text(encoding="utf-8")
        self.assertIn("isError: fileResults.some(result => result.error !== undefined)", handlers)
        self.assertIn("content: contentItems", handlers)

    def test_changed_binary_reader_refuses_before_any_source_write(self):
        self.binary.write_text(BINARY.replace("isBinary: true", "isBinary: false"), encoding="utf-8")
        paths = (self.dispatcher, self.edit, self.filesystem, self.binary, self.terminal, self.types,
                 self.process_tools, self.search, self.search_handlers)
        before = {p: p.read_bytes() for p in paths}
        with self.assertRaisesRegex(AuditError, "unreviewed_binary_read_handler"):
            apply(self.root)
        self.assertEqual({p: p.read_bytes() for p in paths}, before)

    def test_internal_text_reader_drift_refuses_before_any_source_write(self):
        self.filesystem.write_text(FILESYSTEM.replace("encoding: 'utf8'", "encoding: 'latin1'"), encoding='utf-8')
        paths = (self.dispatcher, self.edit, self.filesystem, self.binary, self.terminal, self.types,
                 self.process_tools, self.search, self.search_handlers)
        before = {p: p.read_bytes() for p in paths}
        with self.assertRaisesRegex(AuditError, 'unreviewed_internal_text_read'):
            apply(self.root)
        self.assertEqual({p: p.read_bytes() for p in paths}, before)

    def test_internal_text_writer_drift_refuses_before_any_source_write(self):
        self.edit.write_text(EDIT.replace('await writeFile(filePath, newContent);',
                                          'await writeFile(validPath, newContent);'), encoding='utf-8')
        paths = (self.dispatcher, self.edit, self.filesystem, self.binary, self.terminal, self.types,
                 self.process_tools, self.search, self.search_handlers)
        before = {p: p.read_bytes() for p in paths}
        with self.assertRaisesRegex(AuditError, 'unreviewed_text_edit_write'):
            apply(self.root)
        self.assertEqual({p: p.read_bytes() for p in paths}, before)

    def test_changed_multiple_read_handler_refuses_before_any_source_write(self):
        self.filesystem_handlers.write_text(FILESYSTEM_HANDLERS.replace("contentItems };", "other };"), encoding="utf-8")
        paths = (self.dispatcher, self.edit, self.filesystem, self.filesystem_handlers, self.binary,
                 self.terminal, self.types, self.process_tools, self.search, self.search_handlers)
        before = {p: p.read_bytes() for p in paths}
        with self.assertRaisesRegex(AuditError, "unreviewed_multiple_read_handler"):
            apply(self.root)
        self.assertEqual({p: p.read_bytes() for p in paths}, before)

    def test_symlinked_binary_handler_is_refused_without_writing_target(self):
        self.binary.unlink()
        target = self.root / "binary-original.ts"
        target.write_text(BINARY, encoding="utf-8")
        self.binary.symlink_to(target)
        with self.assertRaisesRegex(AuditError, "unsafe_binary_handler"):
            apply(self.root)
        self.assertEqual(target.read_text(encoding="utf-8"), BINARY)
        self.assertEqual(self.dispatcher.read_text(encoding="utf-8"), ORIGINAL)

    def test_unreviewed_mutation_dispatcher_refuses_without_writing(self):
        self.dispatcher.write_text(ORIGINAL.replace("  move_file:", "  unexpected_move:"), encoding="utf-8")
        paths = (self.dispatcher, self.edit, self.filesystem, self.terminal, self.process_tools,
                 self.search, self.search_handlers)
        before = {p: p.read_bytes() for p in paths}
        with self.assertRaisesRegex(AuditError, "unreviewed_file_mutation_dispatcher"):
            apply(self.root)
        self.assertEqual({p: p.read_bytes() for p in paths}, before)

    def test_changed_file_info_refuses_before_any_source_write(self):
        self.filesystem.write_text(FILESYSTEM.replace("fileInfo.created", "unreviewed.created"), encoding="utf-8")
        paths = (self.dispatcher, self.edit, self.filesystem, self.terminal, self.process_tools,
                 self.search, self.search_handlers)
        before = {p: p.read_bytes() for p in paths}
        with self.assertRaisesRegex(AuditError, "unreviewed_file_info_birthtime"):
            apply(self.root)
        self.assertEqual({p: p.read_bytes() for p in paths}, before)

    def test_unreviewed_termination_refuses_without_writing(self):
        for target, original in ((self.terminal, TERMINAL), (self.process_tools, PROCESS_TOOLS)):
            with self.subTest(path=target.name):
                target.write_text(original.replace("forceTerminate", "unexpectedTermination"), encoding="utf-8")
                paths = (self.dispatcher, self.edit, self.filesystem, self.terminal, self.process_tools,
                         self.search, self.search_handlers)
                before = {p: p.read_bytes() for p in paths}
                with self.assertRaisesRegex(AuditError, "unreviewed_terminal_termination"):
                    apply(self.root)
                self.assertEqual({p: p.read_bytes() for p in paths}, before)
                target.write_text(original, encoding="utf-8")

    def test_termination_requires_successful_signal_and_discloses_scope(self):
        apply(self.root)
        terminal = self.terminal.read_text(encoding="utf-8")
        tools = self.process_tools.read_text(encoding="utf-8")
        self.assertIn("if (!session.process.kill('SIGINT'))", terminal)
        self.assertIn("if (!session.process.kill('SIGKILL'))", terminal)
        self.assertIn("spawnOptions.detached = true", terminal)
        self.assertIn("process.arch === 'x64' && existsSync('/usr/bin/perl')", terminal)
        self.assertIn("['-T', '-e', h454PerlSupervisor", terminal)
        self.assertIn("h454LinuxSessions.get(session.process)", terminal)
        self.assertIn("session.process.pid !== pid", terminal)
        self.assertIn("session.process.kill('SIGCONT')", terminal)
        self.assertIn("return session.process.kill('SIGTERM')", terminal)
        self.assertIn("HERMES_TERMINATION_INCOMPLETE", terminal)
        self.assertIn("descendants may remain.", tools)

    def test_unreviewed_spawn_is_refused_before_any_write(self):
        self.terminal.write_text(TERMINAL.replace("spawnConfig.args, spawnOptions", "spawnConfig.args, unknown"), encoding="utf-8")
        paths = (self.dispatcher, self.edit, self.filesystem, self.terminal, self.process_tools,
                 self.search, self.search_handlers)
        before = {p: p.read_bytes() for p in paths}
        with self.assertRaisesRegex(AuditError, "unreviewed_terminal_termination"):
            apply(self.root)
        self.assertEqual({p: p.read_bytes() for p in paths}, before)

    def test_process_exit_failure_is_distinct_from_an_active_session(self):
        apply(self.root)
        manager = self.terminal.read_text(encoding="utf-8")
        tools = self.process_tools.read_text(encoding="utf-8")
        self.assertIn("exitCode: code, exitSignal: signal", manager)
        self.assertIn("result.exitCode !== undefined && result.exitCode !== 0", tools)
        self.assertIn("isError: result.isComplete && result.exitCode !== 0", tools)
        self.assertIn("Process failed or was terminated", tools)
        self.assertIn("detached descendants may remain", tools)

    def test_unreviewed_process_exit_is_refused_before_any_write(self):
        self.terminal.write_text(TERMINAL.replace("childProcess.on('exit'", "childProcess.on('close'"), encoding="utf-8")
        paths = (self.dispatcher, self.edit, self.filesystem, self.terminal, self.process_tools,
                 self.search, self.search_handlers)
        before = {p: p.read_bytes() for p in paths}
        with self.assertRaisesRegex(AuditError, "unreviewed_terminal_exit_status"):
            apply(self.root)
        self.assertEqual({p: p.read_bytes() for p in paths}, before)

    def test_verbose_timing_is_bounded_and_discloses_truncation(self):
        apply(self.root)
        manager = self.terminal.read_text(encoding="utf-8")
        tools = self.process_tools.read_text(encoding="utf-8")
        self.assertEqual(manager.count("collectTiming && !resolved"), 3)
        self.assertIn("MAX_HERMES_TIMING_EVENTS = 128", manager)
        self.assertIn("outputEventsTruncated?: boolean", self.types.read_text(encoding="utf-8"))
        self.assertIn("HERMES_TIMING_EVENTS_TRUNCATED", tools)
        self.assertIn("verbose_timing && !outputEventsTruncated", tools)

    def test_changed_timing_source_refuses_before_any_source_write(self):
        self.terminal.write_text(TERMINAL.replace("source: 'stderr'", "source: 'other'"), encoding="utf-8")
        paths = (self.dispatcher, self.edit, self.filesystem, self.terminal, self.types,
                 self.process_tools, self.search, self.search_handlers)
        before = {p: p.read_bytes() for p in paths}
        with self.assertRaisesRegex(AuditError, "unreviewed_timing_events"):
            apply(self.root)
        self.assertEqual({p: p.read_bytes() for p in paths}, before)

    def test_symlinked_timing_types_refused_before_any_source_write(self):
        self.types.unlink()
        target = self.root / "types-original.ts"
        target.write_text(TYPES, encoding="utf-8")
        self.types.symlink_to(target)
        paths = (self.dispatcher, self.edit, self.filesystem, self.terminal,
                 self.process_tools, self.search, self.search_handlers, target)
        before = {p: p.read_bytes() for p in paths}
        with self.assertRaisesRegex(AuditError, "unsafe_terminal_handler"):
            apply(self.root)
        self.assertEqual({p: p.read_bytes() for p in paths}, before)

    def test_changed_initial_termination_signal_refuses_without_writing(self):
        self.terminal.write_text(TERMINAL.replace("kill('SIGINT')", "kill('SIGTERM')"), encoding="utf-8")
        paths = (self.dispatcher, self.edit, self.filesystem, self.terminal, self.process_tools,
                 self.search, self.search_handlers)
        before = {p: p.read_bytes() for p in paths}
        with self.assertRaisesRegex(AuditError, "unreviewed_terminal_termination"):
            apply(self.root)
        self.assertEqual({p: p.read_bytes() for p in paths}, before)

    def test_changed_edit_branch_refuses_before_any_source_write(self):
        changed = EDIT.replace("count !== expectedReplacements", "count >= expectedReplacements")
        self.edit.write_text(changed, encoding="utf-8")
        with self.assertRaisesRegex(AuditError, "unreviewed_edit_conflict_branch"):
            apply(self.root)
        self.assertEqual(self.dispatcher.read_text(encoding="utf-8"), ORIGINAL)
        self.assertEqual(self.edit.read_text(encoding="utf-8"), changed)

    def test_symlinked_edit_handler_refused_before_dispatcher_write(self):
        self.edit.unlink()
        target = self.root / "edit-original.ts"
        target.write_text(EDIT, encoding="utf-8")
        self.edit.symlink_to(target)
        with self.assertRaisesRegex(AuditError, "unsafe_edit_handler"):
            apply(self.root)
        self.assertEqual(target.read_text(encoding="utf-8"), EDIT)
        self.assertEqual(self.dispatcher.read_text(encoding="utf-8"), ORIGINAL)


    def test_mixed_batch_catches_empty_string_error_and_rejects_empty_list(self):
        from scripts.h15_brc_apply_policy_patch import multiple_read_errors

        source = """export async function handleReadMultipleFiles(args: unknown) {
    const parsed = ReadMultipleFilesArgsSchema.parse(args);
    const fileResults = await readMultipleFiles(parsed.paths);
    const textSummary = fileResults.map(result => {
        if (result.error) { return result.error; }
        return 'ok';
    });
    const contentItems = [];
    for (const result of fileResults) {
        if (!result.error && result.content !== undefined) { contentItems.push(result.content); }
    }
    return { content: contentItems };
}
export async function handleWriteFile(args) {}
"""
        patched = multiple_read_errors(source)
        self.assertIn("if (parsed.paths.length === 0)", patched)
        self.assertIn("if (result.error !== undefined)", patched)
        self.assertIn("if (result.error === undefined &&", patched)
        self.assertIn("fileResults.some(result => result.error !== undefined)", patched)
        self.assertNotIn("Boolean(result.error)", patched)



if __name__ == "__main__":
    unittest.main()
