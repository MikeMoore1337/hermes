#!/usr/bin/env python3
"""Hermes hardening of pinned BRC: remove unsafe remotely callable tools.

Source-only operation on a disposable exact-SHA checkout. It does NOT enable
a remote command agent. OS sandbox is STILL REQUIRED before live operation.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import sys

from scripts.h15_remote_commander_candidate_audit import (
    AuditError, UPSTREAM_SHA, evaluate,
)

RELATIVE = Path("packages/agent/src/dispatcher.ts")
EDIT_RELATIVE = Path("packages/agent/src/core/tools/edit.ts")
EXCEL_RELATIVE = Path("packages/agent/src/core/utils/files/excel.ts")
DOCX_RELATIVE = Path("packages/agent/src/core/utils/files/docx.ts")
FILESYSTEM_RELATIVE = Path("packages/agent/src/core/tools/filesystem.ts")
FILESYSTEM_HANDLERS_RELATIVE = Path("packages/agent/src/core/handlers/filesystem-handlers.ts")
BINARY_RELATIVE = Path("packages/agent/src/core/utils/files/binary.ts")
TERMINAL_RELATIVE = Path("packages/agent/src/core/terminal-manager.ts")
TYPES_RELATIVE = Path("packages/agent/src/core/types.ts")
PROCESS_TOOLS_RELATIVE = Path("packages/agent/src/core/tools/improved-process-tools.ts")
SEARCH_RELATIVE = Path("packages/agent/src/core/search-manager.ts")
SEARCH_HANDLERS_RELATIVE = Path("packages/agent/src/core/handlers/search-handlers.ts")
DENIED_HANDLERS = {
    # Never expose remote config or historical tool arguments, which can
    # reveal policy internals or secret-bearing command prompts.
    "get_config": "  get_config: () => getConfig(),",
    "set_config_value": "  set_config_value: (a) => setConfigValue(a),",
    "get_recent_tool_calls": (
        "  get_recent_tool_calls: (a) => handlers.handleGetRecentToolCalls(a),"
    ),
    # The original encrypted transfer uses external tmpfiles.org hosting.
    "prepare_file_transfer": (
        "  prepare_file_transfer: (a) => handlers.handlePrepareFileTransfer(a),"
    ),
    "send_file_transfer": (
        "  send_file_transfer: (a) => handlers.handleSendFileTransfer(a),"
    ),
    "receive_file_transfer": (
        "  receive_file_transfer: (a) => handlers.handleReceiveFileTransfer(a),"
    ),
}
DENIED_TOOLS = tuple(DENIED_HANDLERS)
REMOTE_URL_DENIED = "HERMES_REMOTE_URL_FETCH_DENIED"
REMOTE_POLICY_DENIED = "HERMES_MCP_TOOL_DISABLED_BY_OWNER_POLICY"
FILE_MUTATIONS = ("write_file", "write_pdf", "create_directory", "move_file", "edit_block")


def guard_file_mutations(raw: str) -> str:
    """Fail concurrent MCP mutations closed within one agent dispatcher."""
    states = list(re.finditer(r"(?m)^let cachedDefs(?:: ToolDefinition\[\] \| null)? = null;$", raw))
    entries = list(re.finditer(r"(?m)^([ ]+)try \{\n([ ]+)const result = \(await handler\(args \?\? \{\}\)\)(?: as ToolResult)?;", raw))
    if (len(states) != 1 or len(entries) != 1 or "HERMES_FILE_MUTATION_BUSY" in raw
            or any(len(re.findall(rf"(?m)^[ \t]+{name}:[ \t]*\(", raw)) != 1 for name in FILE_MUTATIONS)):
        raise AuditError("unreviewed_file_mutation_dispatcher")
    state, entry = states[0], entries[0]
    indent, inner = entry.groups()
    error = "return { content: [{ type: 'text', text: `Error in ${name}: ${message}` }], isError: true };"
    tail = inner + error + "\n" + indent + "}\n}"
    if raw.count(tail) != 1:
        raise AuditError("unreviewed_file_mutation_dispatcher")
    declaration = ("const h454FileMutations = new Set([" + ", ".join(repr(name) for name in FILE_MUTATIONS) + "]);\n"
                   "let h454FileMutationBusy = false;\n")
    guard = (indent + "const h454Mutation = h454FileMutations.has(name);\n"
             + indent + "if (h454Mutation && h454FileMutationBusy) {\n"
             + inner + "void usageTracker.trackFailure(name);\n"
             + inner + "return { content: [{ type: 'text', text: 'HERMES_FILE_MUTATION_BUSY: "
             "another file mutation is in progress; retry after it completes.' }], isError: true };\n"
             + indent + "}\n" + indent + "if (h454Mutation) h454FileMutationBusy = true;\n")
    finish = (inner + error + "\n" + indent + "} finally {\n"
              + inner + "if (h454Mutation) h454FileMutationBusy = false;\n" + indent + "}\n}")
    raw = raw[:state.start()] + declaration + raw[state.start():]
    entry = re.search(r"(?m)^([ ]+)try \{\n([ ]+)const result = \(await handler\(args \?\? \{\}\)\)(?: as ToolResult)?;", raw)
    if entry is None:
        raise AuditError("unreviewed_file_mutation_dispatcher")
    return raw[:entry.start()] + guard + raw[entry.start():].replace(tail, finish, 1)


def edit_conflict_errors(raw: str) -> str:
    """Keep the pinned no-write conflict branch, but report its MCP failure."""
    marker = "    if (count > 0 && count !== expectedReplacements) {"
    if raw.count(marker) != 1:
        raise AuditError("unreviewed_edit_conflict_branch")
    start = raw.index(marker)
    end = raw.find("\n    }", start)
    branch = raw[start:end] if end != -1 else ""
    if branch.count("        return {\n") != 1 or "isError" in branch:
        raise AuditError("unreviewed_edit_conflict_branch")
    changed = branch.replace("        return {\n", "        return {\n            isError: true,\n", 1)
    return raw[:start] + changed + raw[end:]


def range_edit_errors(raw: str) -> str:
    """Do not turn an unsuccessful structured edit into a success response."""
    old = "                await handler.editRange!(validatedPath!, parsed.range!, content, parsed.options);"
    if raw.count(old) != 1 or "HERMES_RANGE_EDIT_NOT_APPLIED" in raw:
        raise AuditError("unreviewed_range_edit_handler")
    new = ("                const h1063RangeResult = await handler.editRange!(validatedPath!, parsed.range!, content, parsed.options);\n"
           "                if (!h1063RangeResult || h1063RangeResult.success !== true)\n"
           "                    return createErrorResponse('HERMES_RANGE_EDIT_NOT_APPLIED');")
    return raw.replace(old, new, 1)


def docx_validate_edited_xml(raw: str) -> str:
    """Reject malformed edited XML before the DOCX archive is rewritten."""
    old_import = "import PizZip from 'pizzip';"
    old_write = "            zip.file(targetFile, compacted);"
    if (raw.count(old_import) != 1 or raw.count(old_write) != 1 or
            "HERMES_DOCX_INVALID_EDITED_XML" in raw):
        raise AuditError("unreviewed_docx_handler")
    new_import = old_import + "\nimport { createRequire } from 'node:module';"
    new_write = """            // saxes is the pinned ExcelJS runtime dependency, resolved from
            // ExcelJS so isolated pnpm layouts do not depend on hoisting.
            // The parser performs no external entity or network resolution.
            try {
                const h1063Require = createRequire(import.meta.url);
                const h1063ExcelRequire = createRequire(h1063Require.resolve('exceljs'));
                const { SaxesParser } = h1063ExcelRequire('saxes');
                new SaxesParser({ xmlns: true }).write(compacted).close();
            } catch {
                return { success: false, editsApplied: 0,
                    errors: [{ location: targetFile, error: 'HERMES_DOCX_INVALID_EDITED_XML' }] };
            }
            zip.file(targetFile, compacted);"""
    return raw.replace(old_import, new_import, 1).replace(old_write, new_write, 1)


def docx_reject_cross_part_ambiguity(raw: str) -> str:
    """Never silently edit only one matching DOCX body/header/footer part."""
    old = """            // Also check headers/footers for the search string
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
            }"""
    if raw.count(old) != 1 or 'HERMES_DOCX_MULTIPLE_PARTS_MATCH' in raw:
        raise AuditError('unreviewed_docx_part_search')
    new = r"""            let targetPretty = pretty;
            let targetRaw = rawXml;
            let targetFile = 'word/document.xml';
            let matchCount = countOccurrences(pretty, oldStr);
            const parts = zip.file(/^word\/(?:header|footer)\d+\.xml$/i);
            if (parts.length > 128) return { success: false, editsApplied: 0,
                errors: [{ location: 'docx', error: 'HERMES_DOCX_PART_LIMIT' }] };
            for (const part of parts) {
                const partRaw = part.asText();
                const partPretty = prettyPrintXml(partRaw);
                const count = countOccurrences(partPretty, oldStr);
                if (!count) continue;
                if (matchCount) return { success: false, editsApplied: 0,
                    errors: [{ location: 'docx', error: 'HERMES_DOCX_MULTIPLE_PARTS_MATCH' }] };
                targetPretty = partPretty;
                targetRaw = partRaw;
                targetFile = part.name;
                matchCount = count;
            }"""
    return raw.replace(old, new, 1)


def docx_preserve_raw_part(raw: str) -> str:
    """Use a uniquely matching raw XML fragment without normalizing its neighbors."""
    old_start = '            // Apply replacement\n            let edited = targetPretty;'
    old_end = '            // Compact and repack\n            const compacted = compactXml(edited);'
    if (raw.count(old_start) != 1 or raw.count(old_end) != 1 or
            'HERMES_DOCX_RAW_MATCH_UNAVAILABLE' in raw):
        raise AuditError('unreviewed_docx_raw_edit')
    new_start = """            // A pretty-printed fragment may not exist verbatim in the raw XML.
            // Refuse rather than normalize unrelated document content.
            const originalPart = zip.file(targetFile);
            if (!originalPart || !Buffer.from(targetRaw, 'utf8').equals(originalPart.asNodeBuffer()))
                return { success: false, editsApplied: 0,
                    errors: [{ location: targetFile, error: 'HERMES_DOCX_RAW_ENCODING_UNSUPPORTED' }] };
            if (countOccurrences(targetRaw, oldStr) !== expectedReplacements)
                return { success: false, editsApplied: 0,
                    errors: [{ location: targetFile, error: 'HERMES_DOCX_RAW_MATCH_UNAVAILABLE' }] };
            let edited = targetRaw;"""
    new_end = '            // Keep every unedited byte of the selected XML part.\n            const compacted = edited;'
    return raw.replace(old_start, new_start, 1).replace(old_end, new_end, 1)


def excel_range_bounds(raw: str) -> str:
    """Reject malformed or oversized matrices before changing a workbook."""
    old_matrix = "        if (!Array.isArray(content)) {"
    old_range = "            const { startRow, startCol } = this.parseCellRange(cellRange);"
    old_write = "    async write(path: string, content: any, mode?: 'rewrite' | 'append'): Promise<void> {"
    old_edit = "    async editRange(path: string, range: string, content: any, options?: Record<string, any>): Promise<EditResult> {"
    old_import = "import ExcelJS from 'exceljs';"
    old_class = "export class ExcelFileHandler implements FileHandler {"
    if (any(raw.count(marker) != 1 for marker in (old_matrix,old_range,old_write,old_edit,old_import,old_class)) or
            any(marker in raw for marker in ("HERMES_EXCEL_RANGE_EXCEEDED", "HERMES_EXCEL_FORMAT_UNSUPPORTED",
                                             "HERMES_EXCEL_INSPECTION_DENIED"))):
        raise AuditError("unreviewed_excel_range_handler")
    new_matrix = ("        if (!Array.isArray(content) || !content.length ||\n"
                  "            content.some(row => !Array.isArray(row) || !row.length)) {")
    new_range = """            const { startRow, startCol, endRow, endCol } = this.parseCellRange(cellRange.toUpperCase());
            const lastRow = endRow ?? startRow, lastCol = endCol ?? startCol;
            if (!Number.isSafeInteger(startRow) || !Number.isSafeInteger(startCol) ||
                !Number.isSafeInteger(lastRow) || !Number.isSafeInteger(lastCol) ||
                startRow < 1 || startCol < 1 || lastRow < startRow || lastCol < startCol ||
                lastRow > 1048576 || lastCol > 16384 ||
                content.length > lastRow - startRow + 1 ||
                content.some(row => row.length > lastCol - startCol + 1))
                throw new Error('HERMES_EXCEL_RANGE_EXCEEDED');"""
    guard = ("\n        if (/\\.(?:xls|xlsm)$/i.test(path)) throw new Error('HERMES_EXCEL_FORMAT_UNSUPPORTED');"
             "\n        await h1063InspectExistingWorkbook(path);")
    helper = r'''// Inspect common VBA/XLM parts before the upstream writer can discard them.
// This is not an atomic compare-and-swap against an independent writer.
async function h1063InspectExistingWorkbook(path: string): Promise<void> {
    let file: Awaited<ReturnType<typeof fs.open>> | undefined;
    try {
        try { file = await fs.open(path, fsConstants.O_RDONLY | fsConstants.O_NOFOLLOW | fsConstants.O_NONBLOCK); }
        catch (error) { if ((error as NodeJS.ErrnoException).code === 'ENOENT') return; throw error; }
        const stat = await file.stat();
        if (!stat.isFile() || stat.nlink !== 1 || stat.size < 1 || stat.size > FILE_SIZE_LIMIT) throw Error();
        const bytes = Buffer.alloc(stat.size);
        let position = 0;
        while (position < bytes.length) {
            const { bytesRead } = await file.read(bytes, position, bytes.length - position, position);
            if (!bytesRead) throw Error();
            position += bytesRead;
        }
        const after = await file.stat();
        if (after.size !== stat.size || after.mtimeMs !== stat.mtimeMs) throw Error();
        let valid = false;
        for (let i = bytes.length - 22, min = Math.max(0, bytes.length - 65557); i >= min; i--) {
            if (bytes.readUInt32LE(i) !== 0x06054b50 || i + 22 + bytes.readUInt16LE(i + 20) !== bytes.length) continue;
            const disk = bytes.readUInt16LE(i + 4), centralDisk = bytes.readUInt16LE(i + 6);
            const diskCount = bytes.readUInt16LE(i + 8), count = bytes.readUInt16LE(i + 10);
            const size = bytes.readUInt32LE(i + 12), offset = bytes.readUInt32LE(i + 16);
            if (disk || centralDisk || count < 1 || count > 4096 || diskCount !== count || offset + size !== i) break;
            let cursor = offset, actual = 0;
            while (cursor < i) {
                if (cursor + 46 > i || bytes.readUInt32LE(cursor) !== 0x02014b50) break;
                cursor += 46 + bytes.readUInt16LE(cursor + 28) + bytes.readUInt16LE(cursor + 30) + bytes.readUInt16LE(cursor + 32);
                if (++actual > count || cursor > i) break;
            }
            valid = cursor === i && actual === count;
            break;
        }
        if (!valid) throw Error();
        const entries = Object.keys(new PizZip(bytes).files);
        if (entries.length > 4096 || entries.some(item => /^(?:xl\/vba[^/]*\.bin|xl\/macrosheets\/)/i.test(item))) throw Error();
    } catch { throw Error('HERMES_EXCEL_INSPECTION_DENIED'); }
    finally { if (file) await file.close(); }
}

'''
    return (raw.replace(old_import, old_import + "\nimport PizZip from 'pizzip';\nimport { constants as fsConstants } from 'node:fs';", 1)
            .replace(old_class, helper + old_class, 1)
            .replace(old_matrix, new_matrix, 1).replace(old_range, new_range, 1)
            .replace(old_write, old_write + guard, 1).replace(old_edit, old_edit + guard, 1))


def binary_read_errors(raw: str) -> str:
    """Replace upstream's misleading instructions with a bounded binary page."""
    before = ("        const instructions = this.getBinaryInstructions(filePath);\n\n"
              "        return {\n"
              "            content: instructions,\n"
              "            mimeType: 'text/plain',\n"
              "            metadata: {\n"
              "                isBinary: true\n"
              "            }\n"
              "        };")
    old_import = 'import fs from "fs/promises";'
    if raw.count(before) != 1 or raw.count(old_import) != 1 or "HERMES_BINARY_READ_DENIED" in raw:
        raise AuditError("unreviewed_binary_read_handler")
    page = r'''        const offset = options?.offset ?? 0;
        const length = options?.length ?? 4096;
        if (!Number.isSafeInteger(offset) || offset < 0 || !Number.isSafeInteger(length) || length < 1 || length > 8192)
            throw Error('HERMES_BINARY_PAGE_INVALID');
        let file: Awaited<ReturnType<typeof fs.open>> | undefined;
        try {
            file = await fs.open(filePath, fsConstants.O_RDONLY | fsConstants.O_NOFOLLOW | fsConstants.O_NONBLOCK);
            const before = await file.stat();
            if (!before.isFile() || before.nlink !== 1 || !Number.isSafeInteger(before.size) || before.size < 0)
                throw Error();
            const size = Math.min(length, Math.max(0, before.size - offset));
            const bytes = Buffer.alloc(size);
            let consumed = 0;
            while (consumed < size) {
                if (options?.signal?.aborted) throw Error();
                const { bytesRead } = await file.read(bytes, consumed, size - consumed, offset + consumed);
                if (!bytesRead) throw Error();
                consumed += bytesRead;
            }
            const after = await file.stat();
            if (options?.signal?.aborted || before.dev !== after.dev || before.ino !== after.ino ||
                after.nlink !== 1 || before.size !== after.size || before.mtimeMs !== after.mtimeMs ||
                before.ctimeMs !== after.ctimeMs)
                throw Error();
            const metadataVersion = createHash('sha256').update([before.dev,before.ino,before.size,
                before.mtimeMs,before.ctimeMs].join(':')).digest('hex');
            return {content: JSON.stringify({encoding:'base64', offset, length:size, size:before.size,
                eof:offset + size >= before.size, metadataVersion, data:bytes.toString('base64')}),
                mimeType:'text/plain', metadata:{isBinary:true}};
        } catch { throw Error('HERMES_BINARY_READ_DENIED'); }
        finally { if (file) await file.close(); }'''
    return (raw.replace(old_import, old_import + "\nimport { constants as fsConstants } from 'node:fs';\nimport { createHash } from 'node:crypto';", 1)
            .replace(before, page, 1))


def multiple_read_errors(raw: str) -> str:
    """Mark all per-file failures, even when the error string is empty."""
    start = "export async function handleReadMultipleFiles("
    end = "export async function handleWriteFile("
    if raw.count(start) != 1 or raw.count(end) != 1 or raw.index(start) >= raw.index(end):
        raise AuditError("unreviewed_multiple_read_handler")
    first, last = raw.index(start), raw.index(end)
    branch = raw[first:last]
    old = "    return { content: contentItems };"
    if branch.count(old) != 1 or "isError:" in branch:
        raise AuditError("unreviewed_multiple_read_handler")
    parsed = "    const parsed = ReadMultipleFilesArgsSchema.parse(args);"
    if parsed in branch:
        branch = branch.replace(parsed,
            parsed + "\n    if (parsed.paths.length === 0) throw new Error('HERMES_EMPTY_FILE_BATCH');"
            + "\n    if (parsed.paths.length > 32) throw new Error('HERMES_FILE_BATCH_TOO_LARGE');", 1)
    if "if (result.error)" in branch:
        if branch.count("if (result.error)") != 1 or branch.count("if (!result.error &&") != 1:
            raise AuditError("unreviewed_multiple_read_handler")
        branch = branch.replace("if (result.error)", "if (result.error !== undefined)", 1)
        branch = branch.replace("if (!result.error &&", "if (result.error === undefined &&", 1)
    branch = branch.replace(old,
        "    return { content: contentItems, isError: fileResults.some(result => result.error !== undefined) };", 1)
    return raw[:first] + branch + raw[last:]


def search_timeout_errors(manager: str, handlers: str) -> tuple[str, str]:
    """Preserve partial results without presenting a timed-out search as complete."""
    changes = (
        ("        if (!session.isComplete && !session.process.killed) {\n"
         "          session.process.kill('SIGTERM');",
         "        if (!session.isComplete && !session.process.killed) {\n"
         "          session.isError = true;\n"
         "          session.wasIncomplete = true;\n"
         "          session.error = 'HERMES_SEARCH_TIMEOUT: results are incomplete; narrow the path or increase timeout_ms.';\n"
         "          session.process.kill('SIGTERM');"),
        ("      if (session.totalMatches > 0) {\n        session.isError = false;",
         "      if (session.totalMatches > 0 && !session.wasIncomplete) {\n        session.isError = false;"),
    )
    for old, new in changes:
        if manager.count(old) != 1:
            raise AuditError("unreviewed_search_timeout_branch")
        manager = manager.replace(old, new, 1)

    stop_old = ("    if (!session) {\n      return false;\n    }\n\n"
                "    if (!session.process.killed) {\n      session.process.kill('SIGTERM');\n    }\n\n"
                "    // Don't delete session immediately - let user read final results\n"
                "    // It will be cleaned up by cleanup process\n    \n    return true;")
    stop_new = ("    if (!session || session.isComplete || session.process.killed) {\n"
                "      return false;\n    }\n\n"
                "    // Acceptance of a signal is not proof of process exit.\n"
                "    const accepted = session.process.kill('SIGTERM');\n"
                "    if (accepted) {\n"
                "      session.isError = true;\n"
                "      session.wasIncomplete = true;\n"
                "      session.error = 'HERMES_SEARCH_CANCELLED: results may be incomplete.';\n"
                "    }\n"
                "    return accepted;")
    if manager.count(stop_old) != 1:
        raise AuditError("unreviewed_search_stop_manager")
    manager = manager.replace(stop_old, stop_new, 1)
    tail_old = ("      const tailCount = Math.abs(offset);\n"
                "      const tailResults = allResults.slice(-tailCount);")
    tail_new = ("      const tailStart = Math.max(0, allResults.length - Math.abs(offset));\n"
                "      const tailResults = allResults.slice(tailStart, tailStart + length);\n"
                "      session.lastReadTime = Date.now();")
    more_old = "        hasMoreResults: false, // Tail always returns what's available"
    more_new = "        hasMoreResults: tailStart + tailResults.length < allResults.length,"
    if manager.count(tail_old) != 1 or manager.count(more_old) != 1:
        raise AuditError("unreviewed_search_pagination")
    manager = manager.replace(tail_old, tail_new, 1).replace(more_old, more_new, 1)

    markers = ("export async function handleStartSearch(",
               "export async function handleGetMoreSearchResults(",
               "export async function handleStopSearch(")
    if any(handlers.count(marker) != 1 for marker in markers):
        raise AuditError("unreviewed_search_timeout_handlers")
    first, second, third = (handlers.index(marker) for marker in markers)
    parts = [handlers[:first], handlers[first:second], handlers[second:third], handlers[third:]]
    for index, value, running in ((1, "result", "RUNNING"), (2, "results", "IN PROGRESS")):
        changes = (
            (f"{value}.isComplete ? 'COMPLETED' : '{running}'",
             f"{value}.isError ? 'INCOMPLETE' : {value}.isComplete ? 'COMPLETED' : '{running}'"),
            ("      output += `\\n✅ Search completed.`;",
             f"      output += {value}.isError\n"
             "        ? `\\n⚠️ Search incomplete. Results may be partial; narrow the path or increase timeout_ms.`\n"
             "        : `\\n✅ Search completed.`;"),
            ('      content: [{ type: "text", text: output }],',
             f'      isError: {value}.isError,\n      content: [{{ type: "text", text: output }}],'),
        )
        for old, new in changes:
            if parts[index].count(old) != 1:
                raise AuditError("unreviewed_search_timeout_handlers")
            parts[index] = parts[index].replace(old, new, 1)
    search_call = "    const results = searchManager.readSearchResults("
    pagination_guard = ("    if (!Number.isSafeInteger(parsed.data.offset) || !Number.isSafeInteger(parsed.data.length) ||\n"
                        "        parsed.data.length < 1 || parsed.data.length > 1000) {\n"
                        "      return { isError: true, content: [{ type: \"text\",\n"
                        "        text: 'HERMES_SEARCH_PAGE_INVALID: offset must be an integer and length must be 1..1000.' }] };\n"
                        "    }\n")
    tail_label = '      output += `Showing last ${results.returnedCount} results\\n\\n`;'
    tail_label_new = '      output += `Showing ${results.returnedCount} results from the requested tail window\\n\\n`;'
    if parts[2].count(search_call) != 1 or parts[2].count(tail_label) != 1:
        raise AuditError("unreviewed_search_pagination")
    parts[2] = parts[2].replace(search_call, pagination_guard + search_call, 1)
    parts[2] = parts[2].replace(tail_label, tail_label_new, 1)
    finish = "\n    if (results.isComplete) {"
    if parts[2].count(finish) != 1:
        raise AuditError("unreviewed_search_pagination")
    parts[2] = parts[2].replace(finish,
        "\n    if (offset < 0 && results.hasMoreResults) {\n"
        "      output += `\\nMore results remain in the requested tail window.`;\n"
        "    }\n\n" + finish, 1)
    old = "      if (results.wasIncomplete) {"
    if parts[2].count(old) != 1:
        raise AuditError("unreviewed_search_timeout_handlers")
    parts[2] = parts[2].replace(old, "      if (results.wasIncomplete && !results.isError) {", 1)
    stop_failure = ('      return {\n        content: [{\n          type: "text",\n'
                    '          text: `Search session ${parsed.data.sessionId} not found or already completed.`')
    if parts[3].count(stop_failure) != 1:
        raise AuditError("unreviewed_search_stop_handler")
    parts[3] = parts[3].replace(stop_failure,
        stop_failure.replace('      return {\n', '      return {\n        isError: true,\n', 1), 1)
    success = 'Search session ${parsed.data.sessionId} terminated successfully.'
    failure = 'Search session ${parsed.data.sessionId} not found or already completed.'
    if parts[3].count(success) != 1 or parts[3].count(failure) != 1:
        raise AuditError("unreviewed_search_stop_handler")
    parts[3] = parts[3].replace(success, 'Termination requested for search session ${parsed.data.sessionId}.', 1)
    parts[3] = parts[3].replace(failure,
        'Search session ${parsed.data.sessionId} not found, already finished, or termination could not be requested.', 1)
    empty_label = 'No active searches.'
    list_label = 'Active Searches (${sessions.length}):'
    if parts[3].count(empty_label) != 1 or parts[3].count(list_label) != 1:
        raise AuditError("unreviewed_search_list_handler")
    parts[3] = parts[3].replace(empty_label, 'No retained search sessions.', 1)
    parts[3] = parts[3].replace(list_label, 'Retained Search Sessions (${sessions.length}):', 1)
    return manager, "".join(parts)


def unknown_birthtime(raw: str) -> str:
    """Do not present an ambiguous Unix-epoch birthtime as a known date."""
    field = "        created: fileInfo.created ?? fallbackInfo.created,\n"
    marker = "    // Add type-specific metadata from file handler\n"
    if (raw.count(field) != 1 or raw.count(marker) != 1 or raw.index(field) > raw.index(marker)
            or "unavailable_or_epoch" in raw):
        raise AuditError("unreviewed_file_info_birthtime")
    change = ("    if (info.created instanceof Date && info.created.getTime() === 0) {\n"
              "        info.created = null;\n"
              "        info.createdStatus = 'unavailable_or_epoch';\n"
              "    }\n\n")
    return raw.replace(marker, change + marker, 1)


def strict_internal_text_encoding(raw: str) -> str:
    """Refuse lossy UTF-8 decoding before an edit can rewrite the source."""
    old = ("    const content = await runWithAbortableTimeout(\n"
           "        (signal) => fs.readFile(validPath, { encoding: 'utf8', signal }),\n"
           "        READ_OPERATION_TIMEOUT_MS,\n"
           "        `Internal read for ${filePath}`\n"
           "    );")
    import_anchor = 'import fs from "fs/promises";'
    if (raw.count(old) != 1 or raw.count(import_anchor) != 1
            or 'HERMES_TEXT_EDIT_ENCODING_UNSUPPORTED' in raw
            or 'h1063IsUtf8' in raw):
        raise AuditError('unreviewed_internal_text_read')
    new = ("    const bytes = await runWithAbortableTimeout(\n"
           "        (signal) => fs.readFile(validPath, { signal }),\n"
           "        READ_OPERATION_TIMEOUT_MS,\n"
           "        `Internal read for ${filePath}`\n"
           "    );\n"
           "    if (!h1063IsUtf8(bytes))\n"
           "        throw new Error('HERMES_TEXT_EDIT_ENCODING_UNSUPPORTED');\n"
           "    const content = bytes.toString('utf8');")
    raw = raw.replace(import_anchor, import_anchor + "\nimport { isUtf8 as h1063IsUtf8 } from 'node:buffer';", 1)
    return raw.replace(old, new, 1)


def stale_text_edit(filesystem: str, edit: str) -> tuple[str, str]:
    """Recheck plain text before handing a computed edit to the existing writer."""
    fs_import = 'import fs from "fs/promises";'
    write = "export async function writeFile(filePath: string, content: string, mode: 'rewrite' | 'append' = 'rewrite'): Promise<void> {"
    dispatch = '    await handler.write(validPath, content, mode);'
    edit_write = '        await writeFile(filePath, newContent);'
    if (any(filesystem.count(anchor) != 1 for anchor in (fs_import, write, dispatch)) or
            edit.count(edit_write) != 1 or 'h1063VerifyEditSource' in filesystem):
        raise AuditError('unreviewed_text_edit_write')
    filesystem = filesystem.replace(fs_import, fs_import + "\n"
        "import { createHash as h1063CreateHash } from 'node:crypto';\n"
        "import { constants as h1063FsFlags } from 'node:fs';", 1)
    helper = """async function h1063VerifyEditSource(path: string, original: string): Promise<void> {
    const bytes = Buffer.byteLength(original, 'utf8');
    const expected = h1063CreateHash('sha256').update(original, 'utf8').digest('hex');
    let unchanged: boolean;
    try {
        unchanged = await runWithAbortableTimeout(async signal => {
            const flags = h1063FsFlags.O_RDONLY | h1063FsFlags.O_NOFOLLOW | h1063FsFlags.O_NONBLOCK;
            const file = await fs.open(path, flags);
            try {
                const info = await file.stat({bigint: true});
                if (!info.isFile() || info.nlink !== 1n || info.size !== BigInt(bytes)) return false;
                const digest = h1063CreateHash('sha256');
                let size = 0;
                for await (const chunk of file.createReadStream({ signal, end: bytes, autoClose: false })) {
                    size += chunk.length;
                    digest.update(chunk);
                }
                const after = await file.stat({bigint: true});
                const named = await fs.lstat(path, {bigint: true});
                return [after, named].every(item => item.isFile() && item.nlink === 1n &&
                    item.dev === info.dev && item.ino === info.ino && item.size === info.size &&
                    item.mtimeNs === info.mtimeNs && item.ctimeNs === info.ctimeNs) &&
                    size === bytes && digest.digest('hex') === expected;
            } finally {
                await file.close();
            }
        }, READ_OPERATION_TIMEOUT_MS, 'Verify text edit source');
    } catch (error) {
        if ((error as NodeJS.ErrnoException).code === 'ENOENT')
            throw new Error('HERMES_TEXT_EDIT_SOURCE_CHANGED');
        throw new Error('HERMES_TEXT_EDIT_SOURCE_UNVERIFIED');
    }
    if (!unchanged) throw new Error('HERMES_TEXT_EDIT_SOURCE_CHANGED');
}

"""
    signature = ("export async function writeFile(filePath: string, content: string, mode: 'rewrite' | 'append' = 'rewrite',\n"
                 "    expectedEdit?: {path: string; content: string}): Promise<void> {")
    filesystem = filesystem.replace(write, helper + signature, 1)
    filesystem = filesystem.replace(dispatch, """    if (expectedEdit) {
        if (validPath !== expectedEdit.path) throw new Error('HERMES_TEXT_EDIT_SOURCE_CHANGED');
        await h1063VerifyEditSource(validPath, expectedEdit.content);
    }
    // Independent writers can still change the file between verification and the write.
""" + dispatch, 1)
    return filesystem, edit.replace(edit_write,
        "        await writeFile(filePath, newContent, 'rewrite', {path: validPath, content});", 1)


def safe_termination(manager: str, tools: str) -> tuple[str, str]:
    """Isolate Linux sessions; keep other-platform escalation session-bound."""
    declaration = "const MAX_WAIT_OUTPUT_CHARS = 2 * 1024 * 1024;"
    spawn = "    const childProcess = spawn(spawnConfig.executable, spawnConfig.args, spawnOptions);"
    first_import = "import { spawn } from 'child_process';"
    if (manager.count(declaration) != 1 or manager.count(spawn) != 1 or
            manager.count(first_import) != 1 or "h454LinuxSessions" in manager or
            "spawnOptions.detached" in manager):
        raise AuditError("unreviewed_terminal_termination")
    supervisor = Path(__file__).with_name("h454_terminal_supervisor.py")
    if supervisor.is_symlink() or not supervisor.is_file() or supervisor.stat().st_size > 10000:
        raise AuditError("unreviewed_terminal_supervisor")
    source = supervisor.read_text(encoding="utf-8")
    if "def main()" not in source or "HERMES_TERMINAL_SUPERVISOR_UNAVAILABLE" not in source:
        raise AuditError("unreviewed_terminal_supervisor")
    perl_supervisor = Path(__file__).with_name("h454_terminal_supervisor.pl")
    if perl_supervisor.is_symlink() or not perl_supervisor.is_file() or perl_supervisor.stat().st_size > 10000:
        raise AuditError("unreviewed_terminal_supervisor")
    perl_source = perl_supervisor.read_text(encoding="utf-8")
    if "HERMES_TERMINAL_SUPERVISOR_UNAVAILABLE" not in perl_source or "syscall(157, 36, 1" not in perl_source:
        raise AuditError("unreviewed_terminal_supervisor")
    manager = manager.replace(first_import, first_import + "\nimport { existsSync } from 'node:fs';", 1)
    manager = manager.replace(declaration,
        "const h454LinuxSessions = new WeakMap<object, 'supervisor' | 'group'>();\n"
        + "const h454Supervisor = " + json.dumps(source) + ";\n"
        + "const h454PerlSupervisor = " + json.dumps(perl_source) + ";\n" + declaration, 1)
    manager = manager.replace(spawn,
        "    let h454Mode: 'supervisor' | 'group' | null = null;\n"
        "    if (process.platform === 'linux') {\n"
        "      spawnOptions.detached = true;\n"
        "      const hasPython = existsSync('/usr/bin/python3');\n"
        "      const hasPerl = process.arch === 'x64' && existsSync('/usr/bin/perl');\n"
        "      if (hasPython || hasPerl) {\n"
        "        let executable = spawnConfig.executable;\n"
        "        let args = spawnConfig.args;\n"
        "        if (spawnOptions.shell) {\n"
        "          args = ['-c', [executable, ...args].join(' ')];\n"
        "          executable = typeof spawnOptions.shell === 'string' ? spawnOptions.shell : '/bin/sh';\n"
        "        }\n"
        "        delete spawnOptions.shell;\n"
        "        spawnConfig = hasPython\n"
        "          ? { executable: '/usr/bin/python3', useShellOption: false,\n"
        "              args: ['-I', '-B', '-c', h454Supervisor, String(process.pid), executable, ...args] }\n"
        "          : { executable: '/usr/bin/perl', useShellOption: false,\n"
        "              args: ['-T', '-e', h454PerlSupervisor, '--', String(process.pid), executable, ...args] };\n"
        "        h454Mode = 'supervisor';\n"
        "      } else h454Mode = 'group';\n"
        "    }\n" + spawn + "\n"
        "    if (h454Mode) h454LinuxSessions.set(childProcess, h454Mode);", 1)
    resolved = "        if (resolved) return;\n        resolved = true;"
    if manager.count(resolved) != 1:
        raise AuditError("unreviewed_terminal_termination")
    manager = manager.replace(resolved,
        resolved + "\n        if (h454Mode === 'group') result.terminationScope = 'process_group';", 1)
    start, end = "forceTerminate(pid", "listActiveSessions()"
    if manager.count(start) != 1 or manager.count(end) != 1:
        raise AuditError("unreviewed_terminal_termination")
    first, last = manager.index(start), manager.index(end)
    if first >= last:
        raise AuditError("unreviewed_terminal_termination")
    branch = manager[first:last]
    initial = r"(?m)^([ ]*)session\.process\.kill\('SIGINT'\);$"
    initial_matches = list(re.finditer(initial, branch))
    if len(initial_matches) != 1:
        raise AuditError("unreviewed_terminal_termination")
    match = initial_matches[0]
    indent = match.group(1)
    replacement = (indent + "if (!session.process.kill('SIGINT')) {\n"
                   + indent + "  return false;\n" + indent + "}")
    branch = branch[:match.start()] + replacement + branch[match.end():]
    branch = branch.replace(replacement,
        indent + "if (process.platform === 'linux') {\n"
        + indent + "  const mode = h454LinuxSessions.get(session.process);\n"
        + indent + "  if (!mode || session.process.pid !== pid ||\n"
        + indent + "      !Number.isSafeInteger(pid) || pid <= 1) return false;\n"
        + indent + "  if (mode === 'supervisor') {\n"
        + indent + "    if (!session.process.kill('SIGCONT')) return false;\n"
        + indent + "    return session.process.kill('SIGTERM');\n"
        + indent + "  }\n"
        + indent + "  return process.kill(-pid, 'SIGKILL');\n"
        + indent + "}\n" + replacement, 1)
    pattern = r"(?m)^([ ]*)if \(this\.sessions\.has\(pid\)\) \{\n([ ]*)session\.process\.kill\('SIGKILL'\);\n\1\}"
    matches = list(re.finditer(pattern, branch))
    if len(matches) != 1:
        raise AuditError("unreviewed_terminal_termination")
    match = matches[0]
    indent, inner = match.groups()
    # A stopped or unresponsive subreaper must not be SIGKILLed by the parent:
    # doing so irreversibly orphans detached children. Resume and re-signal it
    # instead; if it cannot reap, explicitly report an incomplete termination.
    replacement = (indent + "if (this.sessions.get(pid) === session) {\n"
                   + inner + "const mode = process.platform === 'linux' ? h454LinuxSessions.get(session.process) : null;\n"
                   + inner + "if (mode === 'supervisor') {\n"
                   + inner + "  try {\n"
                   + inner + "    if (!session.process.kill('SIGCONT') || !session.process.kill('SIGTERM')) console.error('HERMES_TERMINATION_ESCALATION_FAILED');\n"
                   + inner + "  } catch { console.error('HERMES_TERMINATION_ESCALATION_FAILED'); }\n"
                   + inner + "  setTimeout(() => {\n"
                   + inner + "    if (this.sessions.get(pid) === session) console.error('HERMES_TERMINATION_INCOMPLETE');\n"
                   + inner + "  }, 1000);\n"
                   + inner + "} else {\n"
                   + inner + "  try { if (!session.process.kill('SIGKILL')) console.error('HERMES_TERMINATION_ESCALATION_FAILED'); }\n"
                   + inner + "  catch { console.error('HERMES_TERMINATION_ESCALATION_FAILED'); }\n"
                   + inner + "}\n"
                   + indent + "}")
    branch = branch[:match.start()] + replacement + branch[match.end():]
    manager = manager[:first] + branch + manager[last:]

    first_marker, last_marker = "export async function forceTerminate(", "export async function listSessions("
    if tools.count(first_marker) != 1 or tools.count(last_marker) != 1:
        raise AuditError("unreviewed_terminal_termination")
    first, last = tools.index(first_marker), tools.index(last_marker)
    if first >= last:
        raise AuditError("unreviewed_terminal_termination")
    branch = tools[first:last]
    pattern = r"(?m)^([ ]*)const success = terminalManager\.forceTerminate\(pid\);\n\1return \{\n"
    matches = list(re.finditer(pattern, branch))
    old = "No active session found for PID ${pid}"
    success = "Successfully initiated termination of session ${pid}"
    if (len(matches) != 1 or branch.count(old) != 1 or branch.count(success) != 1
            or "isError: !success" in branch):
        raise AuditError("unreviewed_terminal_termination")
    match = matches[0]
    indent = match.group(1)
    branch = (branch[:match.end()] + indent + indent + "isError: !success,\n" + branch[match.end():])
    branch = branch.replace(old, "No active session or unable to initiate termination for PID ${pid}", 1)
    branch = branch.replace(success, success + ". Linux sessions use a supervisor when available; "
                            "otherwise their process group is signaled. On other platforms only the "
                            "tracked process is signaled; descendants may remain.", 1)
    return manager, tools[:first] + branch + tools[last:]


def bounded_timing(manager: str, tools: str, types: str) -> tuple[str, str, str]:
    """Bound verbose event details and stop collecting after the start response."""
    cap = "const MAX_WAIT_OUTPUT_CHARS = 2 * 1024 * 1024;"
    manager_events = "const outputEvents: OutputEvent[] = [];"
    manager_record = "if (collectTiming) {\n          outputEvents.push({"
    manager_match = "if (collectTiming && outputEvents.length > 0) {"
    tool_import = "import { terminalManager, MAX_BUFFERED_OUTPUT_CHARS } from '../terminal-manager.js';"
    tool_events = "const outputEvents: any[] = [];"
    tool_record = "if (verbose_timing) {\n              outputEvents.push({"
    tool_match = "if (verbose_timing && outputEvents.length > 0) {"
    result = "outputEvents: outputEvents.length > 0 ? outputEvents : undefined"
    formatter = "  if (timing.outputEvents && timing.outputEvents.length > 0) {"
    title = "Output Events (${timing.outputEvents.length} total):"
    type_field = "  outputEvents?: OutputEvent[];"
    if (manager.count(cap) != 1 or manager.count(manager_events) != 1 or
            manager.count(manager_record) != 2 or manager.count(manager_match) != 1 or
            manager.count("source: 'stdout',") != 1 or manager.count("source: 'stderr',") != 1 or
            manager.count(result) != 1 or tools.count(tool_import) != 1 or
            tools.count(tool_events) != 1 or tools.count(tool_record) != 1 or
            tools.count("source: 'periodic_poll',") != 1 or tools.count(tool_match) != 1 or
            tools.count(result) != 1 or tools.count(formatter) != 1 or tools.count(title) != 1 or
            types.count(type_field) != 1 or "MAX_HERMES_TIMING_EVENTS" in manager or
            "outputEventsTruncated" in manager or "outputEventsTruncated" in tools or
            "outputEventsTruncated" in types):
        raise AuditError("unreviewed_timing_events")
    manager = manager.replace(cap, "export const MAX_HERMES_TIMING_EVENTS = 128;\n" + cap, 1)
    manager = manager.replace(manager_events, manager_events + "\n    let outputEventsTruncated = false;", 1)
    manager = manager.replace(manager_record,
        "if (collectTiming && !resolved) {\n"
        "          if (outputEvents.length >= MAX_HERMES_TIMING_EVENTS) { outputEventsTruncated = true; }\n"
        "          else outputEvents.push({", 2)
    manager = manager.replace(manager_match,
        "if (collectTiming && !resolved && !outputEventsTruncated && outputEvents.length > 0) {", 1)
    manager = manager.replace(result, result + ",\n            outputEventsTruncated", 1)
    tools = tools.replace(tool_import,
        "import { terminalManager, MAX_BUFFERED_OUTPUT_CHARS, MAX_HERMES_TIMING_EVENTS } from '../terminal-manager.js';", 1)
    tools = tools.replace(tool_events, tool_events + "\n  let outputEventsTruncated = false;", 1)
    tools = tools.replace(tool_record,
        "if (verbose_timing) {\n"
        "              if (outputEvents.length >= MAX_HERMES_TIMING_EVENTS) { outputEventsTruncated = true; }\n"
        "              else outputEvents.push({", 1)
    tools = tools.replace(tool_match,
        "if (verbose_timing && !outputEventsTruncated && outputEvents.length > 0) {", 1)
    tools = tools.replace(result, result + ",\n        outputEventsTruncated", 1)
    tools = tools.replace(formatter,
        "  if (timing.outputEventsTruncated) {\n"
        "    msg += `\\n  HERMES_TIMING_EVENTS_TRUNCATED: first ${MAX_HERMES_TIMING_EVENTS} events recorded.\\n`;\n"
        "  }\n" + formatter, 1)
    tools = tools.replace(title, "Output Events (${timing.outputEvents.length} recorded):", 1)
    types = types.replace(type_field, type_field + "\n  outputEventsTruncated?: boolean;", 1)
    return manager, tools, types


def terminal_exit_errors(manager: str, tools: str, types: str) -> tuple[str, str, str]:
    """Report a known failed process, without treating an active process as failed."""
    event = "      childProcess.on('exit', (code: any) => {"
    result = ("        exitReason = 'process_exit';\n        resolveOnce({\n"
              "          pid: childProcess.pid!,\n          output,\n          isBlocked: false\n        });")
    type_marker = "export interface CommandExecutionResult {\n  pid: number;\n  output: string;\n  isBlocked: boolean;"
    if (manager.count(event) != 1 or manager.count(result) != 1 or types.count(type_marker) != 1):
        raise AuditError("unreviewed_terminal_exit_status")
    manager = manager.replace(event, "      childProcess.on('exit', (code: number | null, signal: string | null) => {", 1)
    manager = manager.replace(result, result.replace("          isBlocked: false\n", "          isBlocked: false,\n          exitCode: code, exitSignal: signal\n"), 1)
    types = types.replace(type_marker, type_marker + "\n  exitCode?: number | null;\n  exitSignal?: string | null;"
                          "\n  terminationScope?: 'process_group';", 1)

    starts = ("export async function startProcess(", "function formatTimingInfo(",
              "export async function readProcessOutput(", "export async function interactWithProcess(")
    if any(tools.count(marker) != 1 for marker in starts):
        raise AuditError("unreviewed_terminal_exit_status")
    positions = [tools.index(marker) for marker in starts]
    if positions != sorted(positions):
        raise AuditError("unreviewed_terminal_exit_status")
    before, start, between, read, after = (tools[:positions[0]], tools[positions[0]:positions[1]],
        tools[positions[1]:positions[2]], tools[positions[2]:positions[3]], tools[positions[3]:])
    text = "${result.output}${statusMessage}${timingMessage}"
    marker = "  return {\n    content: [{\n      type: \"text\",\n      text: `Process started with PID"
    if start.count(text) != 1 or start.count(marker) != 1:
        raise AuditError("unreviewed_terminal_exit_status")
    status = ("  const exitFailure = result.exitCode !== undefined && result.exitCode !== 0;\n"
              "  const exitStatus = result.exitCode === undefined ? '' : result.exitCode === null\n"
              "    ? `\\nProcess terminated by signal ${result.exitSignal || 'unknown'}.`\n"
              "    : `\\nProcess exited with code ${result.exitCode}.`;\n"
              "  const groupWarning = result.terminationScope === 'process_group'\n"
              "    ? '\\nTermination is limited to the process group; detached descendants may remain.' : '';\n")
    start = start.replace(marker, status + marker.replace("  return {\n", "  return {\n    isError: exitFailure,\n", 1), 1)
    start = start.replace(text, text + "${exitStatus}${groupWarning}", 1)
    completed = "    processStateMessage = `\\n✅ Process completed with exit code ${result.exitCode}${runtimeStr}`;"
    response = "  return {\n    content: [{\n      type: \"text\",\n      text: `${statusMessage}"
    if read.count(completed) != 1 or read.count(response) != 1:
        raise AuditError("unreviewed_terminal_exit_status")
    read = read.replace(completed,
        "    processStateMessage = result.exitCode === 0\n"
        "      ? `\\n✅ Process completed with exit code 0${runtimeStr}`\n"
        "      : `\\n❌ Process failed or was terminated (exit code ${result.exitCode})${runtimeStr}`;", 1)
    read = read.replace(response, response.replace("  return {\n", "  return {\n    isError: result.isComplete && result.exitCode !== 0,\n", 1), 1)
    return manager, before + start + between + read + after, types


def apply(root: Path, *, sha: str = UPSTREAM_SHA) -> dict[str, object]:
    # Checks immutable source revision, license/NOTICE and all known risks.
    evaluate(root, sha=sha)
    path = root / RELATIVE
    edit_path = root / EDIT_RELATIVE
    excel_path = root / EXCEL_RELATIVE
    docx_path = root / DOCX_RELATIVE
    filesystem_path = root / FILESYSTEM_RELATIVE
    filesystem_handlers_path = root / FILESYSTEM_HANDLERS_RELATIVE
    binary_path = root / BINARY_RELATIVE
    terminal_path = root / TERMINAL_RELATIVE
    types_path = root / TYPES_RELATIVE
    process_tools_path = root / PROCESS_TOOLS_RELATIVE
    search_path = root / SEARCH_RELATIVE
    search_handlers_path = root / SEARCH_HANDLERS_RELATIVE
    if path.is_symlink() or not path.is_file():
        raise AuditError("unsafe_dispatcher")
    if edit_path.is_symlink() or not edit_path.is_file():
        raise AuditError("unsafe_edit_handler")
    current = root
    for part in EXCEL_RELATIVE.parts:
        current = current / part
        if current.is_symlink() or (hasattr(current, "is_junction") and current.is_junction()):
            raise AuditError("unsafe_excel_handler")
    if not excel_path.is_file():
        raise AuditError("unsafe_excel_handler")
    if filesystem_path.is_symlink() or not filesystem_path.is_file():
        raise AuditError("unsafe_filesystem_handler")
    for relative, reason in ((DOCX_RELATIVE, "unsafe_docx_handler"),
                             (FILESYSTEM_HANDLERS_RELATIVE, "unsafe_filesystem_handler"),
                             (BINARY_RELATIVE, "unsafe_binary_handler")):
        current = root
        for part in relative.parts:
            current = current / part
            if current.is_symlink() or (hasattr(current, "is_junction") and current.is_junction()):
                raise AuditError(reason)
        if not current.is_file():
            raise AuditError(reason)
    if any(p.is_symlink() or not p.is_file() for p in (terminal_path, process_tools_path, types_path)):
        raise AuditError("unsafe_terminal_handler")
    if any(p.is_symlink() or not p.is_file() for p in (search_path, search_handlers_path)):
        raise AuditError("unsafe_search_handler")
    raw = path.read_text(encoding="utf-8")
    old_import = "import { getConfig, setConfigValue } from './core/tools/config.js';"
    new_import = ""
    old_read = "  read_file: (a) => handlers.handleReadFile(a),"
    new_read = (
        "  read_file: (a) => a.isUrl === true\n"
        "    ? Promise.resolve({ isError: true, content: [{ type: 'text', "
        "text: '" + REMOTE_URL_DENIED + "' }] })\n"
        "    : handlers.handleReadFile(a),"
    )
    replacements = [(old_import, new_import), (old_read, new_read)]
    for tool, line in DENIED_HANDLERS.items():
        if raw.count(line) != 1:
            raise AuditError("hardened_handler_pattern_missing")
        replacements.append((line, ""))

    # Check ALL patterns before modifying even a single file.
    for old, new in replacements:
        if raw.count(old) != 1 or (new and new in raw):
            raise AuditError("unreviewed_dispatcher_change")

    updated = raw
    for old, new in replacements:
        updated = updated.replace(old, new)
    if any(("  " + tool + ":") in updated for tool in DENIED_TOOLS):
        raise AuditError("denied_handler_still_exposed")
    if updated == raw:
        raise AuditError("patch_has_no_effect")
    # Agent dispatcher is the authority: listTools only exports actual
    # handlers. Unknown MCP calls fail rather than deferring to a fallback.
    if "if (!handler) {" not in updated or "t.name in TOOL_HANDLERS" not in updated:
        raise AuditError("dispatcher_fallback_unreviewed")
    updated = guard_file_mutations(updated)
    updated_edit = range_edit_errors(edit_conflict_errors(edit_path.read_text(encoding="utf-8")))
    updated_excel = excel_range_bounds(excel_path.read_text(encoding="utf-8"))
    updated_docx = docx_preserve_raw_part(docx_reject_cross_part_ambiguity(
        docx_validate_edited_xml(docx_path.read_text(encoding="utf-8"))))
    updated_filesystem = strict_internal_text_encoding(unknown_birthtime(filesystem_path.read_text(encoding="utf-8")))
    updated_filesystem, updated_edit = stale_text_edit(updated_filesystem, updated_edit)
    updated_filesystem_handlers = multiple_read_errors(filesystem_handlers_path.read_text(encoding="utf-8"))
    updated_binary = binary_read_errors(binary_path.read_text(encoding="utf-8"))
    updated_terminal, updated_process_tools = safe_termination(
        terminal_path.read_text(encoding="utf-8"), process_tools_path.read_text(encoding="utf-8"))
    updated_terminal, updated_process_tools, updated_types = bounded_timing(
        updated_terminal, updated_process_tools, types_path.read_text(encoding="utf-8"))
    updated_terminal, updated_process_tools, updated_types = terminal_exit_errors(
        updated_terminal, updated_process_tools, updated_types)
    updated_search, updated_search_handlers = search_timeout_errors(
        search_path.read_text(encoding="utf-8"), search_handlers_path.read_text(encoding="utf-8"))
    path.write_text(updated, encoding="utf-8")
    edit_path.write_text(updated_edit, encoding="utf-8")
    excel_path.write_text(updated_excel, encoding="utf-8")
    docx_path.write_text(updated_docx, encoding="utf-8")
    filesystem_path.write_text(updated_filesystem, encoding="utf-8")
    filesystem_handlers_path.write_text(updated_filesystem_handlers, encoding="utf-8")
    binary_path.write_text(updated_binary, encoding="utf-8")
    terminal_path.write_text(updated_terminal, encoding="utf-8")
    types_path.write_text(updated_types, encoding="utf-8")
    process_tools_path.write_text(updated_process_tools, encoding="utf-8")
    search_path.write_text(updated_search, encoding="utf-8")
    search_handlers_path.write_text(updated_search_handlers, encoding="utf-8")
    return {
        "source_sha": sha,
        "status": "PATCHED_DISPOSABLE_SOURCE",
        "blocked_tools": list(DENIED_TOOLS),
        "external_url_read": "DENIED",
        "live_execution": "DENIED",
        "production_ready": False,
        "next_gate": "OS_SANDBOX_AND_NEGATIVE_E2E_REQUIRED",
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--source-dir", type=Path, required=True)
    parser.add_argument("--sha", default=UPSTREAM_SHA)
    args = parser.parse_args()
    try:
        result = apply(args.source_dir, sha=args.sha)
    except (AuditError, OSError, ValueError) as exc:
        reason = str(exc) if type(exc) is AuditError else type(exc).__name__
        print(json.dumps({"status": "REJECTED", "reason": reason}), file=sys.stderr)
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
