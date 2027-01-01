#!/usr/bin/env python3
"""Pin and harden both BRC relay advertisement and invocation paths (#371).

An untrusted agent can advertise or send back any tool name. Even when the
honest agent removes dangerous handlers, the relay must independently reject
unapproved operations and read_file(isUrl=true). Tests are sandbox-only.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

from scripts.h15_remote_commander_candidate_audit import (
    AuditError, UPSTREAM_SHA, evaluate,
)

SERVER = Path("packages/relay/src/mcp/server.ts")
INVOKE = Path("packages/relay/src/mcp/invoke.ts")
POLICY = Path("packages/relay/src/mcp/hermes-policy.ts")
SERVER_IMPORT = "import { invokeTool, listUserDevices, type InvokeContext } from './invoke.js';"
SERVER_LIST = (
    "  for (const d of online) for (const t of hub.get(d.deviceId)?.tools ?? []) "
    "if (!merged.has(t.name)) merged.set(t.name, { ...t, "
    "inputSchema: withDeviceId(t.inputSchema) });"
)
INVOKE_MARKER = "  const args = { ...(rawArgs ?? {}) };"
# Fail closed when a device is deleted, transferred, or re-keyed while its
# authenticated WebSocket has not yet closed. The hash is bound on upgrade.
GRANT_MARKER = (
    "  if (store.getDevice(deviceId)?.paused) return { ok: false, status: 423, "
    "message: `Device ${dev.info.name} is paused by its owner.` };"
)
GRANT_PATCH = (
    "  const grant = store.getDevice(deviceId);\n"
    "  if (!grant || grant.user_id !== ctx.userId ||\n"
    "      (dev.socket as typeof dev.socket & { hermesAuthTokenHash?: string }).hermesAuthTokenHash !== grant.token_hash) {\n"
    "    return { ok: false, status: 403, message: 'HERMES_DEVICE_GRANT_REVOKED' };\n"
    "  }\n"
    "  if (grant.paused) return { ok: false, status: 423, "
    "message: `Device ${dev.info.name} is paused by its owner.` };"
)
WINDOWS_ORIGINAL_TERMINAL_GATE = (
    "\n  if (isWindowsPersonalTerminalExcluded(tool, deviceId)) {\n"
    "    return { ok: false, status: 403, message: 'HERMES_WINDOWS_ORIGINAL_TERMINAL_EXCLUDED' };\n"
    "  }"
    "\n  if (((typeof deviceId === 'string' && /^(?:hc4-win-|hc2-lin-)/.test(deviceId)) ||\n"
    "       (typeof hermesRequestedDeviceId === 'string' && /^(?:hc4-win-|hc2-lin-)/.test(hermesRequestedDeviceId))) &&\n"
    "      (hermesRequestedDeviceId !== deviceId || !isPermittedRemoteTool(tool, { ...args, deviceId }))) {\n"
    "    return { ok: false, status: 403, message: 'HERMES_WINDOWS_HOST_PROFILE_DENIED' };\n"
    "  }"
)

# Errors from an agent are untrusted. Persist/return only stable codes, not
# arbitrary remote exception text that might contain a credential.
ERROR_MARKER = "    const message = err instanceof Error ? err.message : String(err);"
AUDIT_SUCCESS_MARKER = "ok: result.isError ? 0 : 1, ms, error: null"
AUDIT_SUCCESS_PATCH = ("ok: result.isError ? 0 : 1, ms, error: result.isError && "
                       "result.content.some(item => item.type === 'text' && "
                       "item.text === 'H454_PERSONAL_OPERATION_RESULT_UNKNOWN_DO_NOT_RETRY') "
                       "? 'RESULT_UNKNOWN_DO_NOT_RETRY' : null")
ERROR_PATCH = (
    ERROR_MARKER + "\n"
    "    const safeCode = message.startsWith('UNKNOWN_TOOL') ? 'UNKNOWN_TOOL' :\n"
    "      message.startsWith('CALL_TIMEOUT') ? 'CALL_TIMEOUT' :\n"
    "      message.startsWith('DEVICE_REPLACED') ? 'DEVICE_REPLACED' :\n"
    "      message.startsWith('DEVICE_DISCONNECTED') ? 'DEVICE_DISCONNECTED' :\n"
    "      message.startsWith('DEVICE_HEARTBEAT_EXPIRED') ? 'DEVICE_HEARTBEAT_EXPIRED' :\n"
    "      message.startsWith('RELAY_SHUTDOWN') ? 'RELAY_SHUTDOWN' :\n"
    "      'REMOTE_TOOL_FAILED';"
)

CATALOG = Path("packages/relay/src/mcp/hermes-tool-catalog.ts")
STATIC_LIST_MARKER = (
    "    const { online, tools } = liveTools(hub, store, ctx.userId);\n"
    "    return { tools: [{ ...LIST_DEVICES_TOOL, description: `${LIST_DEVICES_TOOL.description} ${online} device(s) currently online.` }, ...tools] };"
)
STATIC_LIST_REPLACEMENT = (
    "    const { online } = liveTools(hub, store, ctx.userId);\n"
    "    return { tools: [{ ...LIST_DEVICES_TOOL, description: `${LIST_DEVICES_TOOL.description} ${online} device(s) currently online.` },\n"
    "      ...pinnedToolCatalog().map(t => ({ ...t, inputSchema: withDeviceId(t.inputSchema) }))] };"
)
CATALOG_SOURCE = "/* Static MCP tool advertisement for ChatGPT custom connectors.\n * Import only the reviewed, compiled BRC agent tool SCHEMA module; never\n * import the agent dispatcher or execute agent handlers on the relay.\n * This catalog is independent of agent online state, so an OAuth connection\n * made before pairing can discover the same operations after pairing.\n * Actual calls still require the relay's immutable allowlist, owner/device\n * authorization, an online non-paused agent, and its OS sandbox.\n */\nimport { isPermittedRemoteTool } from './hermes-policy.js';\n\ntype CatalogTool = {\n  name: string;\n  description: string;\n  inputSchema: unknown;\n  annotations?: Record<string, unknown>;\n};\n\nconst compiledAgentSchema = new URL('../../../agent/dist/core/tool-definitions.js', import.meta.url);\nconst schemaModule = await import(compiledAgentSchema.href) as {\n  buildToolDefinitions?: () => CatalogTool[];\n};\nif (typeof schemaModule.buildToolDefinitions !== 'function') {\n  throw Error('HERMES_PINNED_AGENT_SCHEMA_UNAVAILABLE');\n}\nconst definitions = schemaModule.buildToolDefinitions();\nif (!Array.isArray(definitions)) throw Error('HERMES_PINNED_AGENT_SCHEMA_INVALID');\nconst selected = definitions.filter(t => isPermittedRemoteTool(t.name, {}));\nconst names = new Set(selected.map(t => t.name));\nif (names.size !== selected.length ||\n    !['read_file', 'write_file', 'start_process'].every(t => names.has(t))) {\n  throw Error('HERMES_PINNED_TOOL_CATALOG_MISSING_OR_DUPLICATE');\n}\nif (selected.some(t => !t.description || !t.inputSchema ||\n    typeof t.inputSchema !== 'object')) {\n  throw Error('HERMES_PINNED_TOOL_CATALOG_INVALID_SCHEMA');\n}\nconst catalog = selected.sort((a, b) => a.name.localeCompare(b.name));\n\nexport function pinnedToolCatalog(): CatalogTool[] {\n  return catalog;\n}\n"

# The pinned upstream advertises URL reads that the relay always denies, and
# contains model-directed instructions to run processes for all analysis.
# Keep the reviewed schemas while describing only this relay's actual scope.
CATALOG_SOURCE = CATALOG_SOURCE.replace(
    "const catalog = selected.sort((a, b) => a.name.localeCompare(b.name));",
    """const sanitized = selected.map(t => {
  if (t.name === 'read_file') {
    const schema = t.inputSchema as {properties?:Record<string,unknown>};
    const properties = schema.properties;
    const url = properties?.isUrl as Record<string,unknown>|undefined;
    if (!properties || !url || url.type !== 'boolean' || url.default !== false)
      throw Error('HERMES_PINNED_READ_SCHEMA_CHANGED');
    return {...t,
      description:'Read an approved local file. URL reads are disabled. Text uses line-based offset and length; PDF uses page offsets; Excel supports sheet and range; DOCX supports outline or paged XML. On agents with the current binary handler, files detected as generic binary return a base64 JSON page: offset and length are bytes, length is at most 8192, and metadataVersion is a file-metadata fingerprint rather than a content hash. Compare it across pages. Older agents may reject binary reads. Check returned errors and current access.',
      inputSchema:{...schema,properties:{...properties,isUrl:{...url,enum:[false]}}},
      annotations:{...t.annotations,title:'Read local file',readOnlyHint:true,openWorldHint:false}};
  }
  if (t.name === 'start_process')
    return {...t,description:'Start a terminal process on the selected device within its configured permissions and resource limits. Windows personal terminals are unavailable in this release. Inspect the result and exit status; a disconnected or uncertain operation must not be repeated automatically.'};
  if (t.name === 'read_multiple_files') {
    const schema = t.inputSchema as {properties?:Record<string,unknown>};
    const paths = schema.properties?.paths as Record<string,unknown>|undefined;
    if (!paths || paths.type !== 'array') throw Error('HERMES_PINNED_MULTIPLE_READ_SCHEMA_CHANGED');
    return {...t,inputSchema:{...schema,properties:{...schema.properties,paths:{...paths,minItems:1,maxItems:32}}},
      description:t.description + '\\nAt most 32 paths are accepted. When supported by the selected agent, detected generic binary files return bounded base64 JSON pages; other requested file content is retained if a file fails.'};
  }
  if (t.name === 'get_more_search_results') {
    const schema = t.inputSchema as {properties?:Record<string,unknown>};
    const offset = schema.properties?.offset as Record<string,unknown>|undefined;
    const length = schema.properties?.length as Record<string,unknown>|undefined;
    if (!offset || offset.type !== 'number' || !length || length.type !== 'number')
      throw Error('HERMES_PINNED_SEARCH_PAGE_SCHEMA_CHANGED');
    return {...t,inputSchema:{...schema,properties:{...schema.properties,
      offset:{...offset,type:'integer',minimum:Number.MIN_SAFE_INTEGER,maximum:Number.MAX_SAFE_INTEGER},
      length:{...length,type:'integer',minimum:1,maximum:1000}}},
      description:t.description + '\\nOffset must be an integer and length must be 1..1000. A negative offset starts at that many results from the end; length limits the returned page.'};
  }
  if (t.name === 'list_searches')
    return {...t,description:'List retained search sessions on the selected device, including running and completed sessions that have not yet been cleaned up. A listed session is not proof that its process is still running.'};
  if (t.name === 'interact_with_process')
    return {...t,description:'Send input to an existing permitted terminal session and read its response. Windows personal terminals are unavailable in this release. Session availability and permissions depend on the selected device.'};
  if (t.name === 'kill_process') {
    const schema = t.inputSchema as {properties?:Record<string,unknown>};
    if (!schema.properties || !schema.properties.pid) throw Error('HERMES_PINNED_PID_SCHEMA_CHANGED');
    return {...t,inputSchema:{...schema,properties:{...schema.properties,
      snapshotId:{type:'string',pattern:'^[a-f0-9]{32}$'}}},
      description:'Terminate a permitted host process. On personal devices first call list_processes, select a row marked terminate: snapshot and provide its snapshotId; the retained OS handle expires after 30 seconds or the next listing. Use force_terminate for managed terminal sessions.'};
  }
  if (t.name === 'list_processes')
    return {...t,description:'List visible processes. On personal devices, termination is available only for rows with a retained snapshot handle. CPU and memory come from the preceding inventory snapshot and may differ from the captured process.'};
  if (t.name === 'edit_block' || t.name === 'write_file') {
    const marker = t.name === 'edit_block' ? 'EXCEL FILES (.xlsx, .xls, .xlsm)' : 'Excel (.xlsx, .xls, .xlsm)';
    if (!t.description.includes(marker)) throw Error('HERMES_PINNED_EXCEL_DESCRIPTION_CHANGED');
    return {...t,description:t.description.replace(marker, t.name === 'edit_block' ? 'EXCEL FILES (.xlsx)' : 'Excel (.xlsx)') +
      '\\nOn personal devices, write_file and edit_block refuse .xls, .xlsm, .xlsb, .xltm and .xlam; the pinned sandbox handler refuses .xls and .xlsm. Both inspect existing XLSX for common VBA/XLM parts. Other macro representations, external write races and lossless preservation remain unverified. Terminal commands are governed separately.'};
  }
  return t;
});
const catalog = sanitized.sort((a, b) => a.name.localeCompare(b.name));""")

POLICY_SOURCE = """/* Immutable Hermes MCP gateway policy. Do not remotely expose config or
 * history, unreviewed tools, external transfers, or URL reads. This filter
 * is not a replacement for the per-device OS shell/file sandbox.
 */
const ALLOWED = new Set([
  'start_process', 'read_process_output', 'interact_with_process',
  'force_terminate', 'list_sessions', 'list_processes', 'kill_process',
  'read_file', 'read_multiple_files', 'write_file', 'write_pdf',
  'create_directory', 'list_directory', 'move_file', 'get_file_info',
  'edit_block', 'start_search', 'get_more_search_results',
  'stop_search', 'list_searches', 'import_public_project', 'connect_original_vps_project', 'connect_original_windows_project',
]);

export function isWindowsPersonalTerminalExcluded(name: string, deviceId: unknown): boolean {
  return (name === 'start_process' || name === 'interact_with_process') &&
    typeof deviceId === 'string' && /^h454-win-personal-[a-f0-9]{32}$/.test(deviceId);
}

export function isPermittedRemoteTool(name: string, args: Record<string, unknown>): boolean {
  if (!ALLOWED.has(name) || isWindowsPersonalTerminalExcluded(name, args.deviceId)) return false;
  // The host profile is explicit and narrower than the shared catalog.
  // Never accept a client-supplied grant, elevation, alternate cwd or shell.
  if (typeof args.deviceId === 'string' && args.deviceId.startsWith('hc2-lin-')) {
    if (!/^hc2-lin-[0-9a-f]{32}$/.test(args.deviceId)) return false;
    const only = (...keys: string[]) =>
      Object.keys(args).every(k => k === 'deviceId' || keys.includes(k));
    if (name === 'get_file_info' || name === 'read_file')
      return only('path') && args.path === 'hc2-probe.txt';
    if (name === 'start_search')
      return only('path', 'pattern', 'searchType') && args.path === '.' &&
        (args.searchType === 'files' || args.searchType === 'content') &&
        typeof args.pattern === 'string' && args.pattern.length > 0 && args.pattern.length <= 128;
    if (name === 'edit_block')
      return only('file_path', 'old_string', 'new_string', 'expected_replacements') &&
        args.file_path === 'hc2-probe.txt' &&
        (args.expected_replacements === undefined || args.expected_replacements === 1) &&
        typeof args.old_string === 'string' && typeof args.new_string === 'string' &&
        args.old_string.length <= 4096 && args.new_string.length <= 4096;
    return name === 'start_process' && only('command', 'timeout_ms') &&
      args.command === 'hermes-test' && Number.isSafeInteger(args.timeout_ms) &&
      (args.timeout_ms as number) >= 1000 && (args.timeout_ms as number) <= 30000;
  }
  if (typeof args.deviceId === 'string' && args.deviceId.startsWith('hc4-win-')) {
    if (!/^hc4-win-[0-9a-f]{32}$/.test(args.deviceId)) return false;
    const only = (...keys: string[]) =>
      Object.keys(args).every(k => k === 'deviceId' || keys.includes(k));
    if (args.timeout_ms !== undefined &&
        (!Number.isSafeInteger(args.timeout_ms) || (args.timeout_ms as number) < 0 ||
          (args.timeout_ms as number) > 30000)) return false;
    if (name === 'start_process') {
      return only('command', 'shell', 'timeout_ms') &&
        (args.shell === 'cmd' || args.shell === 'powershell') &&
        typeof args.command === 'string' && args.command.length > 0 && args.command.length <= 4096;
    }
    if (!Number.isSafeInteger(args.pid) || (args.pid as number) < 1 ||
        (args.pid as number) > 2147483647) return false;
    if (name === 'interact_with_process')
      return only('input', 'pid', 'timeout_ms') &&
        typeof args.input === 'string' && args.input.length <= 4094;
    return (name === 'read_process_output' && only('pid', 'timeout_ms')) ||
           (name === 'force_terminate' && only('pid'));
  }
  if (name === 'read_file' && args.isUrl === true) return false;
  if (name === 'get_more_search_results' &&
      ((args.offset !== undefined && !Number.isSafeInteger(args.offset)) ||
       (args.length !== undefined && (!Number.isSafeInteger(args.length) ||
         (args.length as number) < 1 || (args.length as number) > 1000)))) return false;
  if ((name === 'import_public_project' || name === 'connect_original_vps_project' || name === 'connect_original_windows_project') &&
      (typeof args.deviceId !== 'string' || !/^h454-win-personal-[a-f0-9]{32}$/.test(args.deviceId))) return false;
  return true;
}
"""


def apply(root: Path, *, sha: str = UPSTREAM_SHA) -> dict[str, object]:
    if sha != UPSTREAM_SHA:
        raise AuditError("unreviewed_upstream_sha")
    evaluate(root, sha=sha)
    locations = (SERVER, INVOKE, POLICY, CATALOG)
    for name in locations:
        path = root / name
        if path.is_symlink() or not path.parent.is_dir():
            raise AuditError("relay_policy_path_unsafe")
    if (root / POLICY).exists() or (root / CATALOG).exists():
        raise AuditError("policy_already_present")
    sp = root / SERVER
    ip = root / INVOKE
    if not sp.is_file() or not ip.is_file() or sp.stat().st_size > 100000 or ip.stat().st_size > 100000:
        raise AuditError("relay_source_invalid")
    server = sp.read_text(encoding="utf-8")
    invoke = ip.read_text(encoding="utf-8")
    if (server.count(SERVER_IMPORT) != 1 or server.count(SERVER_LIST) != 1
        or server.count(STATIC_LIST_MARKER) != 1 or invoke.count(INVOKE_MARKER) != 1
        or invoke.count(GRANT_MARKER) != 1 or invoke.count(ERROR_MARKER) != 1
        or invoke.count(AUDIT_SUCCESS_MARKER) != 1 or invoke.count('error: message });') != 1
        or invoke.count('message: `Relay error: ${message}`') != 1):
        raise AuditError("relay_policy_source_changed")
    if "import { isPermittedRemoteTool }" in server + invoke:
        raise AuditError("relay_policy_already_patched")
    server = server.replace(
        SERVER_IMPORT, SERVER_IMPORT + "\nimport { isPermittedRemoteTool } from './hermes-policy.js';" \
        + "\nimport { pinnedToolCatalog } from './hermes-tool-catalog.js';"
    )
    server = server.replace(
        SERVER_LIST,
        SERVER_LIST.replace(
            "if (!merged.has(t.name))", "if (isPermittedRemoteTool(t.name, {}) && !merged.has(t.name))"
        ),
    )
    server = server.replace(STATIC_LIST_MARKER, STATIC_LIST_REPLACEMENT)
    invoke = invoke.replace(
        "import { createHash } from 'node:crypto';",
        "import { createHash } from 'node:crypto';\nimport { isPermittedRemoteTool } from './hermes-policy.js';"
        "\nimport { isWindowsPersonalTerminalExcluded } from './hermes-policy.js';",
    )
    invoke = invoke.replace(
        INVOKE_MARKER,
        INVOKE_MARKER + "\n  const hermesRequestedDeviceId = args.deviceId;"
        "\n  if (isWindowsPersonalTerminalExcluded(tool, args.deviceId)) {\n"
        "    return { ok: false, status: 403, message: 'HERMES_WINDOWS_ORIGINAL_TERMINAL_EXCLUDED' };\n  }"
        "\n  if (!isPermittedRemoteTool(tool, args)) {\n"
        "    return { ok: false, status: 403, message: 'HERMES_REMOTE_TOOL_DENIED' };\n  }",
    )
    invoke = invoke.replace(GRANT_MARKER, GRANT_PATCH + WINDOWS_ORIGINAL_TERMINAL_GATE, 1)
    invoke = invoke.replace(ERROR_MARKER, ERROR_PATCH, 1)
    invoke = invoke.replace(AUDIT_SUCCESS_MARKER, AUDIT_SUCCESS_PATCH, 1)
    invoke = invoke.replace('error: message });', 'error: safeCode });', 1)
    invoke = invoke.replace('message: `Relay error: ${message}`',
                            'message: `Relay error: ${safeCode}: RESULT_UNKNOWN_DO_NOT_RETRY`', 1)
    if server == sp.read_text(encoding="utf-8") or invoke == ip.read_text(encoding="utf-8"):
        raise AuditError("relay_policy_no_effect")
    # Never accept a source change requiring an unreviewed write.
    (root / POLICY).write_text(POLICY_SOURCE, encoding="utf-8")
    (root / CATALOG).write_text(CATALOG_SOURCE, encoding="utf-8")
    sp.write_text(server, encoding="utf-8")
    ip.write_text(invoke, encoding="utf-8")
    return {
        "status": "GATEWAY_IMMUTABLE_ALLOWLIST_PATCHED",
        "advertisement_policy": "STABLE_PINNED_AGENT_SCHEMAS",
        "tool_discovery_before_device_pairing": "SUPPORTED",
        "invocation_policy": "ALLOWLIST",
        "device_grant_checks": "OWNER_AND_LIVE_SOCKET_TOKEN_HASH",
        "remote_error_diagnostics": "REDACTED_STABLE_CODES",
        "external_url_reads": "DENIED",
        "production_ready": False,
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--source-dir", type=Path, required=True)
    parser.add_argument("--sha", default=UPSTREAM_SHA)
    args = parser.parse_args()
    try:
        output = apply(args.source_dir, sha=args.sha)
    except (AuditError, OSError, ValueError) as exc:
        reason = str(exc) if type(exc) is AuditError else type(exc).__name__
        print(json.dumps({"status": "REJECTED", "reason": reason}), file=sys.stderr)
        return 2
    print(json.dumps(output, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
