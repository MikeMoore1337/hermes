"""Patch an already-hardened pinned BRC relay, in a disposable checkout only (#454)."""
from __future__ import annotations
import argparse
import base64
import gzip
import json
from pathlib import Path
import re
import sys
import zlib
from scripts.h15_remote_commander_candidate_audit import UPSTREAM_SHA, AuditError, evaluate
from scripts.h15_workspace_router import load_registry, RouteDenied

BASE = Path("packages/relay/src/mcp")
IMP = "import { pinnedToolCatalog } from './hermes-tool-catalog.js';"
LIST = "      ...pinnedToolCatalog().map(t => ({ ...t, inputSchema: withDeviceId(t.inputSchema) }))] };"
CALL = "    const out = await invokeTool(hub, store, ctx, name, args as Record<string, unknown> | undefined);"
NEWIMP = "import { RECENT_CALLS_TOOL, recentToolCalls, OBSERVABILITY_TOOLS, usageSnapshot, viewerIdentity, LIST_WORKSPACES_TOOL, RESOLVE_WORKSPACE_TOOL, CONNECT_SANDBOX_TOOL, IMPORT_PUBLIC_TOOL, CONNECT_ORIGINAL_VPS_TOOL, CONNECT_ORIGINAL_WINDOWS_TOOL, listApprovedWorkspaces, resolveApprovedWorkspace, addDiscoveredWorkspaces, addDiscoveredPersonalWorkspaces, discoveredPersonalWorkspaceAction, preferPersonalWorkspace, addPersonalGitObservation, sandboxProjectAction, importPublicProject, connectOriginalVpsProject, connectOriginalWindowsProject, personalWindowsProjectAction } from './hermes-workspaces.js';"
SUPPORT_IMPORT = "import { SUPPORT_TOOLS, supportAction } from './hermes-support.js';"
OPERATION_IMPORT = "import { OPERATION_TOOLS, operationAction, recentOperationMetadata, verifiedAuditOperation, readPersonalConfig, reviewPersonalConfig, updatePersonalConfig } from './hermes-operations.js';"
NEWLIST = ("      ...pinnedToolCatalog().map(t => ({ ...t, inputSchema: withDeviceId(t.inputSchema) })),\n"
           "      RECENT_CALLS_TOOL, ...OBSERVABILITY_TOOLS, ...SUPPORT_TOOLS, ...OPERATION_TOOLS,\n"
           "      LIST_WORKSPACES_TOOL, RESOLVE_WORKSPACE_TOOL, CONNECT_SANDBOX_TOOL, IMPORT_PUBLIC_TOOL, CONNECT_ORIGINAL_VPS_TOOL, CONNECT_ORIGINAL_WINDOWS_TOOL] };")
NEWCALL = """    if (name === 'list_workspaces' || name === 'resolve_workspace' || name === 'connect_sandbox_project' || name === 'import_public_project' || name === 'connect_original_vps_project' || name === 'connect_original_windows_project') {
      // Owner-authenticated relay only; never dispatch these tools to an agent.
      const devices = listUserDevices(hub, store, ctx.userId);
      const readWorkspaceConfig = (deviceId:string) => readPersonalConfig({deviceId}, hub, store, ctx, 'workspace');
      let result: Record<string, unknown> = name === 'list_workspaces'
        ? listApprovedWorkspaces(devices) : name === 'connect_original_windows_project'
          ? await connectOriginalWindowsProject(args, devices, (tool, input) => invokeTool(hub, store, ctx, tool, input))
          : name === 'connect_original_vps_project'
          ? await connectOriginalVpsProject(args, devices, (tool, input) => invokeTool(hub, store, ctx, tool, input))
          : name === 'import_public_project'
          ? await importPublicProject(args, devices, (tool, input) => invokeTool(hub, store, ctx, tool, input))
          : resolveApprovedWorkspace(args, devices);
      if (name === 'list_workspaces') {
        result = await addDiscoveredWorkspaces(result, devices, (tool, input) => invokeTool(hub, store, ctx, tool, input));
        result = await addDiscoveredPersonalWorkspaces(result, devices, (tool, input) => invokeTool(hub, store, ctx, tool, input), readWorkspaceConfig);
      }
      if (name === 'resolve_workspace' && ((result.status === 'resolved' && result.scope === 'sandbox') ||
          (result.status === 'refused' && ['unknown_workspace','owner_device_unavailable'].includes(String(result.reason))))) {
        result = (await preferPersonalWorkspace(args, devices, (tool, input) => invokeTool(hub, store, ctx, tool, input), readWorkspaceConfig)) ?? result;
      }
      if (name === 'resolve_workspace' && result.status === 'refused' && result.reason === 'unknown_workspace') {
        result = await personalWindowsProjectAction(args, devices, (tool, input) => invokeTool(hub, store, ctx, tool, input));
      }
      if (name === 'resolve_workspace' && result.status === 'refused' && result.reason === 'unknown_workspace') {
        result = await discoveredPersonalWorkspaceAction(args, devices, (tool, input) => invokeTool(hub, store, ctx, tool, input), readWorkspaceConfig);
      }
      if (name === 'connect_sandbox_project' || (name === 'resolve_workspace'
          && result.status === 'refused' && result.reason === 'unknown_workspace')) {
        const sandboxArgs = name === 'resolve_workspace' && args && typeof args === 'object' && !Array.isArray(args)
          && Object.keys(args).length === 1 && typeof (args as Record<string, unknown>).project === 'string'
          && ((args as Record<string, unknown>).project as string).endsWith('-sandbox')
          ? {project:((args as Record<string, unknown>).project as string).slice(0,-'-sandbox'.length)} : args;
        result = await sandboxProjectAction(sandboxArgs, devices, (tool, input) => invokeTool(hub, store, ctx, tool, input));
      }
      if (name === 'resolve_workspace' && result.status === 'resolved' && result.scope === 'native-personal') {
        result = await addPersonalGitObservation(result, devices, (tool, input) => invokeTool(hub, store, ctx, tool, input));
      }
      return { content: [{ type: 'text', text: JSON.stringify(result) }],
               isError: result.status === 'refused' || result.status === 'failed' || result.status === 'busy' || result.status === 'unknown' };
    }
    if (name === 'get_recent_tool_calls') {
      let result: Record<string, unknown>;
      try {
        result = recentToolCalls(args ?? {}, store, ctx.userId,
          (deviceId,operationId,tool) => verifiedAuditOperation(store,ctx.userId,deviceId,operationId,tool));
        if (result.status === 'ok') {
          const input = (args ?? {}) as {deviceId?:string;limit?:number};
          try { result.recoverable_operations = recentOperationMetadata(store,ctx.userId,input.deviceId,input.limit ?? 25); }
          catch { result.recoverable_operations = {status:'unavailable',reason:'operation_journal_unavailable'}; }
        }
      }
      catch { result = {status:'refused', reason:'history_unavailable'}; }
      return {content:[{type:'text', text:JSON.stringify(result)}], isError:result.status !== 'ok'};
    }
    if (name === 'get_usage_stats' || name === 'who_am_i') {
      let result: Record<string, unknown>;
      try { result = name === 'who_am_i' ? viewerIdentity(args ?? {}, store, ctx.userId, listUserDevices(hub, store, ctx.userId), hub)
        : usageSnapshot(args ?? {}, store, ctx.userId, listUserDevices(hub, store, ctx.userId), hub); }
      catch { result = {status:'refused', reason:'observability_unavailable'}; }
      return {content:[{type:'text', text:JSON.stringify(result)}], isError:result.status !== 'ok'};
    }
    if (name === 'review_device_call' || SUPPORT_TOOLS.some(tool => tool.name === name)) {
      let result: Record<string, unknown>;
      try {
        if (name === 'review_device_call' && (args as {operation?:unknown}|undefined)?.operation === 'set_config_value') {
          result = await reviewPersonalConfig(args, hub, store, ctx);
        } else {
          result = supportAction(name, args ?? {}, store, ctx.userId,
            name === 'read_remote_support_article' && args && typeof args === 'object' && !Array.isArray(args)
              && typeof (args as Record<string, unknown>).deviceId === 'string'
              ? listUserDevices(hub, store, ctx.userId) : [], hub);
        }
      }
      catch { result = {status:'refused', reason:'support_unavailable'}; }
      return {content:[{type:'text', text:JSON.stringify(result)}], isError:name === 'shutdown' ? result.status !== 'access_disabled' : result.status !== 'ok'};
    }
    if (name === 'get_config') {
      let result: Record<string, unknown>;
      try { result = await readPersonalConfig(args ?? {}, hub, store, ctx); }
      catch { result = {status:'refused', reason:'config_unavailable'}; }
      return {content:[{type:'text', text:JSON.stringify(result)}], isError:result.status !== 'ok'};
    }
    if (name === 'set_config_value') {
      let result: Record<string, unknown>;
      try { result = await updatePersonalConfig(args ?? {}, hub, store, ctx); }
      catch { result = {status:'unknown', reason:'settings_result_unknown_do_not_retry', do_not_retry:true}; }
      return {content:[{type:'text', text:JSON.stringify(result)}], isError:result.status !== 'changed'};
    }
    if (name === 'prepare_remote_tool_call' || name === 'start_remote_tool_call' || name === 'get_tool_result' || name === 'list_remote_tool_calls' || name === 'cancel_remote_tool_call') {
      let result: Record<string, unknown>;
      try { result = operationAction(name, args ?? {}, hub, store, ctx, invokeTool); }
      catch { result = {status:'refused', reason:'operation_store_unavailable_do_not_retry'}; }
      return {content:[{type:'text', text:JSON.stringify(result)}], isError:result.status !== 'ok'};
    }
"""

def apply(root: Path, registry: Path, sha: str = UPSTREAM_SHA) -> dict:
    if sha != UPSTREAM_SHA:
        raise AuditError("upstream_sha_mismatch")
    evaluate(root, sha=sha)
    try:
        cfg = load_registry(registry)
    except RouteDenied as exc:
        raise AuditError("unsafe_workspace_registry") from exc
    if cfg["workspace_root"] != "/workspace/projects":
        raise AuditError("unsafe_workspace_root")
    paths = [BASE / n for n in ("server.ts", "hermes-workspaces.ts",
                                "hermes-policy.ts", "hermes-tool-catalog.ts", "hermes-support.ts", "hermes-operations.ts")]
    if any((root / p).is_symlink() or (root / p).parent.is_symlink() for p in paths):
        raise AuditError("symlink_relay_source")
    sp, mod, pol, cat, support, operations = [root / p for p in paths]
    if (not sp.is_file() or sp.stat().st_size > 100000 or mod.exists()
        or support.exists() or operations.exists() or not pol.is_file() or not cat.is_file()):
        raise AuditError("hardened_relay_missing")
    original = sp.read_text(encoding="utf-8")
    policy = pol.read_text(encoding="utf-8")
    if ("export function isPermittedRemoteTool" not in policy
        or "'list_workspaces'" in policy or "'resolve_workspace'" in policy):
        raise AuditError("remote_invocation_policy_unreviewed")
    if any(original.count(x) != 1 for x in (IMP, LIST, CALL)):
        raise AuditError("gateway_source_marker_drift")
    if "hermes-workspaces.js" in original:
        raise AuditError("already_patched")
    template_file = Path(__file__).resolve().parents[1] / "deploy/h15/hermes-workspaces.template.ts"
    # Keep a fixed bound while accommodating reviewed routing and reporting.
    if template_file.is_symlink() or not template_file.is_file() or template_file.stat().st_size > 64 * 1024:
        raise AuditError("unsafe_workspace_template")
    template = template_file.read_text(encoding="utf-8")
    support_file = Path(__file__).resolve().parents[1] / "deploy/h15/hermes-support.template.ts"
    if support_file.is_symlink() or not support_file.is_file() or support_file.stat().st_size > 18 * 1024:
        raise AuditError("unsafe_support_template")
    support_code = support_file.read_text(encoding="utf-8")
    if any(support_code.count(marker) != 1 for marker in ("export const SUPPORT_TOOLS", "export function supportAction")):
        raise AuditError("support_template_drift")
    support_ids = re.findall(r"\{id:'([a-z][a-z0-9-]{0,63})',\s*title:", support_code)
    if not 1 <= len(support_ids) <= 100 or len(support_ids) != len(set(support_ids)):
        raise AuditError("support_article_catalog_drift")
    operation_file = Path(__file__).resolve().parents[1] / "deploy/h15/hermes-operations.template.ts"
    # Keep a fixed source bound while accommodating versioned configuration.
    if operation_file.is_symlink() or not operation_file.is_file() or operation_file.stat().st_size > 56 * 1024:
        raise AuditError("unsafe_operation_template")
    operation_code = operation_file.read_text(encoding="utf-8")
    if any(operation_code.count(marker) != 1 for marker in ("export const OPERATION_TOOLS", "export function operationAction",
            "export async function readPersonalConfig", "export async function reviewPersonalConfig",
            "export async function updatePersonalConfig")):
        raise AuditError("operation_template_drift")
    if any(template.count(marker) != 1 for marker in ("__HERMES_CATALOG__", "__HERMES_DEVICE_NAME__", "__HERMES_SANDBOX_HELPER__", "__HERMES_PERSONAL_GIT_HELPER__", "__HERMES_WINDOWS_GIT_HELPER__", "__HERMES_SUPPORT_IDS__")):
        raise AuditError("workspace_template_drift")
    helper_file = Path(__file__).resolve().parents[1] / "scripts/h15_sandbox_projects.py"
    if helper_file.is_symlink() or not helper_file.is_file() or helper_file.stat().st_size > 20000:
        raise AuditError("unsafe_sandbox_project_helper")
    helper = base64.b64encode(helper_file.read_bytes()).decode('ascii')
    git_helper_file = Path(__file__).resolve().parents[1] / "scripts/h1063_personal_git_inspect.py"
    if git_helper_file.is_symlink() or not git_helper_file.is_file() or git_helper_file.stat().st_size > 10000:
        raise AuditError("unsafe_personal_git_helper")
    # The Windows terminal broker enforces a 4096-character command limit.
    git_helper = base64.b64encode(zlib.compress(git_helper_file.read_bytes(), 9)).decode('ascii')
    windows_git_file = Path(__file__).resolve().parents[1] / "scripts/h1063_personal_git_windows.ps1"
    if windows_git_file.is_symlink() or not windows_git_file.is_file() or windows_git_file.stat().st_size > 10000:
        raise AuditError("unsafe_windows_git_helper")
    windows_git_helper = base64.b64encode(gzip.compress(windows_git_file.read_bytes(), compresslevel=9, mtime=0)).decode('ascii')
    rows = [{"name": x["name"], "aliases": x["aliases"], "branch": x["branch"],
             "root": cfg["workspace_root"] + "/" + x["name"],
             "origin": "https://github.com/MikeMoore1337/" + x["repository"] + ".git"}
            for x in cfg["workspaces"]]
    code = template.replace("__HERMES_CATALOG__", json.dumps(rows, ensure_ascii=True))
    code = code.replace("__HERMES_DEVICE_NAME__", json.dumps(cfg["device_name"], ensure_ascii=True))
    code = code.replace("__HERMES_SANDBOX_HELPER__", json.dumps(helper))
    code = code.replace("__HERMES_PERSONAL_GIT_HELPER__", json.dumps(git_helper))
    code = code.replace("__HERMES_WINDOWS_GIT_HELPER__", json.dumps(windows_git_helper))
    code = code.replace("__HERMES_SUPPORT_IDS__", json.dumps(support_ids))
    patched = (original.replace(IMP, IMP + "\n" + NEWIMP + "\n" + SUPPORT_IMPORT + "\n" + OPERATION_IMPORT)
               .replace(LIST, NEWLIST).replace(CALL, NEWCALL + CALL))
    if patched == original or patched.count("name === 'resolve_workspace'") != 7:
        raise AuditError("patch_failed")
    mod.write_text(code, encoding="utf-8")
    support.write_text(support_code, encoding="utf-8")
    operations.write_text(operation_code, encoding="utf-8")
    sp.write_text(patched, encoding="utf-8")
    return {"status": "DISPOSABLE_RELAY_PATCHED",
            "tools": ["list_workspaces", "resolve_workspace"],
            "live_deployment": False, "git_verified": False}

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--source-dir", required=True, type=Path)
    ap.add_argument("--registry", default=Path("deploy/h15/workspace-registry.json"), type=Path)
    ap.add_argument("--sha", default=UPSTREAM_SHA)
    a = ap.parse_args()
    try:
        out = apply(a.source_dir, a.registry, a.sha)
    except (AuditError, OSError, UnicodeError, ValueError) as exc:
        print(json.dumps({"status": "REJECTED", "reason": str(exc) if isinstance(exc, AuditError)
                          else type(exc).__name__}), file=sys.stderr)
        return 2
    print(json.dumps(out, sort_keys=True))
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
