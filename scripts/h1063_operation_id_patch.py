"""Bind a reserved relay operation ID to its device call in pinned source only."""
from __future__ import annotations

import argparse
from pathlib import Path
import sys

from scripts.h15_remote_commander_candidate_audit import AuditError, UPSTREAM_SHA, evaluate

HUB = Path('packages/relay/src/device-hub.ts')
INVOKE = Path('packages/relay/src/mcp/invoke.ts')
HUB_OPTIONS = 'opts: { client?: { name?: string; version?: string }; timeoutMs?: number } = {}'
INVOKE_OPTIONS = 'opts: { timeoutMs?: number } = {}'
HUB_ID = '    const id = randomUUID();'
HUB_ID_PATCH = """    if (opts.requestId !== undefined && !/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(opts.requestId))
      return Promise.reject(new Error('INVALID_REQUEST_ID'));
    const id = opts.requestId ?? randomUUID();
    if (this.pending.has(id)) return Promise.reject(new Error('DUPLICATE_REQUEST_ID'));"""
INVOKE_CALL = 'timeoutMs: opts.timeoutMs });'
INVOKE_CALL_PATCH = 'timeoutMs: opts.timeoutMs, requestId: opts.requestId });'


def apply(root: Path, *, sha: str = UPSTREAM_SHA) -> None:
    if sha != UPSTREAM_SHA:
        raise AuditError('unreviewed_upstream_sha')
    evaluate(root, sha=sha)
    hub, invoke = root / HUB, root / INVOKE
    if any(p.is_symlink() or p.parent.is_symlink() or not p.is_file() or p.stat().st_size > 120_000
           for p in (hub, invoke)):
        raise AuditError('operation_patch_source_invalid')
    hub_text, invoke_text = hub.read_text(encoding='utf-8'), invoke.read_text(encoding='utf-8')
    if (hub_text.count(HUB_OPTIONS) != 1 or hub_text.count(HUB_ID) != 1 or
        invoke_text.count(INVOKE_OPTIONS) != 1 or invoke_text.count(INVOKE_CALL) != 1 or
        'requestId: opts.requestId' in invoke_text or 'DUPLICATE_REQUEST_ID' in hub_text):
        raise AuditError('operation_patch_marker_drift')
    updated_hub = hub_text.replace(HUB_OPTIONS, HUB_OPTIONS.replace('timeoutMs?: number', 'timeoutMs?: number; requestId?: string'))
    updated_hub = updated_hub.replace(HUB_ID, HUB_ID_PATCH)
    updated_invoke = invoke_text.replace(INVOKE_OPTIONS, 'opts: { timeoutMs?: number; requestId?: string } = {}')
    updated_invoke = updated_invoke.replace(INVOKE_CALL, INVOKE_CALL_PATCH)
    hub.write_text(updated_hub, encoding='utf-8')
    invoke.write_text(updated_invoke, encoding='utf-8')


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument('--source-dir', type=Path, required=True)
    args = parser.parse_args()
    try:
        apply(args.source_dir)
    except (AuditError, OSError, UnicodeError, ValueError):
        print('H1063_OPERATION_ID_PATCH=HOLD', file=sys.stderr)
        return 2
    print('H1063_OPERATION_ID_PATCH=SOURCE_ONLY')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
