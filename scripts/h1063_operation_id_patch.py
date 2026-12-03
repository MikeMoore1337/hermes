"""Bind a reserved relay operation ID to its device call in pinned source only."""
from __future__ import annotations

import argparse
from pathlib import Path
import sys

from scripts.h15_remote_commander_candidate_audit import AuditError, UPSTREAM_SHA, evaluate

HUB = Path('packages/relay/src/device-hub.ts')
INVOKE = Path('packages/relay/src/mcp/invoke.ts')
SQLITE = Path('packages/relay/src/store/sqlite.ts')
APP = Path('packages/relay/src/app.ts')
HUB_OPTIONS = 'opts: { client?: { name?: string; version?: string }; timeoutMs?: number } = {}'
INVOKE_OPTIONS = 'opts: { timeoutMs?: number } = {}'
HUB_ID = '    const id = randomUUID();'
PENDING = '  timer: NodeJS.Timeout;\n  deviceId: string;\n  socket: WebSocket;\n}'
PENDING_PATCH = '  timer: NodeJS.Timeout;\n  deviceId: string;\n  socket: WebSocket;\n  startedAt: number;\n}'
PENDING_SET = 'this.pending.set(id, { resolve, reject, timer, deviceId, socket: dev.socket });'
PENDING_SET_PATCH = 'this.pending.set(id, { resolve, reject, timer, deviceId, socket: dev.socket, startedAt: Date.now() });'
HEARTBEAT = '      if (now - dev.lastSeen > DEFAULTS.pongTimeoutMs) {'
CONNECTED = '  connectedAt: number;\n  lastSeen: number;\n  socket: WebSocket;\n}'
CONNECTED_PATCH = '  connectedAt: number;\n  lastSeen: number;\n  socket: WebSocket;\n  isCurrentGrant?: () => boolean;\n}'
ATTACH = 'attach(socket: WebSocket, ownerId: string, expectedDeviceId?: string): void {'
ATTACH_PATCH = 'attach(socket: WebSocket, ownerId: string, expectedDeviceId?: string, isCurrentGrant?: () => boolean): void {'
SET_DEVICE = 'this.devices.set(deviceId, { info: msg.device, tools: msg.tools, ownerId, connectedAt: Date.now(), lastSeen: Date.now(), socket });'
SET_DEVICE_PATCH = 'this.devices.set(deviceId, { info: msg.device, tools: msg.tools, ownerId, connectedAt: Date.now(), lastSeen: Date.now(), socket, isCurrentGrant });'
HELLO = '        deviceId = msg.device.deviceId;'
HELLO_PATCH = """        try {
          if (isCurrentGrant && !isCurrentGrant()) return socket.close(4401, 'device grant inactive');
        } catch { return socket.close(1011, 'device authorization unavailable'); }
        deviceId = msg.device.deviceId;"""
INCOMING = '      if (!dev || dev.socket !== socket) return;\n      dev.lastSeen = Date.now();'
INCOMING_PATCH = """      if (!dev || dev.socket !== socket) return;
      let grantValid = true;
      try { if (dev.isCurrentGrant && !dev.isCurrentGrant()) grantValid = false; }
      catch { grantValid = false; }
      if (!grantValid) {
        this.rejectPending(deviceId, socket, 'DEVICE_DISCONNECTED');
        this.devices.delete(deviceId);
        socket.terminate();
        return;
      }
      dev.lastSeen = Date.now();"""
APP_ATTACH = '      hub.attach(ws, dev.user_id, dev.device_id);'
APP_ATTACH_PATCH = """      hub.attach(ws, dev.user_id, dev.device_id, () => {
        const current = store.getDevice(dev.device_id);
        return !!current && current.user_id === dev.user_id && current.token_hash === dev.token_hash && !current.paused;
      });"""
HEARTBEAT_PATCH = """      // A personal dispatcher cannot consume application pings while it is
      // synchronously executing. Delay expiry only for a bounded in-flight
      // call on this exact socket, and never beyond the fixed silence ceiling.
      let grantValid = true;
      try { if (dev.isCurrentGrant && !dev.isCurrentGrant()) grantValid = false; }
      catch { grantValid = false; }
      if (!grantValid) {
        this.rejectPending(id, dev.socket, 'DEVICE_DISCONNECTED');
        dev.socket.terminate();
        this.devices.delete(id);
        continue;
      }
      const boundedPending = now >= dev.lastSeen && now - dev.lastSeen <= DEFAULTS.pongTimeoutMs + 125_000 &&
        [...this.pending.values()].some(p => p.deviceId === id && p.socket === dev.socket &&
          now >= p.startedAt && now - p.startedAt <= 125_000);
      if (now - dev.lastSeen > DEFAULTS.pongTimeoutMs && !boundedPending) {"""
HUB_ID_PATCH = """    if (opts.requestId !== undefined && !/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(opts.requestId))
      return Promise.reject(new Error('INVALID_REQUEST_ID'));
    const id = opts.requestId ?? randomUUID();
    if (this.pending.has(id)) return Promise.reject(new Error('DUPLICATE_REQUEST_ID'));"""
INVOKE_CALL = 'client: { name: ctx.clientId }, timeoutMs: opts.timeoutMs });'
INVOKE_CALL_PATCH = ("client: { name: ctx.clientId, version: opts.requestId ? 'hermes-recovery-v1' : undefined }, "
                     'timeoutMs: opts.timeoutMs, requestId: opts.requestId });')
INVOKE_GRANT = '  const grant = store.getDevice(deviceId);'
INVOKE_GRANT_PATCH = INVOKE_GRANT + """
  if ((opts.requestId !== undefined || opts.expectedGrantHash !== undefined) &&
      (typeof opts.requestId !== 'string' || typeof opts.expectedGrantHash !== 'string' ||
       !grant || typeof grant.token_hash !== 'string' || grant.user_id !== ctx.userId || grant.paused ||
       createHash('sha256').update(grant.token_hash).digest('hex') !== opts.expectedGrantHash)) {
    return { ok: false, status: 403, message: 'HERMES_OPERATION_GRANT_CHANGED_BEFORE_DISPATCH' };
  }"""
AUDIT_TYPE = 'export interface AuditRow { id: number;'
AUDIT_SCHEMA = '    this.db.exec(SCHEMA);'
AUDIT_METHOD = """  audit(row: Omit<AuditRow, 'id'>): void {
    this.db.prepare('INSERT INTO audit (ts,user_id,device_id,client,tool,args_hash,ok,ms,error) VALUES (?,?,?,?,?,?,?,?,?)')
      .run(row.ts, row.user_id, row.device_id, row.client, row.tool, row.args_hash, row.ok, row.ms, row.error);
  }"""
AUDIT_METHOD_PATCH = """  audit(row: Omit<AuditRow, 'id'>): void {
    this.db.prepare('INSERT INTO audit (ts,user_id,device_id,client,tool,args_hash,ok,ms,error,operation_id) VALUES (?,?,?,?,?,?,?,?,?,?)')
      .run(row.ts, row.user_id, row.device_id, row.client, row.tool, row.args_hash, row.ok, row.ms, row.error, row.operation_id ?? null);
  }"""
AUDIT_MIGRATION = """    this.db.exec(SCHEMA);
    // Additive and backward-compatible with older INSERTs that name columns.
    // Serialize concurrent starters and fail before serving on malformed schema.
    this.db.exec('BEGIN IMMEDIATE');
    try {
      const columns = this.db.prepare('PRAGMA table_info(audit)').all() as {name:string;type:string;notnull:number;pk:number}[];
      const operation = columns.find(column => column.name === 'operation_id');
      if (!operation) this.db.exec('ALTER TABLE audit ADD COLUMN operation_id TEXT');
      else if (operation.type.toUpperCase() !== 'TEXT' || operation.notnull !== 0 || operation.pk !== 0)
        throw Error('HERMES_AUDIT_OPERATION_COLUMN_INVALID');
      this.db.exec('COMMIT');
    } catch (error) {
      this.db.exec('ROLLBACK');
      throw error;
    }"""


def apply(root: Path, *, sha: str = UPSTREAM_SHA) -> None:
    if sha != UPSTREAM_SHA:
        raise AuditError('unreviewed_upstream_sha')
    evaluate(root, sha=sha)
    hub, invoke, sqlite = root / HUB, root / INVOKE, root / SQLITE
    if any(p.is_symlink() or p.parent.is_symlink() or not p.is_file() or p.stat().st_size > 120_000
           for p in (hub, invoke, sqlite)):
        raise AuditError('operation_patch_source_invalid')
    hub_text, invoke_text = hub.read_text(encoding='utf-8'), invoke.read_text(encoding='utf-8')
    sqlite_text = sqlite.read_text(encoding='utf-8')
    audit_marker = 'device_id: deviceId, client: ctx.clientId, tool, args_hash: argsHash(args), ok:'
    if (any(hub_text.count(marker) != 1 for marker in (HUB_OPTIONS, HUB_ID)) or
        any(invoke_text.count(marker) != 1 for marker in (INVOKE_OPTIONS, INVOKE_CALL, INVOKE_GRANT)) or
        'requestId: opts.requestId' in invoke_text or 'expectedGrantHash' in invoke_text or 'DUPLICATE_REQUEST_ID' in hub_text or
        invoke_text.count(audit_marker) != 2 or
        any(sqlite_text.count(marker) != 1 for marker in (AUDIT_TYPE, AUDIT_SCHEMA, AUDIT_METHOD)) or
        'HERMES_AUDIT_OPERATION_COLUMN_INVALID' in sqlite_text):
        raise AuditError('operation_patch_marker_drift')
    updated_hub = hub_text.replace(HUB_OPTIONS, HUB_OPTIONS.replace('timeoutMs?: number', 'timeoutMs?: number; requestId?: string'))
    updated_hub = updated_hub.replace(HUB_ID, HUB_ID_PATCH)
    updated_invoke = invoke_text.replace(INVOKE_OPTIONS,
        'opts: { timeoutMs?: number; requestId?: string; expectedGrantHash?: string } = {}')
    updated_invoke = updated_invoke.replace(INVOKE_GRANT, INVOKE_GRANT_PATCH, 1)
    updated_invoke = updated_invoke.replace(INVOKE_CALL, INVOKE_CALL_PATCH)
    updated_invoke = updated_invoke.replace(audit_marker,
        "device_id: deviceId, client: ctx.clientId, tool, args_hash: argsHash(args), operation_id: "
        "typeof opts.requestId === 'string' && /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(opts.requestId) "
        "? opts.requestId : null, ok:")
    updated_sqlite = sqlite_text.replace(AUDIT_TYPE, 'export interface AuditRow { operation_id?: string | null; id: number;', 1)
    updated_sqlite = updated_sqlite.replace(AUDIT_SCHEMA, AUDIT_MIGRATION, 1).replace(AUDIT_METHOD, AUDIT_METHOD_PATCH, 1)
    hub.write_text(updated_hub, encoding='utf-8')
    invoke.write_text(updated_invoke, encoding='utf-8')
    sqlite.write_text(updated_sqlite, encoding='utf-8')


def apply_heartbeat(root: Path, *, sha: str = UPSTREAM_SHA) -> None:
    """Apply only after the existing device/socket reconnect hardening."""
    if sha != UPSTREAM_SHA:
        raise AuditError('unreviewed_upstream_sha')
    evaluate(root, sha=sha)
    hub, app = root / HUB, root / APP
    if any(p.is_symlink() or p.parent.is_symlink() or not p.is_file() or p.stat().st_size > 250_000 for p in (hub,app)):
        raise AuditError('operation_patch_source_invalid')
    text = hub.read_text(encoding='utf-8')
    app_text = app.read_text(encoding='utf-8')
    if any(text.count(marker) != 1 for marker in (PENDING, PENDING_SET, HEARTBEAT, CONNECTED, ATTACH, SET_DEVICE, HELLO, INCOMING)):
        raise AuditError('operation_heartbeat_marker_drift')
    if ('DUPLICATE_REQUEST_ID' not in text or 'boundedPending' in text or app_text.count(APP_ATTACH) != 1
        or 'hermesAuthTokenHash' not in app_text):
        raise AuditError('operation_heartbeat_prerequisite_missing')
    text = text.replace(PENDING, PENDING_PATCH).replace(PENDING_SET, PENDING_SET_PATCH).replace(HEARTBEAT, HEARTBEAT_PATCH)
    text = text.replace(CONNECTED, CONNECTED_PATCH).replace(ATTACH, ATTACH_PATCH).replace(SET_DEVICE, SET_DEVICE_PATCH).replace(HELLO, HELLO_PATCH).replace(INCOMING, INCOMING_PATCH)
    hub.write_text(text, encoding='utf-8')
    app.write_text(app_text.replace(APP_ATTACH, APP_ATTACH_PATCH), encoding='utf-8')


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument('--source-dir', type=Path, required=True)
    parser.add_argument('--heartbeat', action='store_true')
    args = parser.parse_args()
    try:
        (apply_heartbeat if args.heartbeat else apply)(args.source_dir)
    except (AuditError, OSError, UnicodeError, ValueError):
        print('H1063_OPERATION_ID_PATCH=HOLD', file=sys.stderr)
        return 2
    print('H1063_OPERATION_ID_PATCH=SOURCE_ONLY')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
