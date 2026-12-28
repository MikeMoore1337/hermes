/* #455: owner-only relay-local sanitized observation. No HTTP, OAuth or host grants.
 * Disabled until an owner places a secure opt-in marker in existing /state.
 * Device presence comes from LIVE DeviceHub, never old SQLite last_seen alone.
 */
import { randomUUID } from 'node:crypto';
import * as fs from 'node:fs';
import type { DeviceHub } from './device-hub.js';
import type { SqliteStore } from './store/sqlite.js';
import { agentVersion, configTarget, observedPersonalSettings, personalProfile,
  recentOperationMetadata } from './mcp/hermes-operations.js';
import { isPermittedRemoteTool } from './mcp/hermes-policy.js';

export const OBSERVER_FILE = '/state/hermes-brc-observation.json';
export const OBSERVER_ENABLE_FILE = '/state/.hermes-brc-observer-enable';
const SANDBOXES = [
  'H15 Windows permanent sandbox',
  'H15 Hermes VPS sandbox',
  'H15 YFC VPS sandbox',
] as const;
const NATIVE_READ_ONLY = [
  { name: 'H15 Windows native read-only', platform: 'win32', id: /^h454-win-01335a1f6e6705b4$/ },
  { name: 'H454 Windows native read-only', platform: 'win32', id: /^h454-win-native-[0-9a-f]{32}$/ },
  { name: 'H454 Hermes VPS native read-only', platform: 'linux', id: /^h454-linux-hermes-[0-9a-f]{32}$/ },
  { name: 'H454 YFC VPS native read-only', platform: 'linux', id: /^h454-linux-yfc-[0-9a-f]{32}$/ },
  { name: 'H454 Windows SCM read-only', platform: 'win32', id: /^h454-win-scm-[0-9a-f]{32}$/ },
] as const;
const MAX_DEVICES = SANDBOXES.length + NATIVE_READ_ONLY.length + 3; // Three personal profiles.
const WORKSPACES = [
  ['hermes', 'main'],
  ['your-fitness-coach', 'master'],
  ['second-brain', 'main'],
  ['ai-development-toolkit', 'main'],
  ['financial-horizon', 'main'],
] as const;
const DEVICE_ID = /^[A-Za-z0-9_-]{8,128}$/;

/** Read the owner-scoped journal and already observed settings without contacting a worker. */
function personalDeviceObservation(id:string, hub:DeviceHub, store:SqliteStore, owner:string, now:number) {
  const profile=personalProfile(id), grant=store.getDevice(id);
  if (!profile || !grant || grant.device_id!==id || grant.user_id!==owner ||
      grant.name!==profile.name || grant.platform!==profile.platform || ![0,1].includes(grant.paused)) return null;
  const target=configTarget(id,hub,store,owner);
  const seen=target?.dev.lastSeen ?? grant.last_seen ?? 0;
  const age=Math.min(86400,Math.max(0,Math.floor((now-seen)/1000)));
  const status=grant.paused ? 'paused' : !target ? 'offline' : age>300 ? 'stale' : 'online';
  let operations=null;
  try {
    const journal=grant.paused ? null : recentOperationMetadata(store,owner,id,10);
    if (journal?.status==='ok' && Array.isArray(journal.operations)) {
      operations=journal.operations.filter(row => Number.isSafeInteger(row.updated_at_ms) &&
        row.updated_at_ms<=now && now-row.updated_at_ms<=86_400_000 &&
        ['waiting','running','success','error','unknown','cancelled','not_started'].includes(row.state) &&
        (row.tool===null || (typeof row.tool==='string' && /^[a-z][a-z0-9_]{0,63}$/.test(row.tool) &&
          isPermittedRemoteTool(row.tool,{deviceId:id}))))
        .map(row=>({tool:row.tool,state:row.state,updated_at_ms:row.updated_at_ms}));
    }
  } catch { /* The journal is independently unavailable. */ }
  return {name:profile.name,status,last_seen_age_seconds:age,
    agent_version:status==='online' ? agentVersion(target?.dev.info.agentVersion) : null,
    ...observedPersonalSettings(id,hub,store,owner,now),operations};
}

function strictParent(directory: string): void {
  const info = fs.lstatSync(directory);
  if (!info.isDirectory() || info.isSymbolicLink() ||
      info.uid !== process.getuid?.() || (info.mode & 0o022) !== 0) {
    throw Error('observer_parent_untrusted');
  }
}
export function observerEnabled(file = OBSERVER_ENABLE_FILE): boolean {
  try {
    if (file !== OBSERVER_ENABLE_FILE) return false;
    strictParent('/state');
    const info = fs.lstatSync(file);
    return info.isFile() && !info.isSymbolicLink() &&
      info.uid === process.getuid?.() && (info.mode & 0o077) === 0 &&
      info.size === 8 && fs.readFileSync(file, 'utf8') === 'enabled\n';
  } catch {
    return false;
  }
}

/** Pure, bounded projection: never include raw owner ID, device ID or token. */
export function sanitizedLiveObservation(
  hub: DeviceHub, store: SqliteStore, userId: string, now = Date.now(),
) {
  if (!Number.isSafeInteger(now) || now < 1_600_000_000_000) throw Error('invalid_clock');
  const rows = store.listDevices(userId);
  if (!rows.length || rows.length > MAX_DEVICES) throw Error('unexpected_devices');
  const live = new Map(hub.list(userId).map(d => [d.deviceId, d]));
  const names = new Set<string>();
  const ids = new Set<string>();
  const byName = new Map<string, typeof rows[number]>();
  const personalDevices:NonNullable<ReturnType<typeof personalDeviceObservation>>[] = [];
  const nativeDevices: {name:string,status:string,last_seen_age_seconds:number,configured_access:'read_only'}[] = [];
  for (const row of rows) {
    if (!DEVICE_ID.test(row.device_id) || names.has(row.name) || ids.has(row.device_id) ||
        row.user_id !== userId || (row.paused !== 0 && row.paused !== 1)) {
      throw Error('invalid_device_identity');
    }
    if (personalProfile(row.device_id)) {
      const observed=personalDeviceObservation(row.device_id,hub,store,userId,now);
      if (!observed || observed.name!==row.name) throw Error('invalid_personal_identity');
      personalDevices.push(observed);
    } else {
      const readOnly = NATIVE_READ_ONLY.find(profile => profile.name === row.name || profile.id.test(row.device_id));
      if (readOnly) {
        // These paired read-only devices must never enter the observed sandbox or personal projections.
        if (row.name !== readOnly.name || row.platform !== readOnly.platform || !readOnly.id.test(row.device_id))
          throw Error('invalid_native_identity');
        const connected=live.get(row.device_id);
        if (connected && (connected.name!==readOnly.name || connected.platform!==readOnly.platform))
          throw Error('forged_native_hello');
        const last=connected?.lastSeen ?? row.last_seen ?? 0;
        const age=Math.min(86400,Math.max(0,Math.floor((now-last)/1000)));
        const status=row.paused ? 'paused' : !connected ? 'offline' : age>300 ? 'stale' : 'online';
        nativeDevices.push({name:readOnly.name,status,last_seen_age_seconds:age,configured_access:'read_only'});
      } else if (!SANDBOXES.includes(row.name as typeof SANDBOXES[number]) || row.platform !== 'linux/docker') {
        throw Error('unapproved_device');
      }
    }
    names.add(row.name); ids.add(row.device_id); byName.set(row.name, row);
  }
  const legacy=SANDBOXES.every(name=>byName.has(name));
  if (!legacy && !personalDevices.length) throw Error('missing_sandbox');

  const devices = SANDBOXES.filter(name=>byName.has(name)).map(name => {
    const row = byName.get(name)!;
    const connected = live.get(row.device_id);
    // The owner registry uses a trusted deployment classification
    // ('linux/docker'), while the real agent hello reports Node.js
    // process.platform ('linux'). Requiring the registry string for hello
    // rejects every actual connected sandbox after a successful boot-only
    // snapshot. Preserve BOTH strict checks; never accept arbitrary platforms.
    if (connected && (connected.name !== name || connected.platform !== 'linux'))
      throw Error('forged_hello');
    const last = connected?.lastSeen ?? row.last_seen ?? 0;
    const age = Math.min(86400, Math.max(0, Math.floor((now - last) / 1000)));
    const state = row.paused ? 'paused' : !connected ? 'offline' :
      age > 300 ? 'stale' : 'online';
    return { name, status: state, last_seen_age_seconds: age,
      command_execution: 'not_verified' };
  });
  const healthy = devices.filter(d => d.status === 'online').length;
  const state = healthy && healthy === devices.length ? 'online' : healthy ? 'partial' : 'unavailable';
  const ready = devices.find(device=>device.name===SANDBOXES[0]);
  const workspaces = !ready ? [] : WORKSPACES.map(([name, branch]) => ({
    name, root: '/workspace/projects/' + name, branch,
    git_verified: false,
    state: ready.status==='online' ? 'reachable_not_git_verified' : 'not_ready',
    ...(!legacy ? {device_name:ready.name} : {}),
  }));
  return { schema: legacy ? 1 : 2, source: legacy ? 'hermes_brc_mcp' : 'hermes_brc_fork',
    observed_at: new Date(now).toISOString(), status: state,
    execution_verified: false, native_host_access: legacy ? false : 'not_verified', onboarding_enabled: false,
    devices, workspaces, ...(personalDevices.length ? {personal_devices:personalDevices} : {}),
    ...(nativeDevices.length ? {native_devices:NATIVE_READ_ONLY.flatMap(profile=>
      nativeDevices.filter(device=>device.name===profile.name))} : {}) };
}

/** Atomic replacement in the already present, relay-owned /state bind mount. */
export function publishLiveObservation(
  hub: DeviceHub, store: SqliteStore, ownerId: string, now = Date.now(),
): void {
  if (process.getuid?.() === 0) throw Error('root_observer_forbidden');
  strictParent('/state');
  const snapshot = sanitizedLiveObservation(hub, store, ownerId, now);
  const payload = Buffer.from(JSON.stringify(snapshot) + '\n', 'utf8');
  if (payload.length > 16384) throw Error('observer_oversize');
  try {
    const current = fs.lstatSync(OBSERVER_FILE);
    if (!current.isFile() || current.isSymbolicLink() ||
        current.uid !== process.getuid?.() || (current.mode & 0o022)) {
      throw Error('observer_target_untrusted');
    }
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code !== 'ENOENT') throw e;
  }
  const temp = '/state/.hermes-brc-observation-' + randomUUID();
  let created = false;
  try {
    const fd = fs.openSync(temp, fs.constants.O_WRONLY | fs.constants.O_CREAT |
      fs.constants.O_EXCL | (fs.constants.O_NOFOLLOW || 0), 0o640);
    created = true;
    try {
      fs.writeFileSync(fd, payload);
      fs.fsyncSync(fd);
    } finally { fs.closeSync(fd); }
    // The relay is the sole authorized writer in its private owner UID volume.
    fs.renameSync(temp, OBSERVER_FILE);
    created = false;
    const dirfd = fs.openSync('/state', fs.constants.O_RDONLY);
    try { fs.fsyncSync(dirfd); } finally { fs.closeSync(dirfd); }
  } finally {
    if (created) { try { fs.unlinkSync(temp); } catch { /* bounded cleanup */ } }
  }
}
