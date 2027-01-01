// #455: exercise REAL pinned TypeScript observer module after upstream pnpm build.
// No /state mount, no production access, no tokens, no network listeners.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { execFileSync } from 'node:child_process';
const examples = JSON.parse(execFileSync('python3', [
  fileURLToPath(new URL('../tests/commander_cases.py', import.meta.url))
], {encoding:'utf8'}));
const sample = (schema, count) => examples.find(([name,v]) =>
  v.schema===schema && name==='5 projects, '+count+' profiles')[1];
if (process.argv.length !== 3 || !process.argv[2].endsWith('/packages/relay/dist/hermes-brc-observer.js')) {
  throw Error('BRC_OBSERVER_COMPILED_SOURCE_REQUIRED');
}
const { sanitizedLiveObservation, observerEnabled } = await import(pathToFileURL(process.argv[2]).href);

const now = Date.parse(sample(1,11).observed_at);
const names = ['H15 Windows permanent sandbox', 'H15 Hermes VPS sandbox', 'H15 YFC VPS sandbox'];
const id = ['h15-win-05be75515428','h15-hermes-ab005bc0e0ea','h15-yfc-c6ee0d53e858'];
const mkRow = (name, i) => ({
  device_id:id[i], user_id:'owner', name, platform:'linux/docker',
  paused:0, last_seen:now-1000, token_hash:'SENSITIVE_DO_NOT_EXPORT',
});
let rows = names.map(mkRow);
let connected = rows.map((r,i)=>({deviceId:r.device_id,name:r.name,
  platform:'linux',lastSeen:now-1000,hostname:'private',agentVersion:'test'}));
const store = {listDevices(u){return u === 'owner'?rows:[]}};
const hub = {list(u){return u === 'owner'?connected:[]}};
const good = sanitizedLiveObservation(hub,store,'owner',now);
// Regression from actual owner production incident: SQLite stores the
// deployed sandbox class linux/docker, but brc-agent hello uses Node's
// process.platform = linux. The live projection MUST refresh in this state.
assert.equal(rows[0].platform,'linux/docker');
assert.equal(connected[0].platform,'linux');
const next = sanitizedLiveObservation(hub,store,'owner',now+30000);
assert.equal(next.status,'online');
assert.equal(next.devices[0].last_seen_age_seconds,31);
assert.equal(good.status,'online');
assert.deepEqual(good.devices.map(d=>d.name),names);
assert.deepEqual(good.workspaces,sample(1,11).workspaces);
rows.reverse();
assert.deepEqual(sanitizedLiveObservation(hub,store,'owner',now),good);
rows.reverse();
for (const seconds of [299,300,301]) {
  const lagged=sanitizedLiveObservation(hub,store,'owner',now+(seconds-1)*1000);
  assert.equal(lagged.devices[0].status, seconds<=300?'online':'stale');
}
const original=connected;
for (const bad of [[...original,original[0]],[{...original[0],lastSeen:now+60001}]]) {
  connected=bad;
  assert.throws(()=>sanitizedLiveObservation(hub,store,'owner',now), /duplicate_live_device|invalid_last_seen/);
}
connected=original;
assert.deepEqual(good.workspaces.map(x=>x.state),Array(5).fill('reachable_not_git_verified'));
assert.equal(good.execution_verified,false);
assert.equal(good.native_host_access,false);
assert.equal(good.onboarding_enabled,false);
assert(!JSON.stringify(good).includes('SENSITIVE_DO_NOT_EXPORT'));
assert(!JSON.stringify(good).includes(id[0]));
assert(!JSON.stringify(good).includes('owner'));
const native = {device_id:'h454-win-01335a1f6e6705b4',user_id:'owner',
  name:'H15 Windows native read-only',platform:'win32',paused:1,last_seen:now-25000,
  token_hash:'SENSITIVE_NATIVE'};
rows = [...rows,native];
const paused = sanitizedLiveObservation(hub,store,'owner',now);
assert.deepEqual(paused.devices, good.devices);
assert.deepEqual(paused.native_devices,[{name:native.name,status:'paused',last_seen_age_seconds:25,configured_access:'read_only'}]);
assert(!JSON.stringify(paused).includes('SENSITIVE_NATIVE'));
connected = connected.slice(1);
const offline = sanitizedLiveObservation(hub,store,'owner',now);
assert.equal(offline.status,'partial');
assert.equal(offline.devices[0].status,'offline');
assert(offline.workspaces.every(x=>x.state==='not_ready'));
connected = [];
const down = sanitizedLiveObservation(hub,store,'owner',now);
assert.equal(down.status,'unavailable');
const fails = [
  () => {rows = [...rows,{...native,device_id:'evil-native'}];},
  () => {rows = [mkRow('H15 Windows permanent sandbox',0),mkRow('H15 Windows permanent sandbox',1),mkRow(names[2],2)];},
  () => {rows = [mkRow(names[0],0),mkRow(names[1],1),{...mkRow(names[2],2),platform:'win32'}];},
  () => {rows = rows.slice(0,2);},
];
for(const mutate of fails){
  rows = names.map(mkRow); mutate();
  assert.throws(()=>sanitizedLiveObservation(hub,store,'owner',now));
}
// Deliberately reject forged hello claims, wrong labels and other OS
// types. Only the genuine platform=linux is accepted for these devices.
connected = names.map((name,i)=>({deviceId:id[i],name,platform:'linux',lastSeen:now-1000}));
for(const wrongPlatform of ['win32','darwin','linux/docker','freebsd','']) {
  connected = [ {...connected[0], platform:wrongPlatform} ];
  rows = names.map(mkRow);
  assert.throws(()=>sanitizedLiveObservation(hub,store,'owner',now), /forged_hello/);
}
connected = [{...connected[0],name:'FORGED NAME',platform:'linux'}];
assert.throws(()=>sanitizedLiveObservation(hub,store,'owner',now), /forged_hello/);
connected = names.map((name,i)=>({deviceId:id[i],name,platform:'linux',lastSeen:now-1000}));
rows = names.map(mkRow);
rows[0] = {...rows[0],platform:'linux'};
assert.throws(()=>sanitizedLiveObservation(hub,store,'owner',now), /unapproved_device/);
assert.equal(observerEnabled('/tmp/untrusted-marker'),false);
const personalId='h454-win-personal-'+'e'.repeat(32);
const personalGrant={device_id:personalId,user_id:'owner',name:'H454 Windows personal Commander',
  platform:'win32',paused:0,last_seen:now-1000,token_hash:'SYNTHETIC_PERSONAL_TOKEN'};
rows=[personalGrant];
connected=[];
const db=new DatabaseSync(':memory:');
db.exec(`CREATE TABLE hermes_remote_calls (id TEXT PRIMARY KEY, owner_id TEXT, device_id TEXT,
  grant_hash TEXT, state TEXT, tool TEXT, created_at INTEGER, updated_at INTEGER)`);
const hash=createHash('sha256').update(personalGrant.token_hash).digest('hex');
const insert=db.prepare('INSERT INTO hermes_remote_calls VALUES (?,?,?,?,?,?,?,?)');
insert.run('private-operation-id','owner',personalId,hash,'unknown','read_file',now-2000,now-1000);
insert.run('foreign-owner','another-user',personalId,hash,'success','write_file',now-2000,now-1000);
insert.run('revoked-grant','owner',personalId,'outdated-hash','success','write_file',now-2000,now-1000);
const viewStore={...store,db,getDevice:id=>id===personalId?personalGrant:undefined};
const viewHub={...hub,get:id=>id===personalId?{ownerId:'owner',lastSeen:now-1000,
  info:{deviceId:personalId,name:personalGrant.name,platform:'win32',arch:'x64',agentVersion:'2.1.0'},
  socket:{hermesAuthTokenHash:personalGrant.token_hash}}:undefined};
const observation=sanitizedLiveObservation(viewHub,viewStore,'owner',now);
assert.equal(observation.schema,2);
assert.deepEqual(observation.workspaces,[]);
assert.deepEqual(observation.personal_devices,[{name:personalGrant.name,status:'online',last_seen_age_seconds:1,
  agent_version:'2.1.0',worker_settings_observed_at_ms:null,
  settings:[{key:'max_running_recoverable_calls',min:1,max:4,revision:0,configured_value:4,active_value:4,applies_after_reconnect:false}],
  operations:[{tool:'read_file',state:'unknown',updated_at_ms:now-1000}]}]);
assert(!JSON.stringify(observation).includes(personalId));
assert(!JSON.stringify(observation).includes('SYNTHETIC_PERSONAL_TOKEN'));
assert(!JSON.stringify(observation).includes('private-operation-id'));
assert.equal(sanitizedLiveObservation(viewHub,viewStore,'owner',now+86_400_000).personal_devices[0].operations.length,0);

const nativeReadRows = [
  ['H454 Windows native read-only','win32','h454-win-native-'+'a'.repeat(32)],
  ['H454 Hermes VPS native read-only','linux','h454-linux-hermes-'+'b'.repeat(32)],
  ['H454 YFC VPS native read-only','linux','h454-linux-yfc-'+'c'.repeat(32)],
  ['H454 Windows SCM read-only','win32','h454-win-scm-'+'d'.repeat(32)],
].map(([name,platform,device_id]) => ({...native,name,platform,device_id,paused:0,last_seen:now-1000}));
const linuxPersonalRows = [
  ['H454 Hermes VPS personal Commander','h454-linux-personal-hermes-'+'a'.repeat(32)],
  ['H454 YFC VPS personal Commander','h454-linux-personal-yfc-'+'b'.repeat(32)],
].map(([name,device_id]) => ({...personalGrant,name,device_id,platform:'linux'}));
const enrolled = [...names.map(mkRow), native, ...nativeReadRows, personalGrant, ...linuxPersonalRows];
rows = enrolled;
connected = nativeReadRows.slice(0,3).map(row=>({deviceId:row.device_id,name:row.name,platform:row.platform,lastSeen:now-1000}));
const fullStore={...viewStore,getDevice:deviceId=>rows.find(row=>row.device_id===deviceId)};
const full = sanitizedLiveObservation(viewHub,fullStore,'owner',now);
assert.equal(full.schema, 1);
assert.deepEqual(full.devices.map(row=>row.name), names);
assert.deepEqual(full.personal_devices.map(row=>row.name), [personalGrant, ...linuxPersonalRows].map(row=>row.name));
assert.deepEqual(full.native_devices.map(row=>row.name),[native,...nativeReadRows].map(row=>row.name));
assert.deepEqual(full.native_devices.map(row=>row.status),['paused','online','online','online','offline']);
assert(full.native_devices.every(row=>row.configured_access==='read_only'));
for (const row of [native,...nativeReadRows]) {
  assert(!JSON.stringify(full).includes(row.device_id));
}
// #297: a provisioned, disconnected SCM record must not suppress all other devices.
const scm=nativeReadRows.at(-1);
assert.equal(enrolled.length,11);
// Project the very same synthetic observations used by Python and JS.
// The producer never consumes wire snapshots or emits the legacy four-project list.
const profileHub={
  list:()=>rows.filter(r=>!r.paused && r!==scm).map(r=>({
    deviceId:r.device_id,name:r.name,platform:r.platform==='linux/docker'?'linux':r.platform,lastSeen:now})),
  get:id=>{
    const row=rows.find(r=>r.device_id===id);
    return row && {ownerId:'owner',lastSeen:now,info:{deviceId:id,name:row.name,platform:row.platform,arch:'x64'},
      socket:{hermesAuthTokenHash:row.token_hash}};
  }
};
for (const count of [10,11]) {
  rows=enrolled.filter(r=>count===11||r!==scm);
  const projected=sanitizedLiveObservation(profileHub,fullStore,'owner',now);
  const expected=sample(1,count);
  assert.deepEqual(projected.workspaces,expected.workspaces);
  for(const key of ['devices','personal_devices','native_devices']){
    const presence=({name,status})=>({name,status});
    assert.deepEqual(projected[key].map(presence),expected[key].map(presence));
  }
  rows=rows.filter(r=>r.name!==names[2]);
  const fork=sanitizedLiveObservation(profileHub,fullStore,'owner',now);
  assert.equal(fork.schema,2);
  assert.equal(fork.source,sample(2,count).source);
  assert.deepEqual(fork.workspaces,sample(2,count).workspaces);
}
rows=enrolled;
// HC-2 / HC-4 are separate execution grants. Adding either to a full
// registry must leave the entire read/sandbox/Personal snapshot unchanged.
const hostRows = [
  ['HC-2 Hermes VPS host','linux','hc2-lin-'+'2'.repeat(32)],
  ['HC-4 Windows host','win32','hc4-win-'+'4'.repeat(32)],
].map(([name,platform,device_id])=>({...native,name,platform,device_id,paused:0}));
const [hc2,hc4]=hostRows;
const project=(source=profileHub)=>sanitizedLiveObservation(source,fullStore,'owner',now);
for (const base of [enrolled,enrolled.filter(r=>r.name!==names[2])]) {
  rows=base;
  const baseline=project();
  for (const hosts of [[hc2],[hc4],hostRows,[{...hc2,paused:1},hc4]]) {
    rows=[...hosts,...base];
    assert.deepEqual(project(),baseline);
    const disconnected=profileHub.list().filter(d=>!hosts.some(h=>h.device_id===d.deviceId));
    assert.deepEqual(project({...profileHub,list:()=>disconnected}),baseline);
  }
}
rows=hostRows;
assert.throws(()=>project(),/missing_sandbox/);
rows=[...enrolled,...hostRows,{...hc2,device_id:'extra-device'}];
assert.throws(()=>project(),/unexpected_devices/);
rows=[...enrolled,hc2,hc2];
assert.throws(()=>project(),/duplicate_live_device/);
for (const bad of [{...hc4,user_id:'foreign'},{...hc4,paused:2},
                   {...hc2,device_id:'hc2-lin-'+'5'.repeat(32)}]) {
  rows=[...enrolled,hc2,bad];
  assert.throws(()=>project(),/invalid_device_identity/);
}
for (const bad of [{...hc2,platform:'win32'},{...hc4,device_id:hc2.device_id},
                   {...hc4,device_id:hc4.device_id.slice(0,-1)},
                   {...hc2,name:'Unknown'},{...hc4,device_id:'invented-device'}]) {
  rows=[...enrolled,bad];
  assert.throws(()=>project(),/invalid_host_identity/);
}
rows=enrolled.map(r=>r.name===names[0]?{...r,device_id:hc2.device_id}:r);
assert.throws(()=>project(),/invalid_host_identity/);
rows=[...enrolled,{...hc2,device_id:'unknown-device',name:'Unknown'}];
assert.throws(()=>project(),/unapproved_device/);
rows=[...enrolled,hc4];
for(const change of [{name:hc2.name},{platform:'linux'},{deviceId:hc2.device_id}]) {
  const list=()=>profileHub.list().map(d=>d.deviceId===hc4.device_id?{...d,...change}:d);
  assert.throws(()=>project({...profileHub,list}),/forged_host_hello/);
}
rows=[...enrolled,{...hc4,paused:1,last_seen:now+60001}];
assert.throws(()=>project(),/invalid_last_seen/);
rows=enrolled;
console.log('HC_HOST_OBSERVER_COMPATIBILITY=PASS');
// Raw heartbeat precision must survive the transition to integer wire ages.
// The same check applies to all three live profile classes.
for (const ms of [299000,300000,300001,300999,301000]) {
  const snapshot=sanitizedLiveObservation(profileHub,fullStore,'owner',now+ms);
  const expected=ms<=300000?'online':'stale';
  for (const row of [...snapshot.devices,...snapshot.personal_devices,...snapshot.native_devices.slice(1,4)]) {
    assert.equal(row.status,expected,row.name+' at '+ms+' ms');
    assert.equal(row.last_seen_age_seconds,Math.floor(ms/1000));
  }
  if (expected==='stale') for (const row of snapshot.personal_devices) {
    assert.equal(row.agent_version,null);
    assert.deepEqual(row.settings,[]);
    assert.equal(row.worker_settings_observed_at_ms,null);
  }
}
const nativeConnections=connected;
const hello={deviceId:scm.device_id,name:scm.name,platform:scm.platform,lastSeen:now-1000};
connected=[...nativeConnections,hello];
assert.equal(sanitizedLiveObservation(viewHub,fullStore,'owner',now).native_devices.at(-1).status,'online');
connected=[{...hello,name:nativeReadRows[0].name}];
assert.throws(()=>sanitizedLiveObservation(viewHub,fullStore,'owner',now), /forged_native_hello/);
connected=nativeConnections;
for(const change of [{platform:'linux'},{device_id:scm.device_id.slice(0,-1)},
                     {device_id:'h454-win-native-'+'d'.repeat(32)},{name:'Unlisted SCM'}]) {
  rows=enrolled.map(row=>row===scm?{...row,...change}:row);
  assert.throws(()=>sanitizedLiveObservation(viewHub,fullStore,'owner',now), /invalid_native_identity/);
}
rows=enrolled.filter(row=>row!==scm);
assert.equal(sanitizedLiveObservation(viewHub,fullStore,'owner',now).native_devices.length,4);
rows=enrolled;
connected=[{...nativeConnections[0],platform:'linux'}];
assert.throws(()=>sanitizedLiveObservation(viewHub,fullStore,'owner',now), /forged_native_hello/);
connected=nativeConnections;
rows = enrolled.map(row => row===nativeReadRows[0] ? {...row,platform:'linux'} : row);
assert.throws(()=>sanitizedLiveObservation(viewHub,fullStore,'owner',now), /invalid_native_identity/);
rows = enrolled.map(row => row===nativeReadRows[0] ? {...row,user_id:'another-user'} : row);
assert.throws(()=>sanitizedLiveObservation(viewHub,fullStore,'owner',now), /invalid_device_identity/);
rows = [...enrolled,{...native,device_id:'extra-device'}];
assert.throws(()=>sanitizedLiveObservation(viewHub,fullStore,'owner',now), /invalid_device_identity/);

rows=[personalGrant];
personalGrant.paused=1;
assert.equal(sanitizedLiveObservation(viewHub,viewStore,'owner',now).personal_devices[0].agent_version,null);
assert.equal(sanitizedLiveObservation(viewHub,viewStore,'owner',now).personal_devices[0].operations,null);
db.close();
console.log('H455_PINNED_LIVE_OBSERVER_PROJECTION=PASS');
