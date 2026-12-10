#!/usr/bin/env node
// Disposable synthetic database only. The store module is the pinned upstream
// implementation; the second module is the compiled Stage 2B operation API.
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

if (process.argv.length !== 4) throw Error('EXPECTED_STORE_AND_OPERATIONS_MODULES');
const { SqliteStore } = await import(pathToFileURL(resolve(process.argv[2])).href);
const { operationAction } = await import(pathToFileURL(resolve(process.argv[3])).href);
const directory = mkdtempSync(join(tmpdir(), 'h1063-store-'));
const file = join(directory, 'relay.sqlite');
let store;
try {
  // An existing installation contains owner, OAuth and device records before
  // the new operation table is created. All values below are synthetic.
  store = new SqliteStore(file);
  const owner = store.upsertUser('synthetic-owner', 'synthetic-password');
  store.insertClient({client_id:'client-before',client_secret:null,metadata:'{}',created_at:1});
  const raw = store.issueDeviceToken('fixture-device',owner.id,'fixture','linux');
  const ctx = {userId:owner.id,clientId:'client-before'};
  const makeHub = () => ({resolveDefault:()=>'fixture-device',get:()=>({ownerId:owner.id,
    socket:{hermesAuthTokenHash:store.getDevice('fixture-device').token_hash}})});
  const invoke = () => new Promise(() => {});
  const action = (name,args) => operationAction(name,args,makeHub(),store,ctx,invoke);
  const pending = action('prepare_remote_tool_call',{});
  assert.equal(pending.state,'waiting');
  assert.equal(action('start_remote_tool_call',{operationId:pending.operationId,tool:'read_file',
    arguments:{path:'/synthetic'}}).state,'running');
  await new Promise(resolve => setImmediate(resolve));
  store.close(); store = undefined;

  // Reopen using only the old store API. Its normal reads and later writes
  // must coexist with the added table; no old backup is restored here.
  store = new SqliteStore(file);
  assert.equal(store.getUserByName('synthetic-owner').id,owner.id);
  assert.equal(store.getClient('client-before').client_id,'client-before');
  assert.equal(store.getDeviceByToken(raw).device_id,'fixture-device');
  store.insertClient({client_id:'client-after',client_secret:null,metadata:'{}',created_at:2});
  assert.equal(store.db.prepare('PRAGMA integrity_check').get().integrity_check,'ok');
  store.close(); store = undefined;

  // On return to the new code the uncertain call stays non-replayable, and
  // records created while the old store was in use are still present.
  store = new SqliteStore(file);
  assert.equal(store.getClient('client-after').client_id,'client-after');
  const recovered = action('get_tool_result',{operationId:pending.operationId});
  assert.equal(recovered.state,'unknown');
  assert.equal(recovered.do_not_retry,true);
  assert.equal(action('start_remote_tool_call',{operationId:pending.operationId,tool:'read_file',
    arguments:{path:'/synthetic'}}).status,'refused');
  assert.equal(store.db.prepare('PRAGMA integrity_check').get().integrity_check,'ok');
  console.log('H1063_SYNTHETIC_STORE_REOPEN_COMPATIBILITY=PASS');
} finally {
  if (store) store.close();
  rmSync(directory,{recursive:true,force:true});
}
