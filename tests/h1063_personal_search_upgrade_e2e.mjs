// Run with --experimental-vm-modules and two separately staged compiled files.
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import vm from 'node:vm';

if (process.argv.length !== 4) throw Error('Expected compiled manager and handler paths');
const context = vm.createContext({ Date, setInterval: () => 0, setTimeout: () => 0, clearTimeout: () => {} });
function stub(exports) {
  return new vm.SyntheticModule(Object.keys(exports), function () {
    for (const [key, value] of Object.entries(exports)) this.setExport(key, value);
  }, { context });
}
const manager = new vm.SourceTextModule(await readFile(process.argv[2], 'utf8'), { context });
const stubs = {
  'child_process': { spawn: () => { throw Error('not used'); } },
  path: { default: {} }, 'fs/promises': { default: {} },
  './tools/filesystem.js': { validatePath: () => { throw Error('not used'); } },
  './utils/capture.js': { capture: () => {} },
  './utils/ripgrep-resolver.js': { getRipgrepPath: () => { throw Error('not used'); } },
  './utils/files/index.js': { isExcelFile: () => false },
  pizzip: { default: class {} },
};
await manager.link(specifier => {
  if (!stubs[specifier]) throw Error(`Unexpected manager import: ${specifier}`);
  return stub(stubs[specifier]);
});
await manager.evaluate();
const schemas = {
  StartSearchArgsSchema: { safeParse: data => ({ success: true, data }) },
  GetMoreSearchResultsArgsSchema: { safeParse: data => ({ success: true, data: { offset: 0, length: 1000, ...data } }) },
  StopSearchArgsSchema: { safeParse: data => ({ success: true, data }) },
};
const handlers = new vm.SourceTextModule(await readFile(process.argv[3], 'utf8'), { context });
await handlers.link(specifier => {
  if (specifier === '../search-manager.js') return manager;
  if (specifier === '../tools/schemas.js') return stub(schemas);
  if (specifier === '../utils/capture.js') return stub({ capture: () => {} });
  throw Error(`Unexpected handler import: ${specifier}`);
});
await handlers.evaluate();
const search = manager.namespace.searchManager;
const { handleStopSearch, handleGetMoreSearchResults, handleListSearches } = handlers.namespace;
const text = result => result.content[0].text;
assert.equal((await handleStopSearch({ sessionId: 'missing' })).isError, true);
let calls = 0;
search.sessions.set('finished', { isComplete: true, process: { killed: false, kill: () => { calls++; return true; } } });
assert.equal((await handleStopSearch({ sessionId: 'finished' })).isError, true);
assert.equal(calls, 0);
search.sessions.set('refused', { isComplete: false, process: { killed: false, kill: () => { calls++; return false; } } });
assert.equal((await handleStopSearch({ sessionId: 'refused' })).isError, true);
assert.equal(calls, 1);
const child = { killed: false, kill: () => { calls++; child.killed = true; return true; } };
search.sessions.set('running', { isComplete: false, process: child,
  results: [{ type: 'file', file: 'partial-result' }], totalMatches: 1, totalContextLines: 0,
  startTime: Date.now(), lastReadTime: Date.now() });
const stopped = await handleStopSearch({ sessionId: 'running' });
assert.match(text(stopped), /Termination requested/);
assert.equal(calls, 2);
assert.equal(search.sessions.get('running').isError, true);
assert.equal(search.sessions.get('running').wasIncomplete, true);
const partial = await handleGetMoreSearchResults({ sessionId: 'running', offset: 0, length: 10 });
assert.equal(partial.isError, true);
assert.match(text(partial), /INCOMPLETE/);
assert.match(text(partial), /partial-result/);
assert.equal((await handleStopSearch({ sessionId: 'running' })).isError, true);
assert.equal(calls, 2);
const page = { results: Array.from({ length: 5 }, (_, i) => ({ type: 'file', file: `synthetic-${i}` })),
  totalMatches: 5, totalContextLines: 0, isComplete: true, isError: false, startTime: Date.now(), lastReadTime: 1 };
search.sessions.set('page', page);
const result = await handleGetMoreSearchResults({ sessionId: 'page', offset: -4, length: 2 });
assert.match(text(result), /synthetic-1/);
assert.match(text(result), /synthetic-2/);
assert.doesNotMatch(text(result), /synthetic-3|synthetic-4/);
assert.match(text(result), /More results remain/);
assert.ok(page.lastReadTime > 1);
assert.equal((await handleGetMoreSearchResults({ sessionId: 'page', offset: 0, length: 1001 })).isError, true);
search.sessions.clear();
assert.match(text(await handleListSearches()), /No retained search sessions/);
console.log('H1063_PERSONAL_COMPILED_SEARCH_BEHAVIOR=PASS');
