// Disposable no-network test against the compiled pinned upstream agent.
import assert from 'node:assert/strict';
import { readFile, writeFile, access } from 'node:fs/promises';
import { spawnSync } from 'node:child_process';

assert.notEqual(process.getuid(),0);
const file='/workspace/fixture.txt';
const original='EXAMPLEPRIVATEPHRASE_one\nDUP\nDUP\n';
await writeFile(file,original);
const call=(id,old_string)=>({type:'call',id,name:'edit_block',
  args:{file_path:file,old_string,new_string:'replacement'}});
const frames=[{type:'initialize',roots:['/workspace']},call('duplicate','DUP'),
  call('fuzzy','EXAMPLEPRIVATEPHRASE_two'),
  {type:'call',id:'partial',name:'read_multiple_files',args:{paths:[file,'/workspace/missing.txt']}},
  {type:'call',id:'missing-dir',name:'list_directory',args:{path:'/workspace/missing-dir',depth:1}},
  {type:'call',id:'existing-dir',name:'list_directory',args:{path:'/workspace',depth:1}}];
const child=spawnSync(process.execPath,['/e2e/adapter.mjs'],{
  input:frames.map(frame=>JSON.stringify(frame)).join('\n')+'\n',encoding:'utf8',timeout:30000});
assert.equal(child.status,0,child.stderr);
const responses=child.stdout.trim().split('\n').map(line=>JSON.parse(line));
assert.equal(responses[0].type,'ready');
const results=Object.fromEntries(responses.slice(1).map(frame=>[frame.id,frame.result]));
assert.equal(results.duplicate.isError,true);
assert.match(results.duplicate.content[0].text,/^Expected 1 occurrences but found 2 in /);
assert.equal(results.fuzzy.isError,true);
assert.match(results.fuzzy.content[0].text,/Local fuzzy-search logging is disabled/);
assert.doesNotMatch(results.fuzzy.content[0].text,/Log entry saved/);
assert.equal(results.partial.isError,true);
assert.ok(results.partial.content.some(item=>item.type==='text' && item.text.includes('EXAMPLEPRIVATEPHRASE_one')));
assert.equal(results['missing-dir'].isError,true);
assert.match(results['missing-dir'].content[0].text,/^\[NOT_FOUND\]/);
assert.notEqual(results['existing-dir'].isError,true);
assert.equal(await readFile(file,'utf8'),original);
let logged=true;
try { await access('/tmp/brc/logs/fuzzy-search.log'); } catch (err) {
  if (err.code !== 'ENOENT') throw err;
  logged=false;
}
assert.equal(logged,false);
console.log('H454_LINUX_PINNED_EDIT_PRIVACY_AND_CONFLICT=PASS');
