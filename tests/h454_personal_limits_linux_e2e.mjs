// Disposable, unprivileged Linux adapter test. No host data or network.
import assert from 'node:assert/strict';
import { mkdir, writeFile } from 'node:fs/promises';
import { spawnSync } from 'node:child_process';

assert.notEqual(process.getuid(),0);
const base='/opt/commander/bundle/packages/agent/dist';
await mkdir(`${base}/core`,{recursive:true});
await writeFile(`${base}/package.json`,'{"type":"module"}');
const names=['read_file','read_multiple_files','write_file','write_pdf','edit_block','create_directory',
 'list_directory','move_file','get_file_info','start_process','read_process_output','interact_with_process',
 'force_terminate','list_sessions','start_search','get_more_search_results','stop_search','list_searches'];
await writeFile(`${base}/dispatcher.js`,
  `import {fuzzySearchLogger} from './core/utils/fuzzySearchLogger.js';\n`+
  `export const listTools=()=>${JSON.stringify(names)}.map(name=>({name}));\n`+
  `export async function callTool(name,args){if(name==='edit_block'){await fuzzySearchLogger.log({});`+
  `await fuzzySearchLogger.getLogPath();return {content:[{type:'text',`+
  `text:args.old_string==='duplicate'?'Expected 1 occurrences but found 2 in /workspace/fixture. Double check':'[Reading 1 lines from start]\\n\\nupdated'}]};`+
  `}throw Error('unexpected dispatch')}\n`);
await writeFile(`${base}/core/config-manager.js`,
  `let calls=0; export const configManager={async init(){},async setValue(){},async getConfig(){`+
  `return {fileReadLineLimit:1000,fileWriteLineLimit:50,telemetryEnabled:false,`+
  `blockedCommands:calls++ ? ['bad; SECRET_FIXTURE'] : ['shutdown','format'],`+
  `defaultShell:calls===1 ? '/bin/sh' : '/tmp/unrecognized',secret:'SECRET_FIXTURE'}}};\n`);
await writeFile(`${base}/core/terminal-manager.js`,
  `export const terminalManager={listActiveSessions(){return []},forceTerminate(){}};\n`);
await mkdir(`${base}/core/utils`,{recursive:true});
await writeFile(`${base}/core/utils/fuzzySearchLogger.js`,
  `export const fuzzySearchLogger={async log(){throw Error('private log called')},async getLogPath(){throw Error('private path called')}};\n`);
const frames=[{type:'initialize',roots:['/workspace']},
  {type:'call',id:'inspect',name:'hermes_local_limits',args:{}},
  {type:'call',id:'unsafe-config',name:'hermes_local_limits',args:{}},
  {type:'call',id:'duplicate',name:'edit_block',args:{file_path:'/workspace/fixture',old_string:'duplicate',new_string:'x'}},
  {type:'call',id:'success',name:'edit_block',args:{file_path:'/workspace/fixture',old_string:'one',new_string:'x'}},
  {type:'call',id:'denied',name:'set_config_value',args:{key:'allowedDirectories',value:[]}}];
const child=spawnSync(process.execPath,['/e2e/adapter.mjs'],{
  input:frames.map(frame=>JSON.stringify(frame)).join('\n')+'\n',encoding:'utf8',timeout:15000});
assert.equal(child.status,0,child.stderr);
assert.ok(!child.stdout.includes('SECRET_FIXTURE'));
const result=child.stdout.trim().split('\n').map(line=>JSON.parse(line));
assert.equal(result[0].type,'ready');
assert.ok(!result[0].tools.some(tool=>tool.name==='hermes_local_limits'));
assert.deepEqual(JSON.parse(result[1].result.content[0].text),
  {file_read_lines:1000,file_write_lines:50,telemetry_enabled:false,blocked_commands:['shutdown','format'],default_shell:'sh'});
assert.deepEqual(JSON.parse(result[2].result.content[0].text),
  {file_read_lines:1000,file_write_lines:50,telemetry_enabled:false,blocked_commands:null,default_shell:null});
assert.equal(result[3].result.isError,true);
assert.notEqual(result[4].result.isError,true);
assert.equal(result[5].result.isError,true);
console.log('H454_LINUX_PRIVATE_CONFIG_LIMITS=PASS');
