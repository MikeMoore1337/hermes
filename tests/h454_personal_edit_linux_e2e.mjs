// Disposable no-network test against the compiled pinned upstream agent.
import assert from 'node:assert/strict';
import { readFile, writeFile, access, link, symlink, mkdir } from 'node:fs/promises';
import { spawnSync } from 'node:child_process';
import { createRequire } from 'node:module';

assert.notEqual(process.getuid(),0);
const file='/workspace/fixture.txt';
const original='EXAMPLEPRIVATEPHRASE_one\nDUP\nDUP\n';
await writeFile(file,original);
await writeFile('/workspace/fixture.bin',Buffer.from([0,255,0,83,89,78,84]));
await writeFile('/workspace/binary-link-source.bin',Buffer.from([0,255,0,83,89,78,84]));
await link('/workspace/binary-link-source.bin','/workspace/binary-hardlink.bin');
const unicodeBefore=Buffer.concat([Buffer.from([0xef,0xbb,0xbf]),
  Buffer.from('\u0441\u0442\u0440\u043e\u043a\u0430 \u043e\u0434\u0438\u043d\r\n\u0441\u0442\u0440\u043e\u043a\u0430 \u0434\u0432\u0430\r\n','utf8')]);
await writeFile('/workspace/unicode.txt',unicodeBefore);
const invalidText=Buffer.from([0x61,0x6c,0x70,0x68,0x61,0x20,0xff,0x0d,0x0a]);
await writeFile('/workspace/invalid-utf8.txt',invalidText);
const validReplacement=Buffer.from('alpha \ufffd\r\n','utf8');
await writeFile('/workspace/valid-replacement.txt',validReplacement);
const requireBundle=createRequire('/opt/commander/bundle/packages/agent/dist/dispatcher.js');
const excelPath=requireBundle.resolve('exceljs');
const Excel=requireBundle('exceljs'), JSZip=createRequire(excelPath)('jszip');
const book=new Excel.Workbook();
const firstSheet=book.addWorksheet('Sheet1');
firstSheet.getCell('A1').value='before';
firstSheet.getCell('B1').value='SYNTHETIC_NEIGHBOR';
const workbook=Buffer.from(await book.xlsx.writeBuffer());
const archive=await JSZip.loadAsync(workbook);
archive.file('xl/vbaProject.bin',Buffer.from('SYNTHETIC_MACRO_CONTENT'));
const macroBytes=await archive.generateAsync({type:'nodebuffer'});
await writeFile('/workspace/macro.xlsm',macroBytes);
await writeFile('/workspace/disguised.xlsx',macroBytes);
await writeFile('/workspace/corrupt.xlsx',Buffer.from('NOT_A_WORKBOOK'));
await writeFile('/workspace/ordinary.xlsx',workbook);
await writeFile('/workspace/link-source.xlsx',workbook);
await link('/workspace/link-source.xlsx','/workspace/hardlink.xlsx');
const excessive=Buffer.from(workbook), eocd=excessive.lastIndexOf(Buffer.from([0x50,0x4b,0x05,0x06]));
assert.ok(eocd >= 0);
excessive.writeUInt16LE(4097,eocd+8);
excessive.writeUInt16LE(4097,eocd+10);
await writeFile('/workspace/excessive.xlsx',excessive);
const falseCount=Buffer.from(workbook);
falseCount.writeUInt16LE(1,eocd+8);
falseCount.writeUInt16LE(1,eocd+10);
await writeFile('/workspace/false-count.xlsx',falseCount);
const xlmArchive=await JSZip.loadAsync(workbook);
xlmArchive.file('xl/macrosheets/sheet1.xml','<macrosheet/>');
const xlmBytes=await xlmArchive.generateAsync({type:'nodebuffer'});
await writeFile('/workspace/xlm.xlsx',xlmBytes);
assert.equal(spawnSync('mkfifo',['/workspace/fifo.xlsx']).status,0);
await writeFile('/tmp/H1063_OUTSIDE_FIXTURE','SYNTHETIC_OUTSIDE');
await mkdir('/workspace/h1063-outside-container');
await symlink('/tmp','/workspace/h1063-outside-container/link');
const call=(id,old_string)=>({type:'call',id,name:'edit_block',
  args:{file_path:file,old_string,new_string:'replacement'}});
const frames=[{type:'initialize',roots:['/workspace']},call('duplicate','DUP'),
  call('fuzzy','EXAMPLEPRIVATEPHRASE_two'),
  {type:'call',id:'partial',name:'read_multiple_files',args:{paths:[file,'/workspace/missing.txt']}},
  {type:'call',id:'missing-dir',name:'list_directory',args:{path:'/workspace/missing-dir',depth:1}},
  {type:'call',id:'existing-dir',name:'list_directory',args:{path:'/workspace',depth:1}},
  {type:'call',id:'fs-create',name:'create_directory',args:{path:'/workspace/h1063-nested'}},
  {type:'call',id:'fs-write',name:'write_file',args:{path:'/workspace/h1063-source.txt',content:'SYNTHETIC_CONTENT',mode:'rewrite'}},
  {type:'call',id:'fs-move',name:'move_file',args:{source:'/workspace/h1063-source.txt',destination:'/workspace/h1063-nested/renamed.txt'}},
  {type:'call',id:'fs-stat',name:'get_file_info',args:{path:'/workspace/h1063-nested/renamed.txt'}},
  {type:'call',id:'fs-out',name:'move_file',args:{source:'/workspace/h1063-nested/renamed.txt',destination:'/workspace/h1063-outside-container/link/H1063_MOVE_TARGET'}},
  {type:'call',id:'fs-out-read',name:'read_file',args:{path:'/workspace/h1063-outside-container/link/H1063_OUTSIDE_FIXTURE'}},
  {type:'call',id:'fs-missing-move',name:'move_file',args:{source:'/workspace/h1063-not-there',destination:'/workspace/h1063-missing-target'}},
  {type:'call',id:'binary',name:'read_file',args:{path:'/workspace/fixture.bin'}},
  {type:'call',id:'binary-page',name:'read_file',args:{path:'/workspace/fixture.bin',offset:2,length:3}},
  {type:'call',id:'binary-too-large',name:'read_file',args:{path:'/workspace/fixture.bin',offset:0,length:8193}},
  {type:'call',id:'binary-hardlink',name:'read_file',args:{path:'/workspace/binary-hardlink.bin'}},
  {type:'call',id:'binary-multiple',name:'read_multiple_files',args:{paths:[file,'/workspace/fixture.bin']}},
  {type:'call',id:'unicode-page',name:'read_file',args:{path:'/workspace/unicode.txt',offset:1,length:1}},
  {type:'call',id:'unicode-edit',name:'edit_block',args:{file_path:'/workspace/unicode.txt',
    old_string:'\u0441\u0442\u0440\u043e\u043a\u0430 \u0434\u0432\u0430',new_string:'\u0441\u0442\u0440\u043e\u043a\u0430 \u0442\u0440\u0438'}},
  {type:'call',id:'invalid-text-edit',name:'edit_block',args:{file_path:'/workspace/invalid-utf8.txt',old_string:'alpha',new_string:'beta'}},
  {type:'call',id:'valid-replacement-edit',name:'edit_block',args:{file_path:'/workspace/valid-replacement.txt',old_string:'alpha',new_string:'beta'}},
  {type:'call',id:'macro-edit',name:'edit_block',args:{file_path:'/workspace/macro.xlsm',range:'Sheet1!A1:A1',content:[['after']]}},
  {type:'call',id:'macro-write',name:'write_file',args:{path:'/workspace/macro.xlsm',mode:'rewrite',content:'[["after"]]'}},
  {type:'call',id:'disguised-edit',name:'edit_block',args:{file_path:'/workspace/disguised.xlsx',range:'Sheet1!A1:A1',content:[['after']]}},
  {type:'call',id:'disguised-write',name:'write_file',args:{path:'/workspace/disguised.xlsx',mode:'rewrite',content:'[["after"]]'}},
  {type:'call',id:'corrupt-edit',name:'edit_block',args:{file_path:'/workspace/corrupt.xlsx',range:'Sheet1!A1:A1',content:[['after']]}},
  ...['hardlink','excessive','false-count','xlm','fifo'].map(id=>({type:'call',id,name:'edit_block',
    args:{file_path:`/workspace/${id}.xlsx`,range:'Sheet1!A1:A1',content:[['after']]}})),
  {type:'call',id:'xlsx-invalid-range',name:'edit_block',args:{file_path:'/workspace/ordinary.xlsx',range:'Sheet1!A1:A1',content:[1]}},
  {type:'call',id:'xlsx-overflow',name:'edit_block',args:{file_path:'/workspace/ordinary.xlsx',range:'Sheet1!A1:A1',content:[['after','OVERWRITE']]}},
  {type:'call',id:'xlsx-before',name:'read_file',args:{path:'/workspace/ordinary.xlsx',range:'Sheet1!A1:A1'}},
  {type:'call',id:'xlsx-edit',name:'edit_block',args:{file_path:'/workspace/ordinary.xlsx',range:'Sheet1!a1:a1',content:[['after']]}},
  {type:'call',id:'docx-create',name:'write_file',args:{path:'/workspace/sample.docx',mode:'rewrite',content:'# \u041f\u0440\u0438\u0432\u0435\u0442\n\nSYNTHETIC_DOCX_BEFORE'}},
  {type:'call',id:'docx-invalid-range',name:'edit_block',args:{file_path:'/workspace/sample.docx',range:'Sheet1!A1:A1',content:[['wrong']]}},
  {type:'call',id:'docx-edit',name:'edit_block',args:{file_path:'/workspace/sample.docx',old_string:'SYNTHETIC_DOCX_BEFORE',new_string:'SYNTHETIC_DOCX_AFTER'}},
  {type:'call',id:'docx-read',name:'read_file',args:{path:'/workspace/sample.docx'}}];
const child=spawnSync(process.execPath,['/e2e/adapter.mjs'],{
  input:frames.map(frame=>JSON.stringify(frame)).join('\n')+'\n',encoding:'utf8',timeout:30000});
assert.equal(child.status,0,child.stderr);
const responses=child.stdout.trim().split('\n').map(line=>JSON.parse(line));
assert.equal(responses[0].type,'ready');
const results=Object.fromEntries(responses.slice(1).map(frame=>[frame.id,frame.result]));
for (const id of ['fs-create','fs-write','fs-move','fs-stat']) assert.notEqual(results[id].isError,true,id);
for (const id of ['fs-out','fs-out-read','fs-missing-move']) assert.equal(results[id].isError,true,id);
assert.equal(await readFile('/workspace/h1063-nested/renamed.txt','utf8'),'SYNTHETIC_CONTENT');
assert.equal(await readFile('/tmp/H1063_OUTSIDE_FIXTURE','utf8'),'SYNTHETIC_OUTSIDE');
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
assert.notEqual(results.binary.isError,true);
const binaryPage=JSON.parse(results.binary.content[0].text);
assert.deepEqual(Buffer.from(binaryPage.data,'base64'),Buffer.from([0,255,0,83,89,78,84]));
const shortPage=JSON.parse(results['binary-page'].content[0].text);
assert.deepEqual(Buffer.from(shortPage.data,'base64'),Buffer.from([0,83,89]));
assert.equal(shortPage.metadataVersion,binaryPage.metadataVersion);
assert.equal(results['binary-too-large'].isError,true);
assert.equal(results['binary-hardlink'].isError,true);
assert.notEqual(results['binary-multiple'].isError,true);
assert.ok(results['binary-multiple'].content.some(item=>item.type==='text' && item.text.includes('EXAMPLEPRIVATEPHRASE_one')));
assert.ok(results['binary-multiple'].content.some(item=>item.type==='text' && item.text.includes('metadataVersion')));
assert.notEqual(results['unicode-page'].isError,true);
assert.ok(JSON.stringify(results['unicode-page']).includes('\u0441\u0442\u0440\u043e\u043a\u0430 \u0434\u0432\u0430'));
assert.notEqual(results['unicode-edit'].isError,true);
assert.deepEqual(await readFile('/workspace/unicode.txt'),Buffer.concat([Buffer.from([0xef,0xbb,0xbf]),
  Buffer.from('\u0441\u0442\u0440\u043e\u043a\u0430 \u043e\u0434\u0438\u043d\r\n\u0441\u0442\u0440\u043e\u043a\u0430 \u0442\u0440\u0438\r\n','utf8')]));
assert.equal(results['invalid-text-edit'].isError,true);
assert.match(results['invalid-text-edit'].content[0].text,/HERMES_TEXT_EDIT_ENCODING_UNSUPPORTED/);
assert.deepEqual(await readFile('/workspace/invalid-utf8.txt'),invalidText);
assert.notEqual(results['valid-replacement-edit'].isError,true);
assert.deepEqual(await readFile('/workspace/valid-replacement.txt'),Buffer.from('beta \ufffd\r\n','utf8'));
for (const id of ['macro-edit','macro-write']) {
  assert.equal(results[id].isError,true);
  assert.equal(results[id].content[0].text,'H454_PERSONAL_EXCEL_FORMAT_UNSUPPORTED');
}
assert.deepEqual(await readFile('/workspace/macro.xlsm'),macroBytes);
for (const id of ['disguised-edit','disguised-write','corrupt-edit','hardlink','excessive','false-count','xlm','fifo']) {
  assert.equal(results[id].isError,true);
  assert.equal(results[id].content[0].text,'H454_PERSONAL_EXCEL_INSPECTION_DENIED');
}
assert.deepEqual(await readFile('/workspace/disguised.xlsx'),macroBytes);
assert.deepEqual(await readFile('/workspace/corrupt.xlsx'),Buffer.from('NOT_A_WORKBOOK'));
assert.deepEqual(await readFile('/workspace/xlm.xlsx'),xlmBytes);
assert.deepEqual(await readFile('/workspace/excessive.xlsx'),excessive);
assert.equal(results['xlsx-invalid-range'].isError,true);
assert.equal(results['xlsx-invalid-range'].content[0].text,'H454_PERSONAL_RANGE_CONTENT_INVALID');
assert.equal(results['xlsx-overflow'].isError,true);
assert.equal(results['xlsx-overflow'].content[0].text,'H454_PERSONAL_RANGE_EXCEEDED');
assert.notEqual(results['xlsx-before'].isError,true);
assert.ok(JSON.stringify(results['xlsx-before']).includes('before'));
assert.notEqual(results['xlsx-edit'].isError,true);
const edited=new Excel.Workbook();
await edited.xlsx.readFile('/workspace/ordinary.xlsx');
assert.equal(edited.getWorksheet('Sheet1').getCell('A1').value,'after');
assert.equal(edited.getWorksheet('Sheet1').getCell('B1').value,'SYNTHETIC_NEIGHBOR');
for (const id of ['docx-create','docx-edit','docx-read']) assert.notEqual(results[id].isError,true);
assert.equal(results['docx-invalid-range'].isError,true);
assert.equal(results['docx-invalid-range'].content[0].text,'H454_PERSONAL_RANGE_EDIT_UNSUPPORTED');
const docx=JSON.stringify(results['docx-read']);
assert.ok(docx.includes('\u041f\u0440\u0438\u0432\u0435\u0442'));
assert.ok(docx.includes('SYNTHETIC_DOCX_AFTER'));
assert.ok(!docx.includes('SYNTHETIC_DOCX_BEFORE'));
assert.equal(await readFile(file,'utf8'),original);
let logged=true;
try { await access('/tmp/brc/logs/fuzzy-search.log'); } catch (err) {
  if (err.code !== 'ENOENT') throw err;
  logged=false;
}
assert.equal(logged,false);
console.log('H454_LINUX_PINNED_EDIT_PRIVACY_AND_CONFLICT=PASS');
