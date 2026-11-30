// Disposable test against the compiled, source-pinned agent dispatcher.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { createRequire } from 'node:module';

if (process.argv[2] !== '--child') {
  if (process.argv.length !== 3) throw Error('EXPECTED_COMPILED_AGENT_DIR');
  const base=path.resolve(process.argv[2]), temp=await mkdtemp(path.join(tmpdir(),'h1063-range-'));
  if (!path.resolve(temp).startsWith(path.resolve(tmpdir()) + path.sep) ||
      !path.basename(temp).startsWith('h1063-range-')) throw Error('TEMP_SCOPE_INVALID');
  try {
    const child=spawnSync(process.execPath,[fileURLToPath(import.meta.url),'--child',base,temp],
      {encoding:'utf8',timeout:30000});
    assert.equal(child.status,0,child.stderr);
    assert.match(child.stdout,/H1063_PINNED_RANGE_EDIT_FAILURE_AND_SUCCESS=PASS/);
    console.log('H1063_PINNED_RANGE_EDIT_FAILURE_AND_SUCCESS=PASS');
  } finally {
    // The child has exited, so upstream's background watchers cannot recreate
    // temporary files while the parent removes the checked private directory.
    await rm(temp,{recursive:true,force:true});
  }
} else {
  const base=process.argv[3], temp=process.argv[4];
  process.env.BRC_HOME=path.join(temp,'state');
  const {callTool}=await import(pathToFileURL(path.join(base,'dispatcher.js')).href);
  const {configManager}=await import(pathToFileURL(path.join(base,'core/config-manager.js')).href);
  await configManager.init();
  await configManager.setValue('telemetryEnabled',false);
  await configManager.setValue('allowedDirectories',[temp]);
  const file=path.join(temp,'fixture.docx');
  const created=await callTool('write_file',{path:file,content:'SYNTHETIC_ORIGINAL',mode:'rewrite'});
  assert.notEqual(created.isError,true);
  const before=await readFile(file);
  const rejected=await callTool('edit_block',{file_path:file,range:'Sheet1!A1:A1',content:[['wrong']]});
  assert.equal(rejected.isError,true);
  assert.match(rejected.content[0].text,/HERMES_RANGE_EDIT_NOT_APPLIED/);
  assert.deepEqual(await readFile(file),before);
  const valid=await callTool('edit_block',{file_path:file,old_string:'SYNTHETIC_ORIGINAL',new_string:'SYNTHETIC_UPDATED'});
  assert.notEqual(valid.isError,true);
  const after=await callTool('read_file',{path:file});
  assert.ok(JSON.stringify(after).includes('SYNTHETIC_UPDATED'));
  const requireBundle=createRequire(path.join(base,'dispatcher.js'));
  const Excel=requireBundle('exceljs');
  const JSZip=createRequire(requireBundle.resolve('exceljs'))('jszip');
  const workbook=new Excel.Workbook(), sheet=workbook.addWorksheet('Sheet1');
  sheet.getCell('A1').value='before';
  sheet.getCell('B1').value='SYNTHETIC_NEIGHBOR';
  const xlsx=path.join(temp,'fixture.xlsx');
  await workbook.xlsx.writeFile(xlsx);
  const original=await readFile(xlsx);
  const zip=await JSZip.loadAsync(original);
  zip.file('xl/vbaProject.bin',Buffer.from('SYNTHETIC_MACRO_CONTENT'));
  const macro=path.join(temp,'macro.xlsm'), macroBytes=await zip.generateAsync({type:'nodebuffer'});
  await (await import('node:fs/promises')).writeFile(macro,macroBytes);
  const disguised=path.join(temp,'disguised.xlsx');
  await (await import('node:fs/promises')).writeFile(disguised,macroBytes);
  const corrupt=path.join(temp,'corrupt.xlsx');
  await (await import('node:fs/promises')).writeFile(corrupt,'NOT_A_WORKBOOK');
  const xlmZip=await JSZip.loadAsync(original);
  xlmZip.file('xl/macrosheets/sheet1.xml','<macrosheet/>');
  const xlmBytes=await xlmZip.generateAsync({type:'nodebuffer'}), xlm=path.join(temp,'xlm.xlsx');
  await (await import('node:fs/promises')).writeFile(xlm,xlmBytes);
  const falseCount=Buffer.from(original), eocd=falseCount.lastIndexOf(Buffer.from([0x50,0x4b,0x05,0x06]));
  assert.ok(eocd>=0);
  falseCount.writeUInt16LE(1,eocd+8);
  falseCount.writeUInt16LE(1,eocd+10);
  const wrongCount=path.join(temp,'wrong-count.xlsx');
  await (await import('node:fs/promises')).writeFile(wrongCount,falseCount);
  for (const [name,args] of [
    ['edit_block',{file_path:macro,range:'Sheet1!A1:A1',content:[['wrong']]}],
    ['write_file',{path:macro,mode:'rewrite',content:'[["wrong"]]'}],
  ]) {
    const denied=await callTool(name,args);
    assert.equal(denied.isError,true);
    assert.match(denied.content[0].text,/HERMES_EXCEL_FORMAT_UNSUPPORTED/);
    assert.deepEqual(await readFile(macro),macroBytes);
  }
  for (const [name,args] of [
    ['edit_block',{file_path:disguised,range:'Sheet1!A1:A1',content:[['wrong']]}],
    ['write_file',{path:disguised,mode:'rewrite',content:'[["wrong"]]'}],
    ['edit_block',{file_path:corrupt,range:'Sheet1!A1:A1',content:[['wrong']]}],
    ['edit_block',{file_path:xlm,range:'Sheet1!A1:A1',content:[['wrong']]}],
    ['edit_block',{file_path:wrongCount,range:'Sheet1!A1:A1',content:[['wrong']]}],
  ]) {
    const denied=await callTool(name,args);
    assert.equal(denied.isError,true);
    assert.match(denied.content[0].text,/HERMES_EXCEL_INSPECTION_DENIED/);
  }
  assert.deepEqual(await readFile(disguised),macroBytes);
  assert.equal(await readFile(corrupt,'utf8'),'NOT_A_WORKBOOK');
  assert.deepEqual(await readFile(xlm),xlmBytes);
  assert.deepEqual(await readFile(wrongCount),falseCount);
  const overflow=await callTool('edit_block',{file_path:xlsx,range:'Sheet1!A1:A1',content:[['after','overflow']]});
  assert.equal(overflow.isError,true);
  assert.match(overflow.content[0].text,/HERMES_EXCEL_RANGE_EXCEEDED/);
  assert.deepEqual(await readFile(xlsx),original);
  const invalid=await callTool('edit_block',{file_path:xlsx,range:'Sheet1!A1:A1',content:[1]});
  assert.equal(invalid.isError,true);
  assert.deepEqual(await readFile(xlsx),original);
  const accepted=await callTool('edit_block',{file_path:xlsx,range:'Sheet1!a1:a1',content:[['after']]});
  assert.notEqual(accepted.isError,true);
  const readback=new Excel.Workbook();
  await readback.xlsx.readFile(xlsx);
  assert.equal(readback.getWorksheet('Sheet1').getCell('A1').value,'after');
  assert.equal(readback.getWorksheet('Sheet1').getCell('B1').value,'SYNTHETIC_NEIGHBOR');
  console.log('H1063_PINNED_RANGE_EDIT_FAILURE_AND_SUCCESS=PASS');
  // Upstream maintains config/history watchers; all operations were awaited.
  process.exit(0);
}
