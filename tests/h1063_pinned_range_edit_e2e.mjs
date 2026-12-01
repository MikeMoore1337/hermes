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
  const docBeforeInvalid=await readFile(file);
  for (const invalidText of ['A & B','<broken>']) {
    const invalidDoc=await callTool('edit_block',{file_path:file,old_string:'SYNTHETIC_UPDATED',new_string:invalidText});
    assert.equal(invalidDoc.isError,true,JSON.stringify(invalidDoc));
    assert.match(JSON.stringify(invalidDoc),/HERMES_DOCX_INVALID_EDITED_XML/);
    assert.deepEqual(await readFile(file),docBeforeInvalid);
  }
  const escapedDoc=await callTool('edit_block',{file_path:file,old_string:'SYNTHETIC_UPDATED',new_string:'A &amp; B'});
  assert.notEqual(escapedDoc.isError,true,JSON.stringify(escapedDoc));
  const requireBundle=createRequire(path.join(base,'dispatcher.js'));
  const Excel=requireBundle('exceljs');
  const JSZip=createRequire(requireBundle.resolve('exceljs'))('jszip');
  const whitespaceZip=await JSZip.loadAsync(await readFile(file));
  const originalXml=await whitespaceZip.file('word/document.xml').async('string');
  assert.ok(originalXml.includes('</w:body>'));
  const whitespaceXml=originalXml.replace('</w:body>','<w:p><w:r><w:t xml:space="preserve">KEEP\n  INDENT</w:t></w:r></w:p></w:body>');
  whitespaceZip.file('word/document.xml',whitespaceXml);
  const whitespaceDoc=path.join(temp,'whitespace.docx');
  await (await import('node:fs/promises')).writeFile(whitespaceDoc,await whitespaceZip.generateAsync({type:'nodebuffer'}));
  const whitespaceEdit=await callTool('edit_block',{file_path:whitespaceDoc,old_string:'A &amp; B',new_string:'RAW_EDIT'});
  assert.notEqual(whitespaceEdit.isError,true,JSON.stringify(whitespaceEdit));
  const whitespaceAfter=await JSZip.loadAsync(await readFile(whitespaceDoc));
  assert.equal(await whitespaceAfter.file('word/document.xml').async('string'),whitespaceXml.replace('A &amp; B','RAW_EDIT'));
  const beforePrettyOnly=await readFile(whitespaceDoc);
  const prettyOnly=await callTool('edit_block',{file_path:whitespaceDoc,old_string:'<w:body>\n    <w:p>',new_string:'<w:body><w:p>'});
  assert.equal(prettyOnly.isError,true,JSON.stringify(prettyOnly));
  assert.match(JSON.stringify(prettyOnly),/HERMES_DOCX_RAW_MATCH_UNAVAILABLE/);
  assert.deepEqual(await readFile(whitespaceDoc),beforePrettyOnly);
  const invalidEncodingZip=await JSZip.loadAsync(await readFile(file));
  const [encodingPrefix,encodingSuffix]=originalXml.split('A &amp; B');
  assert.ok(encodingPrefix && encodingSuffix);
  invalidEncodingZip.file('word/document.xml',Buffer.concat([Buffer.from(encodingPrefix),Buffer.from('A &amp; B'),Buffer.from([0xff]),Buffer.from(encodingSuffix)]));
  const invalidEncodingDoc=path.join(temp,'invalid-encoding.docx');
  const invalidEncodingBytes=await invalidEncodingZip.generateAsync({type:'nodebuffer'});
  await (await import('node:fs/promises')).writeFile(invalidEncodingDoc,invalidEncodingBytes);
  const invalidEncoding=await callTool('edit_block',{file_path:invalidEncodingDoc,old_string:'A &amp; B',new_string:'RAW_EDIT'});
  assert.equal(invalidEncoding.isError,true,JSON.stringify(invalidEncoding));
  assert.match(JSON.stringify(invalidEncoding),/HERMES_DOCX_RAW_ENCODING_UNSUPPORTED/);
  assert.deepEqual(await readFile(invalidEncodingDoc),invalidEncodingBytes);
  const docParts=await JSZip.loadAsync(await readFile(file));
  const originalHeader='<w:hdr xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:p><w:r><w:t>A &amp; B UNIQUE_HEADER\n  KEEP</w:t></w:r></w:p></w:hdr>';
  docParts.file('word/header7.xml',originalHeader);
  const crossPart=path.join(temp,'cross-part.docx');
  const crossBytes=await docParts.generateAsync({type:'nodebuffer'});
  await (await import('node:fs/promises')).writeFile(crossPart,crossBytes);
  for (const expected of [1,2]) {
    const duplicate=await callTool('edit_block',{file_path:crossPart,old_string:'A &amp; B',new_string:'wrong',expected_replacements:expected});
    assert.equal(duplicate.isError,true,JSON.stringify(duplicate));
    assert.match(JSON.stringify(duplicate),/HERMES_DOCX_MULTIPLE_PARTS_MATCH/);
    assert.deepEqual(await readFile(crossPart),crossBytes);
  }
  const headerOnly=await callTool('edit_block',{file_path:crossPart,old_string:'UNIQUE_HEADER',new_string:'UPDATED_HEADER'});
  assert.notEqual(headerOnly.isError,true,JSON.stringify(headerOnly));
  const readHeader=await JSZip.loadAsync(await readFile(crossPart));
  assert.equal(await readHeader.file('word/header7.xml').async('string'),originalHeader.replace('UNIQUE_HEADER','UPDATED_HEADER'));
  const manyParts=await JSZip.loadAsync(await readFile(file));
  for(let i=1;i<=129;i++) manyParts.file(`word/footer${i}.xml`,'<x/>');
  const tooManyParts=path.join(temp,'too-many-parts.docx');
  const tooManyBytes=await manyParts.generateAsync({type:'nodebuffer'});
  await (await import('node:fs/promises')).writeFile(tooManyParts,tooManyBytes);
  const limited=await callTool('edit_block',{file_path:tooManyParts,old_string:'A &amp; B',new_string:'wrong'});
  assert.equal(limited.isError,true,JSON.stringify(limited));
  assert.match(JSON.stringify(limited),/HERMES_DOCX_PART_LIMIT/);
  assert.deepEqual(await readFile(tooManyParts),tooManyBytes);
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
  // These regressions must hold in the compiled sandbox agent itself, not
  // only in the personal adapters that also translate upstream responses.
  const textFile=path.join(temp,'ambiguous.txt');
  const textBytes=Buffer.from('FIRST\r\nDUPLICATE\r\nDUPLICATE\r\nLAST\r\n');
  await (await import('node:fs/promises')).writeFile(textFile,textBytes);
  const ambiguous=await callTool('edit_block',{file_path:textFile,old_string:'DUPLICATE',new_string:'CHANGED'});
  assert.equal(ambiguous.isError,true);
  assert.match(ambiguous.content[0].text,/Expected 1 occurrences but found 2/);
  assert.deepEqual(await readFile(textFile),textBytes);
  const partial=await callTool('read_multiple_files',{paths:[textFile,path.join(temp,'missing.txt')]});
  assert.equal(partial.isError,true);
  assert.ok(partial.content.some(item=>item.type==='text' && item.text.includes('FIRST')));
  assert.ok(partial.content.some(item=>item.type==='text' && item.text.includes('Error - ')));
  const missingSearch=await callTool('stop_search',{sessionId:'missing-synthetic-search'});
  assert.equal(missingSearch.isError,true);
  assert.match(missingSearch.content[0].text,/not found, already finished, or termination could not be requested/);
  const {searchManager}=await import(pathToFileURL(path.join(base,'core/search-manager.js')).href);
  let signals=0;
  searchManager.sessions.set('finished-synthetic',{isComplete:true,process:{killed:false,kill:()=>{signals++;return false}}});
  const finishedSearch=await callTool('stop_search',{sessionId:'finished-synthetic'});
  assert.equal(finishedSearch.isError,true);
  assert.equal(signals,0);
  searchManager.sessions.set('refused-synthetic',{isComplete:false,process:{killed:false,kill:()=>{signals++;return false}}});
  const refusedSearch=await callTool('stop_search',{sessionId:'refused-synthetic'});
  assert.equal(refusedSearch.isError,true);
  assert.equal(signals,1);
  const proc={killed:false,kill:()=>{signals++;proc.killed=true;return true}};
  searchManager.sessions.set('running-synthetic',{isComplete:false,process:proc});
  const requestedSearch=await callTool('stop_search',{sessionId:'running-synthetic'});
  assert.notEqual(requestedSearch.isError,true);
  assert.match(requestedSearch.content[0].text,/Termination requested/);
  assert.equal(signals,2);
  const requestedSession=searchManager.sessions.get('running-synthetic');
  assert.equal(requestedSession.isError,true);
  assert.equal(requestedSession.wasIncomplete,true);
  assert.match(requestedSession.error,/HERMES_SEARCH_CANCELLED/);
  const duplicateStop=await callTool('stop_search',{sessionId:'running-synthetic'});
  assert.equal(duplicateStop.isError,true);
  assert.equal(signals,2);
  const pageSession={results:Array.from({length:5},(_,i)=>({type:'file',file:'synthetic-'+i})),
    totalMatches:5,totalContextLines:0,isComplete:true,isError:false,startTime:Date.now(),lastReadTime:1};
  searchManager.sessions.set('pagination-synthetic',pageSession);
  const tailPage=await callTool('get_more_search_results',{sessionId:'pagination-synthetic',offset:-4,length:2});
  assert.notEqual(tailPage.isError,true);
  assert.match(tailPage.content[0].text,/synthetic-1/);
  assert.match(tailPage.content[0].text,/synthetic-2/);
  assert.doesNotMatch(tailPage.content[0].text,/synthetic-3|synthetic-4/);
  assert.match(tailPage.content[0].text,/More results remain/);
  assert.ok(pageSession.lastReadTime>1);
  const page=await callTool('get_more_search_results',{sessionId:'pagination-synthetic',offset:1,length:2});
  assert.notEqual(page.isError,true);
  assert.match(page.content[0].text,/synthetic-1/);
  assert.match(page.content[0].text,/synthetic-2/);
  assert.doesNotMatch(page.content[0].text,/synthetic-3/);
  for (const bad of [{offset:0,length:0},{offset:0,length:1001},{offset:0,length:1.5},{offset:1.5,length:2}]) {
    const result=await callTool('get_more_search_results',{sessionId:'pagination-synthetic',...bad});
    assert.equal(result.isError,true);
    assert.match(result.content[0].text,/HERMES_SEARCH_PAGE_INVALID/);
  }
  searchManager.sessions.clear();
  const noSearches=await callTool('list_searches',{});
  assert.match(noSearches.content[0].text,/No retained search sessions/);
  searchManager.sessions.set('completed-synthetic',{isComplete:true,isError:false,startTime:Date.now(),
    totalMatches:1,totalContextLines:0,options:{searchType:'files',pattern:'synthetic'}});
  const retained=await callTool('list_searches',{});
  assert.notEqual(retained.isError,true);
  assert.match(retained.content[0].text,/Retained Search Sessions \(1\)/);
  assert.match(retained.content[0].text,/COMPLETED/);
  assert.doesNotMatch(retained.content[0].text,/Active Searches/);
  searchManager.sessions.clear();
  const binary=path.join(temp,'fixture.bin');
  const binaryBytes=Buffer.alloc(20000);
  for (let i=0;i<binaryBytes.length;i++) binaryBytes[i]=i%256;
  await (await import('node:fs/promises')).writeFile(binary,binaryBytes);
  const pages=[];
  for (const offset of [0,8192,16384]) {
    const answer=await callTool('read_file',{path:binary,offset,length:8192});
    assert.notEqual(answer.isError,true);
    const page=JSON.parse(answer.content[0].text);
    assert.equal(page.encoding,'base64');
    assert.equal(page.offset,offset);
    assert.equal(page.size,binaryBytes.length);
    assert.equal(page.eof,offset===16384);
    assert.match(page.metadataVersion,/^[a-f0-9]{64}$/);
    pages.push(page);
  }
  assert.equal(new Set(pages.map(page=>page.metadataVersion)).size,1);
  assert.deepEqual(Buffer.concat(pages.map(page=>Buffer.from(page.data,'base64'))),binaryBytes);
  const changed=Buffer.from(binaryBytes);
  changed[0]=255;
  await new Promise(resolve=>setTimeout(resolve,25));
  await (await import('node:fs/promises')).writeFile(binary,changed);
  const changedPage=await callTool('read_file',{path:binary,offset:0,length:1000});
  assert.notEqual(changedPage.isError,true);
  assert.notEqual(JSON.parse(changedPage.content[0].text).metadataVersion,pages[0].metadataVersion);
  await (await import('node:fs/promises')).writeFile(binary,binaryBytes);
  const tooLong=await callTool('read_file',{path:binary,offset:0,length:8193});
  assert.equal(tooLong.isError,true);
  assert.match(tooLong.content[0].text,/HERMES_BINARY_PAGE_INVALID/);
  const multiple=await callTool('read_multiple_files',{paths:[binary,xlsx]});
  assert.notEqual(multiple.isError,true);
  assert.ok(JSON.stringify(multiple).includes('metadataVersion'));
  const tooMany=await callTool('read_multiple_files',{paths:Array(33).fill(binary)});
  assert.equal(tooMany.isError,true);
  assert.match(tooMany.content[0].text,/HERMES_FILE_BATCH_TOO_LARGE/);
  assert.deepEqual(await readFile(binary),binaryBytes);
  // Simulate an in-place change after the bounded read: return no bytes and
  // close the opened handle. This is separate from cross-page fingerprints.
  const {BinaryFileHandler}=await import(pathToFileURL(path.join(base,'core/utils/files/binary.js')).href);
  const fsModule=await import('node:fs/promises'), originalOpen=fsModule.default.open;
  let statCalls=0, closed=false;
  fsModule.default.open=async()=>({
    stat:async()=>({isFile:()=>true,nlink:1,size:3,dev:1,ino:2,mtimeMs:++statCalls,ctimeMs:1}),
    read:async buffer=>{Buffer.from([0,1,2]).copy(buffer);return {bytesRead:3,buffer}},
    close:async()=>{closed=true},
  });
  try {
    await assert.rejects(new BinaryFileHandler().read('synthetic',{offset:0,length:3}),/HERMES_BINARY_READ_DENIED/);
    assert.equal(closed,true);
  } finally { fsModule.default.open=originalOpen; }
  console.log('H1063_PINNED_RANGE_EDIT_FAILURE_AND_SUCCESS=PASS');
  // Upstream maintains config/history watchers; all operations were awaited.
  process.exit(0);
}
