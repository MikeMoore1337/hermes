// Run against a staged personal runtime with its pinned browser and dependencies.
import assert from 'node:assert/strict';
import { mkdtemp, readFile, rmdir, unlink } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { createRequire } from 'node:module';
import { pathToFileURL } from 'node:url';

const runtime = path.resolve(process.argv[2] ?? '');
const { createPersonalPdf, personalPdfPaths } = await import(pathToFileURL(path.join(runtime, 'scripts/h454_personal_pdf.mjs')).href);
const requireBundle = createRequire(path.join(runtime, 'bundle/package.json'));
const { PDFDocument, PDFName, PDFDict } = requireBundle('pdf-lib');
const { extractText } = requireBundle('unpdf');
const directory = await mkdtemp(path.join(os.tmpdir(), 'h454-pdf-format-'));
const rich = path.join(directory, 'rich.pdf');
const plain = path.join(directory, 'plain.pdf');
const remote = path.join(directory, 'remote.pdf');
const modified = path.join(directory, 'modified.pdf');
const embedded = path.join(directory, 'embedded.pdf');
const invalid = path.join(directory, 'invalid.pdf');
const embeddedEdit = path.join(directory, 'embedded-edit.pdf');
const allow = async file => assert.equal(path.dirname(path.resolve(file)), directory);
try {
  await createPersonalPdf({path: rich, content:
    '# Markdown heading\n\n**Bold sample** and *italic sample* with `code`.\n\n| Item | Value |\n| --- | --- |\n| Alpha | Beta |'}, allow);
  await createPersonalPdf({path: plain, content: 'Plain Unicode: Привет'}, allow);
  const bytes = await readFile(rich);
  const doc = await PDFDocument.load(bytes);
  const fonts = doc.getPages()[0].node.Resources().lookup(PDFName.of('Font'), PDFDict);
  assert.ok(fonts.keys().length >= 2, 'Markdown emphasis should produce distinct fonts');
  const extracted = await extractText(new Uint8Array(bytes), {mergePages: true});
  for (const word of ['Markdown heading', 'Bold sample', 'italic sample', 'Alpha', 'Beta'])
    assert.ok(extracted.text.includes(word), `missing rendered text: ${word}`);
  assert.equal((await readFile(plain)).subarray(0, 5).toString(), '%PDF-');
  await createPersonalPdf({path: rich, outputPath: modified,
    content: [{type: 'insert', pageIndex: 1, markdown: '**Inserted bold**'}]}, allow);
  assert.deepEqual(await readFile(rich), bytes, 'modifying PDF must preserve the original');
  const modifiedText = await extractText(new Uint8Array(await readFile(modified)), {mergePages: true});
  assert.ok(modifiedText.text.includes('Inserted bold'));
  assert.equal(modifiedText.totalPages, 2);
  const png = 'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAIAAACQd1PeAAAADElEQVR4nGP4z8AAAAMBAQDJ/pLvAAAAAElFTkSuQmCC';
  const paddedPng = Buffer.concat([Buffer.from(png, 'base64'), Buffer.alloc(2048)]).toString('base64');
  const embeddedArgs = {path: embedded, content: `![red pixel](data:image/png;base64,${paddedPng})`};
  assert.deepEqual(personalPdfPaths(embeddedArgs), [embedded, embedded]);
  await createPersonalPdf(embeddedArgs, allow);
  const imageDoc = await PDFDocument.load(await readFile(embedded));
  const images = imageDoc.getPages()[0].node.Resources().lookup(PDFName.of('XObject'), PDFDict);
  assert.ok(images.keys().length >= 1, 'embedded Markdown image must appear in the PDF');
  await createPersonalPdf({path: rich, outputPath: embeddedEdit,
    content: [{type: 'insert', pageIndex: 1, markdown: `![red pixel](data:image/png;base64,${png})`}]}, allow);
  const insertedImageDoc = await PDFDocument.load(await readFile(embeddedEdit));
  assert.ok(insertedImageDoc.getPages()[1].node.Resources().lookup(PDFName.of('XObject'), PDFDict).keys().length >= 1);
  await assert.rejects(createPersonalPdf({path: invalid, content: '![x](data:image/png;base64,abc)'}, allow),
    /H454_PDF_/);
  await assert.rejects(createPersonalPdf({path: invalid, content: '![x](data:image/png;base64,YQ==)'}, allow),
    /H454_PDF_/);
  await assert.rejects(createPersonalPdf({path: invalid, content: '![x](data:image/svg+xml;base64,PHN2Zz4=)'}, allow),
    /H454_PDF_/);
  await assert.rejects(createPersonalPdf({path: remote, content: '**Bold** ![x](https://example.com/x.png)'}, allow),
    /H454_PDF_/);
  process.stdout.write('H454_RICH_AND_EMBEDDED_PDF=PASS\n');
} finally {
  for (const file of [rich, plain, remote, modified, embedded, invalid, embeddedEdit]) {
    try { await unlink(file); } catch (error) { if (error.code !== 'ENOENT') throw error; }
  }
  await rmdir(directory);
}
