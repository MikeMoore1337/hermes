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
const { PDFDocument, PDFName, PDFDict, PDFArray, PDFRawStream, decodePDFRawStream } = requireBundle('pdf-lib');
const { extractText, extractTextItems } = requireBundle('unpdf');
const directory = await mkdtemp(path.join(os.tmpdir(), 'h454-pdf-format-'));
const rich = path.join(directory, 'rich.pdf');
const plain = path.join(directory, 'plain.pdf');
const remote = path.join(directory, 'remote.pdf');
const modified = path.join(directory, 'modified.pdf');
const embedded = path.join(directory, 'embedded.pdf');
const invalid = path.join(directory, 'invalid.pdf');
const embeddedEdit = path.join(directory, 'embedded-edit.pdf');
const rangeFile = path.join(directory, 'range.pdf');
const cssPageFile = path.join(directory, 'css-page.pdf');
const scaleFile = path.join(directory, 'scale.pdf');
const normalScaleFile = path.join(directory, 'normal-scale.pdf');
const backgroundFile = path.join(directory, 'background.pdf');
const noBackgroundFile = path.join(directory, 'no-background.pdf');
const rangeEdit = path.join(directory, 'range-edit.pdf');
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
  const twoPages = '<p>PAGEONE</p><div style="page-break-before:always"></div><p>PAGETWO</p>';
  await createPersonalPdf({path: rangeFile, content: twoPages,
    options: {pdf_options: {pageRanges: '2', printBackground: false}}}, allow);
  const ranged = await extractText(new Uint8Array(await readFile(rangeFile)), {mergePages: true});
  assert.equal(ranged.totalPages, 1);
  assert.ok(ranged.text.includes('PAGETWO') && !ranged.text.includes('PAGEONE'));
  await createPersonalPdf({path: rich, outputPath: rangeEdit,
    content: [{type: 'insert', pageIndex: 1, markdown: twoPages, pdfOptions: {pageRanges: '2'}}]}, allow);
  const editedRange = await extractText(new Uint8Array(await readFile(rangeEdit)), {mergePages: true});
  assert.equal(editedRange.totalPages, 2);
  assert.ok(editedRange.text.includes('PAGETWO') && !editedRange.text.includes('PAGEONE'));
  await createPersonalPdf({path: cssPageFile,
    content: '<style>@page { size: 4in 5in; margin: 0 }</style><p>CSSPAGE</p>',
    options: {pdf_options: {preferCSSPageSize: true}}}, allow);
  const cssPage = (await PDFDocument.load(await readFile(cssPageFile))).getPages()[0];
  assert.ok(Math.abs(cssPage.getWidth() - 288) < 1 && Math.abs(cssPage.getHeight() - 360) < 1);
  for (const [file, scale] of [[scaleFile, 0.5], [normalScaleFile, 1]])
    await createPersonalPdf({path: file, content: 'Scale marker', options: {pdf_options: {scale}}}, allow);
  const scaledItems = await extractTextItems(new Uint8Array(await readFile(scaleFile)));
  const normalItems = await extractTextItems(new Uint8Array(await readFile(normalScaleFile)));
  const small = scaledItems.items[0].find(item => item.str.includes('Scale marker'));
  const normal = normalItems.items[0].find(item => item.str.includes('Scale marker'));
  assert.ok(small && normal && small.fontSize < normal.fontSize * 0.6);
  for (const [file, printBackground] of [[backgroundFile, true], [noBackgroundFile, false]])
    await createPersonalPdf({path: file, content: '<div style="background:#ff0000;width:100px;height:100px">COLOR</div>',
      options: {pdf_options: {printBackground}}}, allow);
  async function pageOperators(file) {
    const pdf = await PDFDocument.load(await readFile(file));
    const contents = pdf.getPages()[0].node.Contents();
    const streams = contents instanceof PDFArray ? contents.asArray().map(ref => pdf.context.lookup(ref)) : [contents];
    return streams.filter(stream => stream instanceof PDFRawStream)
      .map(stream => Buffer.from(decodePDFRawStream(stream).decode()).toString('latin1')).join('\n');
  }
  assert.match(await pageOperators(backgroundFile), /1 0 0 rg/);
  assert.doesNotMatch(await pageOperators(noBackgroundFile), /1 0 0 rg/);
  await assert.rejects(createPersonalPdf({path: invalid,
    content: '<style>@page { size: 40in 40in }</style><p>TOO LARGE</p>',
    options: {pdf_options: {preferCSSPageSize: true}}}, allow), /H454_PDF_/);
  for (const options of [{scale: 0}, {scale: 3}, {pageRanges: '0'}, {pageRanges: '2-1'},
                         {preferCSSPageSize: 'yes'}, {printBackground: 1}])
    await assert.rejects(createPersonalPdf({path: invalid, content: 'x', options: {pdf_options: options}}, allow),
      /H454_PDF_/);
  await assert.rejects(createPersonalPdf({path: remote, content: '**Bold** ![x](https://example.com/x.png)'}, allow),
    /H454_PDF_/);
  process.stdout.write('H454_PDF_FORMAT_AND_PRINT_OPTIONS=PASS\n');
} finally {
  for (const file of [rich, plain, remote, modified, embedded, invalid, embeddedEdit,
                      rangeFile, cssPageFile, scaleFile, normalScaleFile, backgroundFile, noBackgroundFile, rangeEdit]) {
    try { await unlink(file); } catch (error) { if (error.code !== 'ENOENT') throw error; }
  }
  await rmdir(directory);
}
