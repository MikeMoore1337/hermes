// Exercise the browser-free PDF path against a separately staged runtime.
import assert from 'node:assert/strict';
import { mkdtemp, readFile, rmdir, unlink } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { createRequire } from 'node:module';
import { pathToFileURL } from 'node:url';

if (!process.argv[2]) throw Error('A staged personal runtime path is required');
const runtime = path.resolve(process.argv[2]);
const { createPersonalPdf } = await import(pathToFileURL(path.join(runtime, 'scripts/h454_personal_pdf.mjs')).href);
const requireBundle = createRequire(path.join(runtime, 'bundle/package.json'));
const { PDFDocument } = requireBundle('pdf-lib');
const { extractText } = requireBundle('unpdf');
const directory = await mkdtemp(path.join(os.tmpdir(), 'h454-pdf-plain-'));
const [originalPath, insertedPath, deletedPath] = ['original.pdf', 'inserted.pdf', 'deleted.pdf']
  .map(name => path.join(directory, name));
const allow = async file => assert.equal(path.dirname(path.resolve(file)), directory);
const text = async file => (await extractText(new Uint8Array(await readFile(file)), { mergePages: true })).text;

try {
  const content = Array.from({ length: 160 }, (_, index) => `Строка ${index} synthetic`).join('\n');
  await createPersonalPdf({ path: originalPath, content }, allow);
  const original = await readFile(originalPath);
  const originalPages = (await PDFDocument.load(original)).getPageCount();
  assert.ok(originalPages >= 2);
  const originalText = await text(originalPath);
  assert.ok(originalText.includes('Строка 0 synthetic'));
  assert.ok(originalText.includes('Строка 159 synthetic'));

  await createPersonalPdf({ path: originalPath, outputPath: insertedPath,
    content: [{ type: 'insert', pageIndex: 1, markdown: 'Вставленная страница' }] }, allow);
  assert.deepEqual(await readFile(originalPath), original);
  assert.equal((await PDFDocument.load(await readFile(insertedPath))).getPageCount(), originalPages + 1);
  assert.ok((await text(insertedPath)).includes('Вставленная страница'));

  await createPersonalPdf({ path: insertedPath, outputPath: deletedPath,
    content: [{ type: 'delete', pageIndexes: [1] }] }, allow);
  assert.equal((await PDFDocument.load(await readFile(deletedPath))).getPageCount(), originalPages);
  assert.ok(!(await text(deletedPath)).includes('Вставленная страница'));
  process.stdout.write(`H454_PLAIN_PDF_CREATE_INSERT_DELETE=PASS pages=${originalPages}\n`);
} finally {
  for (const file of [originalPath, insertedPath, deletedPath]) {
    try { await unlink(file); } catch (error) { if (error.code !== 'ENOENT') throw error; }
  }
  await rmdir(directory);
}
