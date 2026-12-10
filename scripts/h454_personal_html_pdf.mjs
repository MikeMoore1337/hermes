// Render HTML in a headless browser; all project resources are authorized by
// the calling adapter and served from memory, never accessed by the browser.
import path from 'node:path';
import { createRequire } from 'node:module';
import { fileURLToPath, pathToFileURL } from 'node:url';

const requireBundle = createRequire(new URL('../bundle/package.json', import.meta.url));
const ORIGIN = 'https://hermes-pdf.invalid';
const MAX_RESOURCE = 5 * 1024 * 1024;
const types = new Map([
  ['.png', 'image/png'], ['.jpg', 'image/jpeg'], ['.jpeg', 'image/jpeg'],
  ['.gif', 'image/gif'], ['.webp', 'image/webp'], ['.svg', 'image/svg+xml'],
  ['.css', 'text/css'], ['.woff', 'font/woff'], ['.woff2', 'font/woff2'],
  ['.ttf', 'font/ttf'], ['.otf', 'font/otf'],
]);

function resourcePath(url) {
  const parsed = new URL(url);
  if (parsed.origin !== ORIGIN || parsed.username || parsed.password || parsed.search || /%2f|%5c/i.test(parsed.pathname))
    throw new Error('H454_PDF_RESOURCE_DENIED');
  let value = decodeURIComponent(parsed.pathname);
  if (process.platform === 'win32') {
    if (!/^\/[A-Za-z]:\//.test(value)) throw new Error('H454_PDF_RESOURCE_DENIED');
    value = value.slice(1).replaceAll('/', '\\');
  }
  if (!path.isAbsolute(value)) throw new Error('H454_PDF_RESOURCE_DENIED');
  return value;
}

function rewriteWindowsPaths(html) {
  if (process.platform !== 'win32') return html;
  const toUrl = value => ORIGIN + pathToFileURL(path.win32.normalize(value)).pathname;
  return html
    .replace(/\b(src|href)\s*=\s*(["'])([a-z]:[\\/][^"']*)\2/gi,
      (_match, key, quote, value) => `${key}=${quote}${toUrl(value)}${quote}`)
    .replace(/url\(\s*(["'])([a-z]:[\\/][^"']*)\1\s*\)/gi,
      (_match, quote, value) => `url(${quote}${toUrl(value)}${quote})`);
}

export async function renderHtmlPdf(value, base, pageLayout, authorize, boundedRead, PDFDocument) {
  if (typeof authorize !== 'function' || typeof boundedRead !== 'function') throw new Error('H454_PDF_RESOURCE_DENIED');
  const binary = fileURLToPath(new URL(process.platform === 'win32'
    ? '../browser/chrome-headless-shell-win64/chrome-headless-shell.exe'
    : '../browser/chrome-headless-shell-linux64/chrome-headless-shell', import.meta.url));
  const { default: puppeteer } = await import(pathToFileURL(requireBundle.resolve('puppeteer-core')).href);
  const browserEnv = {};
  for (const key of ['PATH', 'HOME', 'TEMP', 'TMP', 'TMPDIR', 'SYSTEMROOT', 'SystemRoot',
    'WINDIR', 'USERPROFILE', 'LOCALAPPDATA', 'LANG', 'LC_ALL']) {
    if (typeof process.env[key] === 'string') browserEnv[key] = process.env[key];
  }
  // The Windows adapter's trusted launcher supplies its writable state root;
  // the restricted process cannot use the owner's general temporary folder.
  if (process.platform === 'win32' && path.isAbsolute(process.env.BRC_HOME ?? '')) {
    browserEnv.TEMP = process.env.BRC_HOME;
    browserEnv.TMP = process.env.BRC_HOME;
  }
  if (process.platform === 'linux') browserEnv.LD_LIBRARY_PATH = fileURLToPath(new URL('../browser/noble-libs/usr/lib/x86_64-linux-gnu', import.meta.url));
  // The adapter already runs inside a PSEC job or a bubblewrap namespace.
  // Nested Chrome sandboxing cannot start inside either outer boundary.
  const args = ['--disable-background-networking', '--disable-extensions', '--disable-gpu', '--no-first-run', '--no-sandbox'];
  if (process.platform === 'linux') args.push('--disable-dev-shm-usage');
  const browser = await puppeteer.launch({ executablePath: binary, headless: 'shell', pipe: true,
    timeout: 8000, env: browserEnv, args });
  let rejected = false, count = 0, bytes = 0;
  try {
    const page = await browser.newPage();
    await page.setJavaScriptEnabled(false);
    await page.setRequestInterception(true);
    page.on('console', message => {
      if (message.type() === 'error' && /content security policy|not allowed to load local resource/i.test(message.text())) rejected = true;
    });
    page.on('request', request => {
      void (async () => {
        try {
          if (++count > 32) throw new Error('resource count');
          if (/^data:(?:image\/(?:png|jpeg|gif|webp)|font\/(?:woff2?|ttf|otf));base64,[a-z0-9+/=]+$/i.test(request.url())) {
            await request.continue();
            return;
          }
          const file = resourcePath(request.url());
          const contentType = types.get(path.extname(file).toLowerCase());
          if (!contentType) throw new Error('resource type');
          await authorize(file);
          const body = await boundedRead(file, MAX_RESOURCE);
          bytes += body.length;
          if (bytes > 8 * 1024 * 1024) throw new Error('resource bytes');
          await request.respond({ status: 200, contentType, body });
        } catch {
          rejected = true;
          try { await request.abort('blockedbyclient'); } catch { /* already closed */ }
        }
      })();
    });
    const MarkdownIt = requireBundle('markdown-it');
    const html = rewriteWindowsPaths(new MarkdownIt({ html: true, linkify: false }).render(value));
    const directory = new URL('.', pathToFileURL(base));
    const baseUrl = ORIGIN + directory.pathname;
    const policy = "default-src 'none'; img-src https: data:; style-src 'unsafe-inline' https:; font-src https: data:;";
    const document = `<!doctype html><html><head><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="${policy}"><base href="${baseUrl}"></head><body>${html}</body></html>`;
    await page.setContent(document, { waitUntil: 'load', timeout: 8000 });
    const brokenImage = await page.evaluate(() => [...document.images].some(image => !image.complete || !image.naturalWidth));
    if (brokenImage) rejected = true;
    if (rejected) throw new Error('H454_PDF_RESOURCE_DENIED');
    const inches = points => `${points / 72}in`;
    const pdf = await page.pdf({ width: inches(pageLayout.width), height: inches(pageLayout.height),
      margin: { top: inches(pageLayout.top), right: inches(pageLayout.right),
        bottom: inches(pageLayout.bottom), left: inches(pageLayout.left) }, printBackground: true,
      ...pageLayout.printOptions, timeout: 8000 });
    if (rejected || pdf.length > 8 * 1024 * 1024) throw new Error('H454_PDF_TOO_LARGE');
    const result = await PDFDocument.load(pdf);
    if (result.getPageCount() > 100) throw new Error('H454_PDF_TOO_LARGE');
    if (result.getPages().some(page => page.getWidth() < 143 || page.getHeight() < 143 ||
        page.getWidth() > 2001 || page.getHeight() > 2001)) throw new Error('H454_PDF_OPTIONS_UNSUPPORTED');
    return result;
  } finally { await browser.close(); }
}
