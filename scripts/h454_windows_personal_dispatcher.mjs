// Local stdio adapter for an owner-configured Windows Commander bundle.
// A trusted parent owns the authenticated transport and supplies the roots;
// this process never receives a relay bearer or opens a network listener.
import path from 'node:path';
import { lstat, realpath } from 'node:fs/promises';
import { createInterface } from 'node:readline';
import { pathToFileURL } from 'node:url';
import { createRequire } from 'node:module';
import { open } from 'node:fs/promises';

const wireWrite = process.stdout.write.bind(process.stdout);
process.stdout.write = () => true;
console.log = () => {};
console.error = () => {};
const MAX_FRAME = 1024 * 1024;
const allowed = new Set([
  'read_file', 'read_multiple_files', 'write_file', 'write_pdf', 'edit_block',
  'create_directory', 'list_directory', 'move_file', 'get_file_info',
  'start_search', 'get_more_search_results', 'stop_search', 'list_searches',
  'start_process', 'read_process_output', 'interact_with_process',
  'force_terminate', 'list_sessions',
]);
const blocked = new Set(['.git', '.hg', '.svn', '.ssh', '.aws', '.gnupg', '.kube', '.artifacts',
  '.terraform', '.next', '.cache', 'node_modules', '__pycache__', 'vault', '.vault',
  'private-vault', 'secrets', '.secrets', 'credentials', '.env', '.env.local', '.env.production']);
const sensitive = /^\.?(?:secrets?|credentials?|tokens?|passwords?|api[-_]?keys?|service[-_]?accounts?|private[-_]?keys?|config[._-]local)(?:[._-]|$)/i;
const reserved = /^(?:con|prn|aux|nul|conin\$|conout\$|com[1-9¹²³]|lpt[1-9¹²³])(?:\..*)?$/i;
let terminalManager;

function checkZipDirectoryBounds(bytes) {
  // Reject ZIP64, split archives and excessive entry counts before PizZip
  // allocates its per-entry objects. EOCD is within the last 65557 bytes.
  const minimum = Math.max(0, bytes.length - 65557);
  for (let i = bytes.length - 22; i >= minimum; i--) {
    if (bytes.readUInt32LE(i) !== 0x06054b50 || i + 22 + bytes.readUInt16LE(i + 20) !== bytes.length) continue;
    const disk = bytes.readUInt16LE(i + 4), centralDisk = bytes.readUInt16LE(i + 6);
    const diskCount = bytes.readUInt16LE(i + 8), count = bytes.readUInt16LE(i + 10);
    const centralSize = bytes.readUInt32LE(i + 12), centralOffset = bytes.readUInt32LE(i + 16);
    if (disk || centralDisk || count < 1 || count > 4096 || diskCount !== count ||
        centralOffset + centralSize !== i) break;
    let cursor = centralOffset, actual = 0;
    while (cursor < i) {
      if (cursor + 46 > i || bytes.readUInt32LE(cursor) !== 0x02014b50) break;
      cursor += 46 + bytes.readUInt16LE(cursor + 28) + bytes.readUInt16LE(cursor + 30) + bytes.readUInt16LE(cursor + 32);
      if (++actual > count || cursor > i) break;
    }
    if (cursor !== i || actual !== count) break;
    return;
  }
  throw Error('H454_PERSONAL_EXCEL_INSPECTION_DENIED');
}

// Inspect the existing workbook before dispatch. This recognizes common VBA
// and XLM archive parts; it is not a guarantee that ExcelJS preserves every
// other workbook feature or that an independent writer cannot race us.
async function checkExistingWorkbook(name, args, entry) {
  const target = name === 'write_file' ? args.path : name === 'edit_block' ? args.file_path : null;
  if (typeof target !== 'string' || !/\.xlsx$/i.test(target)) return;
  let file;
  try {
    try { file = await open(target, 'r'); }
    catch (error) { if (error.code === 'ENOENT') return; throw error; }
    const stat = await file.stat();
    if (!stat.isFile() || stat.nlink !== 1 || stat.size < 1 || stat.size > 10 * 1024 * 1024)
      throw Error('H454_PERSONAL_EXCEL_INSPECTION_DENIED');
    const bytes = Buffer.alloc(stat.size);
    let position = 0;
    while (position < bytes.length) {
      const {bytesRead} = await file.read(bytes, position, bytes.length - position, position);
      if (!bytesRead) throw Error('H454_PERSONAL_EXCEL_INSPECTION_DENIED');
      position += bytesRead;
    }
    const after = await file.stat();
    if (bytes.length !== stat.size || after.size !== stat.size || after.mtimeMs !== stat.mtimeMs)
      throw Error('H454_PERSONAL_EXCEL_INSPECTION_DENIED');
    checkZipDirectoryBounds(bytes);
    const PizZip = createRequire(entry)('pizzip');
    const entries = Object.keys(new PizZip(bytes).files);
    if (entries.length > 4096 || entries.some(item => /^(?:xl\/vba[^/]*\.bin|xl\/macrosheets\/)/i.test(item)))
      throw Error('H454_PERSONAL_EXCEL_INSPECTION_DENIED');
  } catch {
    throw Error('H454_PERSONAL_EXCEL_INSPECTION_DENIED');
  } finally { if (file) await file.close(); }
}

function send(value) {
  const text = JSON.stringify(value);
  if (Buffer.byteLength(text, 'utf8') > MAX_FRAME) throw new Error('FRAME_TOO_LARGE');
  wireWrite(text + '\n');
}

function normalizeToolOutcome(name, result, args) {
  if (name === 'read_file' && Array.isArray(result?.content) && result.content.length === 1 &&
      result.content[0]?.type === 'text' && typeof result.content[0].text === 'string' &&
      (result.content[0].text.startsWith('Cannot read binary file as text: ') ||
       result.content[0].text.startsWith('Error in read_file: Cannot read binary file as text: ')) &&
      result.content[0].text.includes('\n\nUse start_process'))
    return { ...result, isError:true, content:[{type:'text',text:'H454_PERSONAL_UNSUPPORTED_BINARY_READ'}] };
  if (result?.isError === true && name !== 'read_multiple_files') return result;
  if (name === 'read_multiple_files') {
    const summary = Array.isArray(result?.content) ? result.content[0] : null;
    if (!summary || summary.type !== 'text' || typeof summary.text !== 'string' || !Array.isArray(args.paths))
      return { ...result, isError:true };
    let failed = result?.isError === true || args.paths.some(file => {
      if (typeof file !== 'string') return true;
      const prefix = file + ': Error - ';
      return summary.text.startsWith(prefix) || summary.text.includes('\n' + prefix);
    });
    let summaryText = summary.text;
    for (const file of args.paths) {
      const prefix = file + ': Error - Cannot read binary file as text: ';
      const start = summaryText.startsWith(prefix) ? 0 : summaryText.indexOf('\n' + prefix) + 1;
      const trailer = '\n\nThe read_file tool only handles text files, images, and Excel files.';
      const end = start >= 0 && summaryText.startsWith(prefix, start) ? summaryText.indexOf(trailer, start) : -1;
      if (end >= 0) summaryText = summaryText.slice(0,start) + file + ': Error - H454_PERSONAL_UNSUPPORTED_BINARY_READ' +
        summaryText.slice(end + trailer.length);
    }
    const content = result.content.map((item,index) => {
      if (index === 0) return {...item,text:summaryText};
      if (item?.type !== 'text' || typeof item.text !== 'string') return item;
      for (const file of args.paths) {
        const header = '\n--- ' + file + ' contents: ---\n';
        if (item.text.startsWith(header + 'Cannot read binary file as text: ') &&
            item.text.includes('\n\nUse start_process')) {
          failed = true;
          return {...item,text:header + 'H454_PERSONAL_UNSUPPORTED_BINARY_READ'};
        }
      }
      return item;
    });
    return failed ? { ...result, isError:true, content } : result;
  }
  if (name === 'list_directory') {
    const summary = Array.isArray(result?.content) ? result.content[0] : null;
    if (!summary || summary.type !== 'text' || typeof summary.text !== 'string' ||
        /(?:^|\n)\[(?:NOT_FOUND|DENIED)\] /.test(summary.text)) return { ...result, isError:true };
    return result;
  }
  if (name !== 'edit_block' || !Array.isArray(result?.content)) return result;
  const prefixes = ['Exact match not found, but found a similar text with ',
    'Search content not found in ', 'Empty search strings are not allowed.'];
  const failed = result.content.some(item => item?.type === 'text' && typeof item.text === 'string' &&
    (prefixes.some(prefix => item.text.startsWith(prefix)) ||
      /^Expected \d+ occurrences but found \d+ in /.test(item.text)));
  if (!failed) return result;
  return { ...result, isError:true, content:result.content.map(item =>
    item?.type === 'text' && typeof item.text === 'string' ? { ...item, text:item.text.replace(
      /\n\nLog entry saved for analysis\. Use the following command to check the log:\nCheck log: [^\n]*/,
      '\n\nLocal fuzzy-search logging is disabled for personal devices.') } : item) };
}

function cleanAbsolute(value) {
  if (typeof value !== 'string' || value.length > 2048 || !/^[A-Za-z]:[\\/]/.test(value)) throw new Error('PATH_DENIED');
  const trimmed = value.replace(/[\\/]+$/, '');
  if (trimmed.length <= 2) throw new Error('PATH_DENIED');
  const parts = trimmed.slice(3).split(/[\\/]/);
  if (parts.some(part => !part || part === '.' || part === '..' || /[<>:"|?*\x00-\x1f]/.test(part)
      || /[ .]$/.test(part) || reserved.test(part))) throw new Error('PATH_DENIED');
  return path.win32.normalize(trimmed);
}

function under(root, value) {
  const a = root.toLowerCase();
  const b = value.toLowerCase();
  return b === a || b.startsWith(a + '\\');
}

function checkComponents(root, value) {
  if (!under(root, value)) throw new Error('PATH_DENIED');
  const relative = value.slice(root.length).replace(/^\\/, '');
  if (relative.split('\\').some(part => {
    const lower = part.toLowerCase();
    return blocked.has(lower) || lower.startsWith('.env.') || sensitive.test(lower)
      || ['.pem', '.key', '.pfx', '.p12', '.kdbx'].some(suffix => lower.endsWith(suffix));
  })) throw new Error('PATH_DENIED');
}

async function canonicalExistingAncestor(value) {
  let current = value;
  const rest = [];
  while (true) {
    try { return path.win32.join(await realpath(current), ...rest); }
    catch (error) {
      if (error.code !== 'ENOENT') throw error;
      const parent = path.win32.dirname(current);
      if (parent === current) throw new Error('PATH_DENIED');
      rest.unshift(path.win32.basename(current));
      current = parent;
    }
  }
}

async function checkPath(value, roots) {
  const requested = cleanAbsolute(value);
  const root = roots.find(item => under(item, requested));
  if (!root) throw new Error('PATH_DENIED');
  checkComponents(root, requested);
  const resolved = cleanAbsolute(await canonicalExistingAncestor(requested));
  checkComponents(root, resolved);
  try {
    const info = await lstat(requested);
    if (info.isSymbolicLink() || (info.isFile() && info.nlink !== 1)) throw new Error('PATH_DENIED');
  } catch (error) {
    if (error.code !== 'ENOENT') throw error;
  }
}

function checkedExcelRange(range, rows) {
  const bang = range.indexOf('!');
  if (bang < 0) return range; // upstream's whole-sheet mode
  if (bang === 0 || range.indexOf('!',bang+1) >= 0) throw new Error('H454_PERSONAL_RANGE_CONTENT_INVALID');
  const cells = range.slice(bang+1).toUpperCase();
  const match = /^([A-Z]{1,3})([1-9]\d{0,6})(?::([A-Z]{1,3})([1-9]\d{0,6}))?$/.exec(cells);
  if (!match) throw new Error('H454_PERSONAL_RANGE_CONTENT_INVALID');
  const column = value => [...value].reduce((n,ch) => n*26+ch.charCodeAt(0)-64,0);
  const firstRow=Number(match[2]), firstCol=column(match[1]);
  const lastRow=match[4] ? Number(match[4]) : firstRow, lastCol=match[3] ? column(match[3]) : firstCol;
  if (lastRow < firstRow || lastCol < firstCol || lastRow > 1048576 || lastCol > 16384 ||
      rows.length > lastRow-firstRow+1 || rows.some(row=>row.length > lastCol-firstCol+1))
    throw new Error('H454_PERSONAL_RANGE_EXCEEDED');
  return range.slice(0,bang+1) + cells;
}

async function authorize(name, args, roots) {
  if (!allowed.has(name) || !args || typeof args !== 'object' || Array.isArray(args)) throw new Error('CALL_DENIED');
  const modifiedPath = name === 'write_file' ? args.path : name === 'edit_block' ? args.file_path : null;
  if (typeof modifiedPath === 'string' && /\.(?:xls|xlsm|xlsb|xltm|xlam)$/i.test(modifiedPath))
    throw new Error('H454_PERSONAL_EXCEL_FORMAT_UNSUPPORTED');
  if (name === 'edit_block' && typeof args.range === 'string' && args.range !== '') {
    if (typeof modifiedPath === 'string' && /\.docx$/i.test(modifiedPath))
      throw new Error('H454_PERSONAL_RANGE_EDIT_UNSUPPORTED');
    if (typeof modifiedPath === 'string' && /\.xlsx$/i.test(modifiedPath)) {
      let rows = args.content;
      if (typeof rows === 'string') { try { rows = JSON.parse(rows); } catch { throw new Error('H454_PERSONAL_RANGE_CONTENT_INVALID'); } }
      if (!Array.isArray(rows) || !rows.length || rows.some(row => !Array.isArray(row) || !row.length))
        throw new Error('H454_PERSONAL_RANGE_CONTENT_INVALID');
      args = {...args,range:checkedExcelRange(args.range,rows)};
    }
  }
  let paths = [];
  if (['read_file', 'write_file', 'create_directory', 'list_directory', 'get_file_info', 'start_search'].includes(name)) paths = [args.path];
  if (name === 'read_multiple_files') paths = args.paths;
  if (name === 'edit_block') paths = [args.file_path];
  if (name === 'move_file') paths = [args.source, args.destination];
  if (name === 'write_pdf') paths = (await import('./h454_personal_pdf.mjs')).personalPdfPaths(args);
  if (!Array.isArray(paths) || paths.length > 32) throw new Error('CALL_DENIED');
  if (name === 'read_file' && args.isUrl === true) throw new Error('CALL_DENIED');
  if (name === 'list_directory' && args.depth !== undefined && args.depth !== 1) throw new Error('CALL_DENIED');
  if (name === 'start_search') {
    const keys = new Set(['path', 'pattern', 'searchType', 'filePattern', 'ignoreCase', 'maxResults',
      'includeHidden', 'contextLines', 'timeout_ms', 'earlyTermination', 'literalSearch', 'origin']);
    if (Object.keys(args).some(key => !keys.has(key)) || typeof args.pattern !== 'string'
        || !args.pattern.length || args.pattern.length > 256 || args.pattern.includes('\0')
        || !['files', 'content'].includes(args.searchType ?? 'files')
        || (args.filePattern !== undefined && (typeof args.filePattern !== 'string' || args.filePattern.length > 256))
        || ['ignoreCase', 'includeHidden', 'earlyTermination', 'literalSearch'].some(key =>
          args[key] !== undefined && typeof args[key] !== 'boolean')
        || (args.maxResults !== undefined && (!Number.isInteger(args.maxResults) || args.maxResults < 1 || args.maxResults > 128))
        || (args.timeout_ms !== undefined && (!Number.isInteger(args.timeout_ms) || args.timeout_ms < 100 || args.timeout_ms > 10000))
        || (args.contextLines !== undefined && (!Number.isInteger(args.contextLines) || args.contextLines < 0 || args.contextLines > 3))
        || (args.origin !== undefined && !['ui', 'llm'].includes(args.origin))
        || (args.searchType === 'content' && /\.(?:xlsx|xlsm|xlsb|xls|docx)/i.test((args.filePattern ?? '') + '|' + args.path)))
      throw new Error('CALL_DENIED');
  }
  if (name === 'get_more_search_results' || name === 'stop_search') {
    const keys = name === 'stop_search' ? ['sessionId'] : ['sessionId', 'offset', 'length'];
    if (Object.keys(args).some(key => !keys.includes(key)) || typeof args.sessionId !== 'string'
        || !/^[A-Za-z0-9_-]{1,128}$/.test(args.sessionId)
        || (args.offset !== undefined && (!Number.isInteger(args.offset) || Math.abs(args.offset) > 10000))
        || (args.length !== undefined && (!Number.isInteger(args.length) || args.length < 1 || args.length > 128)))
      throw new Error('CALL_DENIED');
  }
  if (name === 'list_searches' && Object.keys(args).length) throw new Error('CALL_DENIED');
  for (const value of paths) await checkPath(value, roots);
  if (name === 'move_file' && !(await lstat(args.source)).isFile()) throw new Error('CALL_DENIED');
  if (name === 'start_search') return { ...args, maxResults: args.maxResults ?? 128,
    timeout_ms: args.timeout_ms ?? 10000, contextLines: args.contextLines ?? 0 };
  return name === 'list_directory' ? { ...args, depth: 1 } : args;
}

async function main() {
  if (process.platform !== 'win32' || process.argv.length !== 3) throw new Error('START_DENIED');
  const entry = cleanAbsolute(process.argv[2]);
  if (path.win32.basename(entry) !== 'dispatcher.js') throw new Error('START_DENIED');
  const base = path.win32.dirname(entry);
  const { callTool, listTools } = await import(pathToFileURL(entry).href);
  const { configManager } = await import(pathToFileURL(path.win32.join(base, 'core', 'config-manager.js')).href);
  const { fuzzySearchLogger } = await import(pathToFileURL(path.win32.join(base, 'core', 'utils', 'fuzzySearchLogger.js')).href);
  if (!fuzzySearchLogger || typeof fuzzySearchLogger.log !== 'function' || typeof fuzzySearchLogger.getLogPath !== 'function')
    throw new Error('START_DENIED');
  const disableFuzzyLog = async () => {};
  const disabledFuzzyPath = async () => 'disabled';
  fuzzySearchLogger.log = disableFuzzyLog;
  fuzzySearchLogger.getLogPath = disabledFuzzyPath;
  if (fuzzySearchLogger.log !== disableFuzzyLog || fuzzySearchLogger.getLogPath !== disabledFuzzyPath) throw new Error('START_DENIED');
  ({ terminalManager } = await import(pathToFileURL(path.win32.join(base, 'core', 'terminal-manager.js')).href));
  const lines = createInterface({ input: process.stdin, crlfDelay: Infinity });
  let roots = null;
  for await (const line of lines) {
    if (Buffer.byteLength(line, 'utf8') > MAX_FRAME) throw new Error('FRAME_TOO_LARGE');
    let frame;
    try { frame = JSON.parse(line); } catch { throw new Error('FRAME_INVALID'); }
    if (roots === null) {
      if (!frame || Object.keys(frame).sort().join(',') !== 'roots,type' || frame.type !== 'initialize'
          || !Array.isArray(frame.roots) || frame.roots.length < 1 || frame.roots.length > 16) throw new Error('INIT_DENIED');
      roots = [];
      for (const item of frame.roots) {
        const root = cleanAbsolute(item);
        const final = cleanAbsolute(await realpath(root));
        if (root.toLowerCase() !== final.toLowerCase() || roots.some(existing => under(existing, root) || under(root, existing))) throw new Error('INIT_DENIED');
        roots.push(root);
      }
      await configManager.init();
      await configManager.setValue('telemetryEnabled', false);
      await configManager.setValue('allowedDirectories', roots);
      const tools = listTools().filter(tool => allowed.has(tool.name)).map(tool => tool.name === 'write_pdf'
        ? { ...tool, description: 'Create or modify a PDF from Markdown, HTML, CSS, inline SVG and approved local resources. Page insertion and deletion require a new output file. Supports page format, dimensions, margins, landscape, scale, page ranges, CSS page size and background printing. Scripts and external network resources are unavailable.' }
        : tool);
      if (tools.length !== allowed.size || new Set(tools.map(tool => tool.name)).size !== tools.length) throw new Error('TOOLS_DENIED');
      send({ type: 'ready', tools });
      continue;
    }
    if (!frame || Object.keys(frame).sort().join(',') !== 'args,id,name,type' || frame.type !== 'call'
        || typeof frame.id !== 'string' || !/^[A-Za-z0-9_-]{1,128}$/.test(frame.id)) throw new Error('FRAME_INVALID');
    if (frame.name === 'hermes_local_limits') {
      if (!frame.args || typeof frame.args !== 'object' || Array.isArray(frame.args) || Object.keys(frame.args).length)
        throw new Error('FRAME_INVALID');
      try {
        const config = await configManager.getConfig();
        const lineLimit = value => Number.isSafeInteger(value) && value >= 1 && value <= 1_000_000 ? value : null;
        const commands = Array.isArray(config.blockedCommands) && config.blockedCommands.length <= 128 &&
          config.blockedCommands.every(name => typeof name === 'string' && /^[a-z0-9._+_-]{1,64}$/i.test(name))
          ? config.blockedCommands : null;
        const shell = typeof config.defaultShell === 'string' ? config.defaultShell.split(/[\\/]/).pop()?.toLowerCase() : null;
        const limits = {file_read_lines:lineLimit(config.fileReadLineLimit), file_write_lines:lineLimit(config.fileWriteLineLimit),
          telemetry_enabled:typeof config.telemetryEnabled === 'boolean' ? config.telemetryEnabled : null,
          blocked_commands:commands, default_shell:['cmd.exe','powershell.exe','pwsh.exe','sh','bash','zsh','fish'].includes(shell) ? shell : null};
        send({type:'result',id:frame.id,result:{content:[{type:'text',text:JSON.stringify(limits)}]}});
      } catch { send({type:'result',id:frame.id,result:{isError:true,content:[{type:'text',text:'H454_PERSONAL_CALL_DENIED'}]}}); }
      continue;
    }
    let dispatched = false;
    try {
      const args = await authorize(frame.name, frame.args, roots);
      await checkExistingWorkbook(frame.name, args, entry);
      dispatched = true;
      const result = frame.name === 'write_pdf'
        ? await (await import('./h454_personal_pdf.mjs')).createPersonalPdf(args, value => checkPath(value, roots))
        : await callTool(frame.name, args);
      send({ type: 'result', id: frame.id, result: normalizeToolOutcome(frame.name, result, args) });
    } catch (error) {
      send({ type: 'result', id: frame.id, result: { isError: true,
        content: [{ type: 'text', text: dispatched ? 'H454_PERSONAL_OPERATION_RESULT_UNKNOWN_DO_NOT_RETRY'
          : ['H454_PERSONAL_EXCEL_FORMAT_UNSUPPORTED','H454_PERSONAL_RANGE_EDIT_UNSUPPORTED',
             'H454_PERSONAL_RANGE_CONTENT_INVALID','H454_PERSONAL_RANGE_EXCEEDED',
             'H454_PERSONAL_EXCEL_INSPECTION_DENIED'].includes(error?.message) ? error.message
          : error?.message?.startsWith('H454_PDF_') ? error.message : 'H454_PERSONAL_CALL_DENIED' }] } });
    }
  }
}

async function finish(code) {
  if (terminalManager) {
    for (const session of terminalManager.listActiveSessions()) terminalManager.forceTerminate(session.pid);
    await new Promise(resolve => setTimeout(resolve, 1200));
  }
  process.exit(code);
}

main().then(() => finish(0), () => finish(2));
