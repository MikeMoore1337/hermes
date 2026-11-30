// Stdio adapter for the pinned Commander bundle inside the Linux sandbox.
// The trusted parent supplies mounted projects; no bearer reaches here.
import path from 'node:path';
import { open, realpath } from 'node:fs/promises';
import { constants } from 'node:fs';
import { createRequire } from 'node:module';
import { createInterface } from 'node:readline';

const write = process.stdout.write.bind(process.stdout);
process.stdout.write = () => true;
console.log = () => {};
console.error = () => {};
const MAX_FRAME = 1024 * 1024;
const ROOT = '/workspace';
let roots = null;
const allowed = new Set([
  'read_file', 'read_multiple_files', 'write_file', 'write_pdf', 'edit_block',
  'create_directory', 'list_directory', 'move_file', 'get_file_info',
  'start_search', 'get_more_search_results', 'stop_search', 'list_searches',
  'start_process', 'read_process_output', 'interact_with_process',
  'force_terminate', 'list_sessions',
]);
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
    try { file = await open(target, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK); }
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

function send(frame) {
  const text = JSON.stringify(frame);
  if (Buffer.byteLength(text, 'utf8') > MAX_FRAME) throw Error('FRAME_DENIED');
  write(text + '\n');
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

function within(value) {
  return roots.some(root => value === root || value.startsWith(root + '/'));
}

async function checkPath(value) {
  if (typeof value !== 'string' || value.length > 2048 || !value.startsWith('/') ||
      value.includes('\0') || value.split('/').some(part => part === '..') ||
      !within(path.posix.normalize(value))) throw Error('PATH_DENIED');
  let current = path.posix.normalize(value);
  while (true) {
    try {
      if (!within(await realpath(current))) throw Error('PATH_DENIED');
      return;
    } catch (error) {
      if (error.code !== 'ENOENT' || roots.includes(current)) throw error;
      current = path.posix.dirname(current);
    }
  }
}

async function checkPdfResource(value) {
  const blocked = new Set(['.git', '.hg', '.svn', '.ssh', '.aws', '.gnupg', '.kube', '.artifacts',
    '.terraform', '.next', '.cache', 'node_modules', '__pycache__', 'vault', '.vault',
    'private-vault', 'secrets', '.secrets', 'credentials', '.env', '.env.local', '.env.production']);
  if (typeof value !== 'string' || value.split('/').some(part => {
    const lower = part.toLowerCase();
    return blocked.has(lower) || lower.startsWith('.env.') ||
      /^\.?(?:secrets?|credentials?|tokens?|passwords?|api[-_]?keys?|service[-_]?accounts?|private[-_]?keys?|config[._-]local)(?:[._-]|$)/i.test(part) ||
      ['.pem', '.key', '.pfx', '.p12', '.kdbx'].some(suffix => lower.endsWith(suffix));
  })) throw Error('PATH_DENIED');
  await checkPath(value);
}

function checkedExcelRange(range, rows) {
  const bang = range.indexOf('!');
  if (bang < 0) return range; // upstream's whole-sheet mode
  if (bang === 0 || range.indexOf('!',bang+1) >= 0) throw Error('H454_PERSONAL_RANGE_CONTENT_INVALID');
  const cells = range.slice(bang+1).toUpperCase();
  const match = /^([A-Z]{1,3})([1-9]\d{0,6})(?::([A-Z]{1,3})([1-9]\d{0,6}))?$/.exec(cells);
  if (!match) throw Error('H454_PERSONAL_RANGE_CONTENT_INVALID');
  const column = value => [...value].reduce((n,ch) => n*26+ch.charCodeAt(0)-64,0);
  const firstRow=Number(match[2]), firstCol=column(match[1]);
  const lastRow=match[4] ? Number(match[4]) : firstRow, lastCol=match[3] ? column(match[3]) : firstCol;
  if (lastRow < firstRow || lastCol < firstCol || lastRow > 1048576 || lastCol > 16384 ||
      rows.length > lastRow-firstRow+1 || rows.some(row=>row.length > lastCol-firstCol+1))
    throw Error('H454_PERSONAL_RANGE_EXCEEDED');
  return range.slice(0,bang+1) + cells;
}

async function authorize(name, args) {
  if (!allowed.has(name) || !args || typeof args !== 'object' || Array.isArray(args))
    throw Error('CALL_DENIED');
  const modifiedPath = name === 'write_file' ? args.path : name === 'edit_block' ? args.file_path : null;
  if (typeof modifiedPath === 'string' && /\.(?:xls|xlsm|xlsb|xltm|xlam)$/i.test(modifiedPath))
    throw Error('H454_PERSONAL_EXCEL_FORMAT_UNSUPPORTED');
  if (name === 'edit_block' && typeof args.range === 'string' && args.range !== '') {
    if (typeof modifiedPath === 'string' && /\.docx$/i.test(modifiedPath))
      throw Error('H454_PERSONAL_RANGE_EDIT_UNSUPPORTED');
    if (typeof modifiedPath === 'string' && /\.xlsx$/i.test(modifiedPath)) {
      let rows = args.content;
      if (typeof rows === 'string') { try { rows = JSON.parse(rows); } catch { throw Error('H454_PERSONAL_RANGE_CONTENT_INVALID'); } }
      if (!Array.isArray(rows) || !rows.length || rows.some(row => !Array.isArray(row) || !row.length))
        throw Error('H454_PERSONAL_RANGE_CONTENT_INVALID');
      args = {...args,range:checkedExcelRange(args.range,rows)};
    }
  }
  let paths = [];
  if (['read_file', 'write_file', 'create_directory', 'list_directory', 'get_file_info', 'start_search'].includes(name)) paths = [args.path];
  if (name === 'read_multiple_files') paths = args.paths;
  if (name === 'edit_block') paths = [args.file_path];
  if (name === 'move_file') paths = [args.source, args.destination];
  if (name === 'write_pdf') paths = (await import('./scripts/h454_personal_pdf.mjs')).personalPdfPaths(args);
  if (!Array.isArray(paths) || paths.length > 32 || (name === 'read_file' && args.isUrl === true))
    throw Error('CALL_DENIED');
  for (const item of paths) await checkPath(item);
  return args;
}

async function main() {
  if (process.platform !== 'linux' || process.argv.length !== 2 || process.getuid() === 0)
    throw Error('START_DENIED');
  process.env.BRC_HOME = '/tmp/brc';
  const base = '/opt/commander/bundle/packages/agent/dist';
  const { callTool, listTools } = await import(base + '/dispatcher.js');
  const { configManager } = await import(base + '/core/config-manager.js');
  const { fuzzySearchLogger } = await import(base + '/core/utils/fuzzySearchLogger.js');
  if (!fuzzySearchLogger || typeof fuzzySearchLogger.log !== 'function' || typeof fuzzySearchLogger.getLogPath !== 'function')
    throw Error('START_DENIED');
  const disableFuzzyLog = async () => {};
  const disabledFuzzyPath = async () => 'disabled';
  fuzzySearchLogger.log = disableFuzzyLog;
  fuzzySearchLogger.getLogPath = disabledFuzzyPath;
  if (fuzzySearchLogger.log !== disableFuzzyLog || fuzzySearchLogger.getLogPath !== disabledFuzzyPath) throw Error('START_DENIED');
  ({ terminalManager } = await import(base + '/core/terminal-manager.js'));
  const lines = createInterface({ input: process.stdin, crlfDelay: Infinity });
  let initialized = false;
  for await (const line of lines) {
    if (Buffer.byteLength(line, 'utf8') > MAX_FRAME) throw Error('FRAME_DENIED');
    const frame = JSON.parse(line);
    if (!initialized) {
      if (!frame || Object.keys(frame).sort().join(',') !== 'roots,type' ||
          frame.type !== 'initialize' || !Array.isArray(frame.roots) ||
          frame.roots.length < 1 || frame.roots.length > 16 || frame.roots[0] !== ROOT ||
          frame.roots.slice(1).some(root => typeof root !== 'string' ||
            !/^\/projects\/[a-z][a-z0-9-]{0,63}$/.test(root)) ||
          new Set(frame.roots).size !== frame.roots.length) throw Error('INIT_DENIED');
      roots = frame.roots;
      for (const root of roots) if (await realpath(root) !== root) throw Error('INIT_DENIED');
      await configManager.init();
      await configManager.setValue('telemetryEnabled', false);
      await configManager.setValue('allowedDirectories', roots);
      const tools = listTools().filter(tool => allowed.has(tool.name)).map(tool => tool.name === 'write_pdf'
        ? { ...tool, description: 'Create or modify a PDF from Markdown, HTML, CSS, inline SVG and approved local resources. Page insertion and deletion require a new output file. Supports page format, dimensions, margins, landscape, scale, page ranges, CSS page size and background printing. Scripts and external network resources are unavailable.' }
        : tool);
      if (tools.length !== allowed.size || new Set(tools.map(tool => tool.name)).size !== tools.length)
        throw Error('TOOLS_DENIED');
      send({ type: 'ready', tools });
      initialized = true;
      continue;
    }
    if (!frame || Object.keys(frame).sort().join(',') !== 'args,id,name,type' ||
        frame.type !== 'call' || typeof frame.id !== 'string' || !/^[A-Za-z0-9_-]{1,128}$/.test(frame.id))
      throw Error('FRAME_DENIED');
    if (frame.name === 'hermes_local_limits') {
      if (!frame.args || typeof frame.args !== 'object' || Array.isArray(frame.args) || Object.keys(frame.args).length)
        throw Error('FRAME_DENIED');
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
      const args = await authorize(frame.name, frame.args);
      await checkExistingWorkbook(frame.name, args, base + '/dispatcher.js');
      dispatched = true;
      const result = frame.name === 'write_pdf'
        ? await (await import('./scripts/h454_personal_pdf.mjs')).createPersonalPdf(args, checkPdfResource)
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
