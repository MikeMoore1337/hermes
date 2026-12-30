/** #1134. Separate OAuth grant on /mcp. No hub, device, proxy or filesystem API. */
import { createConnection } from 'node:net';
import express, { type RequestHandler } from 'express';
import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import { requireBearerAuth } from '@modelcontextprotocol/sdk/server/auth/middleware/bearerAuth.js';
import type { AuthInfo } from '@modelcontextprotocol/sdk/server/auth/types.js';
import type { OAuthTokenVerifier } from '@modelcontextprotocol/sdk/server/auth/provider.js';
import { CallToolRequestSchema, ListToolsRequestSchema, CallToolResultSchema,
  ListToolsResultSchema } from '@modelcontextprotocol/sdk/types.js';
import { sha256, type SqliteStore } from './store/sqlite.js';

export const DIAGNOSTICS = 'hermes:diagnostics:read';
const TOOL = 'hermes_diagnostics';
const PATH = '/run/hermes-diagnostics.sock';
type Operation = 'list' | 'call';

function pins() {
  const { HERMES_DIAGNOSTICS_OWNER_SHA256: owner = '',
    HERMES_DIAGNOSTICS_CHATGPT_SHA256: chatgpt = '',
    HERMES_DIAGNOSTICS_CODEX_SHA256: codex = '' } = process.env;
  // The upstream provider accepted arbitrary scopes before this patch.
  // Old authorization codes and refresh tokens cannot be used to opt in.
  const since = process.env.HERMES_DIAGNOSTICS_GRANTS_FROM ?? '';
  if (!/^[1-9][0-9]{9}$/.test(since) || Number(since) * 1000 > Date.now()) return;
  const ids = [owner, chatgpt, codex];
  if (!ids.every(id => /^[a-f0-9]{64}$/.test(id)) || new Set(ids).size !== 3) return;
  return { owner, chatgpt, codex, since: Number(since) * 1000 };
}

export function paired(ownerId: string, issuer: string) {
  return new URL(issuer).protocol === 'https:' && pins()?.owner === sha256(ownerId);
}

function identify(clientId: string) {
  const ids = pins();
  if (!ids) return;
  const hash = sha256(clientId);
  if (hash === ids.chatgpt) return 'chatgpt';
  if (hash === ids.codex) return 'codex';
}

// Apply this to consent, token exchange and refresh. Never add to SCOPES,
// which is also granted by BRC to API keys and requests without a scope.
export function validGrant(issuer: string, clientId: string, scopes: string[],
                           resource?: string | null, userId?: string, created = Date.now()) {
  if (!scopes.includes(DIAGNOSTICS)) return true;
  const ids = pins();
  return !!ids && created >= ids.since && created <= Date.now()
    && scopes.length === 1 && !!identify(clientId) && new URL(issuer).protocol === 'https:'
    && resource === issuer + '/mcp' && (userId === undefined || paired(userId, issuer));
}

type Context = { publicUrl: string; adminUser: string; relayVersion: string };

function verified(store: SqliteStore, cfg: Context, auth: AuthInfo) {
  const user = store.getUserByName(cfg.adminUser);
  const client = identify(auth.clientId);
  const row = store.getToken(auth.token, 'access');
  const expires = auth.expiresAt;
  const now = Math.floor(Date.now() / 1000);
  if (!user || !client || !store.getClient(auth.clientId)
      || !/^brc_at_[A-Za-z0-9_-]{43}$/.test(auth.token) || auth.extra?.userId !== user.id
      || auth.scopes.length !== 1 || auth.scopes[0] !== DIAGNOSTICS
      || !row || row.revoked !== 0 || row.client_id !== auth.clientId || row.user_id !== user.id
      || row.scopes !== DIAGNOSTICS
      || !validGrant(cfg.publicUrl, auth.clientId, auth.scopes, row.resource, user.id, row.created_at)
      || auth.resource?.href !== row.resource || !row.expires_at || !expires
      || expires !== Math.floor(row.expires_at / 1000) || expires <= now || expires > now + 3600) return;
  return [client, sha256(user.id), DIAGNOSTICS, expires].join(' ');
}

function exchange(frame: string): Promise<unknown> {
  return new Promise((resolve, reject) => {
    const socket = createConnection({path: PATH});
    const chunks: Buffer[] = [];
    let length = 0;
    const fail = () => { socket.destroy(); reject(new Error('unavailable')); };
    const timer = setTimeout(fail, 2500);
    socket.once('close', () => { clearTimeout(timer); if (!socket.readableEnded) fail(); });
    socket.once('error', fail);
    socket.once('connect', () => socket.end(frame));
    socket.on('data', (b: Buffer) => {
      length += b.length;
      if (length > 65536) return fail();
      chunks.push(b);
    });
    socket.once('end', () => {
      try {
        const reply = JSON.parse(Buffer.concat(chunks).toString('utf8'));
        if (reply.jsonrpc !== '2.0' || reply.id !== 1 || !reply.result || reply.error) return fail();
        resolve(reply.result);
      } catch { fail(); }
    });
  });
}

// Reject duplicate keys (including escapes) before JSON.parse drops earlier
// arguments. The ordinary JSON parser still checks all syntax afterwards.
function uniqueKeys(raw: Buffer) {
  const keys: Set<string>[] = [];
  const text = new TextDecoder('utf-8', {fatal: true}).decode(raw);
  for (const [part, key] of text.matchAll(/("(?:[^"\\]|\\.)*")\s*:|"(?:[^"\\]|\\.)*"|[{}]/g)) {
    if (part === '{') keys.push(new Set());
    if (part === '}') keys.pop();
    if (key) {
      const name = JSON.parse(key);
      const current = keys.at(-1);
      if (!current || current.has(name)) throw new Error('invalid_request');
      current.add(name);
    }
  }
}

function validRequest(body: any) {
  if (!body || Array.isArray(body) || body.jsonrpc !== '2.0') return false;
  if (['initialize', 'notifications/initialized', 'ping'].includes(body.method)) return true;
  if (!['tools/list', 'tools/call'].includes(body.method)) return false;
  if (Object.keys(body).some(k => !['id', 'method', 'params', 'jsonrpc'].includes(k))) return false;
  const p = body.params === undefined ? {} : body.params;
  if (!p || typeof p !== 'object' || Array.isArray(p)) return false;
  if (body.method === 'tools/list') return Object.keys(p).every(k => k === '_meta');
  return p.name === TOOL && Object.keys(p).every(k => ['name', 'arguments', '_meta'].includes(k))
    && (p.arguments === undefined || (p.arguments && typeof p.arguments === 'object'
      && !Array.isArray(p.arguments) && !Object.keys(p.arguments).length));
}

export function mcpHandlers(store: SqliteStore, cfg: Context, provider: OAuthTokenVerifier,
                            normal: RequestHandler): RequestHandler[] {
  const dedicated = requireBearerAuth({verifier: provider, requiredScopes: [DIAGNOSTICS],
    expectedResource: new URL('/mcp', cfg.publicUrl)});
  const small = express.json({limit: '8kb', inflate: false, verify(_req, _res, raw, encoding) {
    if (encoding !== 'utf-8') throw new Error('invalid_encoding');
    uniqueKeys(raw);
  }});
  const ordinary = express.json({limit: '32mb'});
  return [
    (req, res, next) => {
      // Selection only. Both branches verify the token using BRC's OAuth provider.
      const raw = req.headers.authorization?.split(' ')[1];
      const scoped = raw && store.getToken(raw, 'access')?.scopes.split(' ').includes(DIAGNOSTICS);
      return (scoped ? dedicated : normal)(req, res, next);
    },
    (req, res, next) => {
      if (!req.auth?.scopes.includes(DIAGNOSTICS)) return ordinary(req, res, next);
      res.set('Cache-Control', 'no-store');
      if (!verified(store, cfg, req.auth) || req.method !== 'POST' || !req.is('application/json')
          || req.headers.authorization !== 'Bearer ' + req.auth.token) {
        res.status(403).json({error: 'access_denied'});
        return;
      }
      small(req, res, (error?: unknown) => {
        if (error || !validRequest(req.body)) {
          res.status(400).json({error: 'invalid_request'});
          return;
        }
        next();
      });
    },
  ];
}

export function diagnosticServer(store: SqliteStore, cfg: Context, auth: AuthInfo) {
  const server = new Server({name: 'hermes-diagnostics', version: cfg.relayVersion},
    {capabilities: {tools: {}}});
  async function request(op: Operation) {
    const before = verified(store, cfg, auth);
    if (!before) throw new Error('access_denied');
    const result = await exchange(before + ' ' + op + '\n');
    if (verified(store, cfg, auth) !== before) throw new Error('access_denied');
    return result;
  }
  server.setRequestHandler(ListToolsRequestSchema, async () => {
    try {
      const result = ListToolsResultSchema.parse(await request('list'));
      const [tool] = result.tools;
      if (result.tools.length === 1 && tool.name === TOOL && tool.annotations?.readOnlyHint === true
          && tool.annotations.destructiveHint === false && tool.inputSchema.additionalProperties === false
          && !Object.keys(tool.inputSchema.properties ?? {}).length) return {tools: [tool]};
    } catch { /* No discovery on unavailable or revoked binding. */ }
    return {tools: []};
  });
  server.setRequestHandler(CallToolRequestSchema, async ({params}) => {
    try {
      if (params.name !== TOOL || Object.keys(params.arguments ?? {}).length) throw new Error();
      const result = CallToolResultSchema.parse(await request('call'));
      const report = result.structuredContent;
      const [item] = result.content;
      if (report?.schema === 'hermes-diagnostics-v1' && report.actions_enabled === false
          && result.isError === false && result.content.length === 1 && item.type === 'text'
          && JSON.stringify(JSON.parse(item.text)) === JSON.stringify(report)) {
        return {content: [{type: 'text', text: item.text}], structuredContent: report, isError: false};
      }
    } catch { /* Never send raw SDK, bridge or validation errors. */ }
    return {isError: true, content: [{type: 'text', text: 'unavailable'}]};
  });
  return server;
}
