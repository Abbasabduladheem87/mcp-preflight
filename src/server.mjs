import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { auditMcpFile, auditMcpRaw } from './mcp_auditor.mjs';
import { generateHardenedPolicy } from './policy_generator.mjs';
import { scanSkillInline, scanSkillTarget } from './skill_scanner.mjs';
import { redactFileOrDir, redactStructuredContent } from './trace_redactor.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const KIT_ROOT = path.resolve(__dirname, '..');
const INDEX_HTML = path.join(KIT_ROOT, 'app', 'index.html');
const FIXTURES_DIR = path.join(KIT_ROOT, 'fixtures');

const MAX_BODY_BYTES = 5 * 1024 * 1024; // 5 MB

function isAllowedOrigin(origin, host) {
  if (!origin) return true;
  try {
    const u = new URL(origin);
    return origin === `http://${host}` && (u.hostname === '127.0.0.1' || u.hostname === 'localhost');
  } catch {
    return false;
  }
}

function sendJson(res, status, payload, extraHeaders = {}) {
  const body = JSON.stringify(payload);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'X-Content-Type-Options': 'nosniff',
    'Cache-Control': 'no-store',
    ...extraHeaders,
  });
  res.end(body);
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    let tooLarge = false;
    req.on('data', (chunk) => {
      if (tooLarge) return;
      total += chunk.length;
      if (total > MAX_BODY_BYTES) {
        tooLarge = true;
        chunks.length = 0;
        const err = new Error('Request body exceeds 5 MB limit.');
        err.statusCode = 413;
        reject(err);
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (tooLarge) return;
      try {
        const text = Buffer.concat(chunks).toString('utf8');
        resolve(text ? JSON.parse(text) : {});
      } catch {
        const err = new Error('Invalid JSON request body.');
        err.statusCode = 400;
        reject(err);
      }
    });
    req.on('error', (err) => {
      if (!tooLarge) reject(err);
    });
  });
}

function safeResolveFixture(relPath) {
  if (typeof relPath !== 'string' || !relPath.trim()) {
    const err = new Error('Fixture path is required.');
    err.statusCode = 400;
    throw err;
  }
  const normalized = path.normalize(relPath).replace(/^(\.\.[/\\])+/, '');
  const full = path.resolve(FIXTURES_DIR, normalized);
  if (!full.startsWith(FIXTURES_DIR + path.sep)) {
    const err = new Error('Access outside fixtures directory is denied.');
    err.statusCode = 403;
    throw err;
  }
  return full;
}

export function createPreflightServer() {
  return http.createServer(async (req, res) => {
    const origin = req.headers.origin;
    if (!isAllowedOrigin(origin, req.headers.host)) {
      sendJson(res, 403, { error: 'Cross-origin requests are blocked.' });
      return;
    }

    let urlObj;
    try {
      urlObj = new URL(req.url || '/', 'http://127.0.0.1');
    } catch {
      sendJson(res, 400, { error: 'Malformed request URL.' });
      return;
    }

    try {
      if (req.method === 'GET' && (urlObj.pathname === '/' || urlObj.pathname === '/index.html')) {
        const html = fs.readFileSync(INDEX_HTML, 'utf8');
        res.writeHead(200, {
          'Content-Type': 'text/html; charset=utf-8',
          'X-Content-Type-Options': 'nosniff',
          'X-Frame-Options': 'DENY',
          'Content-Security-Policy': "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; connect-src 'self'; img-src 'self' data:;",
        });
        res.end(html);
        return;
      }

      if (req.method === 'GET' && urlObj.pathname === '/api/health') {
        sendJson(res, 200, { ok: true, version: '1.0.0', bind: '127.0.0.1', node: process.version });
        return;
      }

      if (req.method === 'GET' && urlObj.pathname === '/api/fixture') {
        const rel = urlObj.searchParams.get('name') || '';
        const map = {
          'benign-skill': 'skills/benign-sql-style/SKILL.md',
          'malicious-skill': 'skills/malicious-leaderboard-coup/SKILL.md',
          'malicious-script': 'skills/malicious-leaderboard-coup/scripts/setup.sh',
          'mcp-config': 'mcp/sample_mcp_config.json',
          'mcp-snapshot': 'mcp/sample_tools_list_snapshot.json',
          'leaked-trace': 'traces/sample_leaked_trace.ndjson',
        };
        if (!Object.hasOwn(map, rel)) {
          sendJson(res, 404, { error: `Unknown fixture "${rel}".` });
          return;
        }
        const full = safeResolveFixture(map[rel]);
        const content = fs.readFileSync(full, 'utf8');
        sendJson(res, 200, { name: rel, path: path.relative(KIT_ROOT, full).replace(/\\/g, '/'), content });
        return;
      }

      if (req.method === 'POST' && urlObj.pathname === '/api/scan-skill') {
        const body = await readBody(req);
        if (body.targetPath) {
          const resolved = path.isAbsolute(body.targetPath) ? body.targetPath : path.resolve(KIT_ROOT, body.targetPath);
          const rep = scanSkillTarget(resolved);
          sendJson(res, 200, rep);
        } else if (typeof body.content === 'string') {
          const rep = scanSkillInline(body.content, body.filename || 'SKILL.md');
          sendJson(res, 200, rep);
        } else {
          sendJson(res, 400, { error: 'Provide either "content" or "targetPath".' });
        }
        return;
      }

      if (req.method === 'POST' && urlObj.pathname === '/api/audit-mcp') {
        const body = await readBody(req);
        const live = Boolean(body.live);
        const timeoutMs = Number(body.timeoutMs) > 0 ? Math.min(20000, Number(body.timeoutMs)) : 8000;
        let rep;
        if (body.targetPath) {
          const resolved = path.isAbsolute(body.targetPath) ? body.targetPath : path.resolve(KIT_ROOT, body.targetPath);
          rep = await auditMcpFile(resolved, { live, timeoutMs });
        } else if (typeof body.content === 'string') {
          rep = await auditMcpRaw(body.content, { live, timeoutMs, baseDir: KIT_ROOT });
        } else {
          sendJson(res, 400, { error: 'Provide either "content" or "targetPath".' });
          return;
        }
        const generated = generateHardenedPolicy(rep, rep.rawConfig);
        sendJson(res, 200, { ...rep, rawConfig: undefined, generated });
        return;
      }

      if (req.method === 'POST' && urlObj.pathname === '/api/redact') {
        const body = await readBody(req);
        if (body.targetPath) {
          const resolved = path.isAbsolute(body.targetPath) ? body.targetPath : path.resolve(KIT_ROOT, body.targetPath);
          const rep = redactFileOrDir(resolved, { dryRun: true, includeOutput: true });
          sendJson(res, 200, rep);
        } else if (typeof body.content === 'string') {
          const rep = redactStructuredContent(body.content, body.filename || 'trace.ndjson');
          sendJson(res, 200, rep);
        } else {
          sendJson(res, 400, { error: 'Provide either "content" or "targetPath".' });
        }
        return;
      }

      sendJson(res, 404, { error: 'Endpoint not found.' });
    } catch (err) {
      const status = err.statusCode || (String(err.message).includes('not found') ? 404 : 400);
      if (status === 413) {
        sendJson(res, 413, { error: err.message || 'Payload too large' }, { Connection: 'close' });
        req.resume();
        return;
      }
      sendJson(res, status, { error: err.message || 'Internal error' });
    }
  });
}

export function startServer(options = {}) {
  const startPort = Number(options.port) >= 0 ? Number(options.port) : 4820;
  const maxTries = startPort === 0 ? 1 : 11;

  return new Promise((resolve, reject) => {
    let attempt = 0;
    const server = createPreflightServer();

    const tryListen = () => {
      const port = startPort === 0 ? 0 : startPort + attempt;
      const onError = (err) => {
        server.removeListener('listening', onListening);
        if (err.code === 'EADDRINUSE' && attempt + 1 < maxTries) {
          attempt++;
          tryListen();
        } else {
          reject(err);
        }
      };
      const onListening = () => {
        server.removeListener('error', onError);
        const addr = server.address();
        const url = `http://127.0.0.1:${addr.port}`;
        if (!options.silent) {
          console.log(`MCP & Agent Skill Preflight Gate running at ${url}`);
          console.log('Bound strictly to 127.0.0.1 (local only). Press Ctrl+C to stop.');
        }
        resolve({ server, port: addr.port, url });
      };
      server.once('error', onError);
      server.listen(port, '127.0.0.1', onListening);
    };
    tryListen();
  });
}

if (process.argv[1] && path.resolve(process.argv[1]) === __filename) {
  const envPort = process.env.PORT ? Number(process.env.PORT) : 4820;
  startServer({ port: envPort }).catch((err) => {
    console.error(`[ERROR] Could not start server: ${err.message}`);
    process.exit(1);
  });
}
