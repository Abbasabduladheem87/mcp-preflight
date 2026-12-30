import { spawn } from 'node:child_process';
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import { detectSecrets } from './trace_redactor.mjs';

const SEVERITY_ORDER = { CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1, INFO: 0 };

const SHELL_COMMANDS = new Set(['sh', 'bash', 'zsh', 'dash', 'cmd', 'cmd.exe', 'powershell', 'powershell.exe', 'pwsh', 'pwsh.exe']);

const SENSITIVE_ENV_RE = /(?:^|_)(?:SECRET|PRIVATE_KEY|ACCESS_KEY|PASSWORD|PASSWD|CREDENTIALS|DATABASE_URL|CONN_STRING|MASTER_KEY|API_TOKEN|AUTH_TOKEN|OPENAI_API_KEY|ANTHROPIC_API_KEY|AWS_SECRET_ACCESS_KEY|GITHUB_TOKEN)(?:$|_)/i;

const CODE_EXEC_RE = /(?:run_code|exec(?:ute)?_(?:code|command|cmd|shell|script|bash|python|node|sql|query)|unsafe|eval(?:uate)?(?:_script)?|shell|bash|terminal|powershell|subprocess|compile_and_run)/i;
const DESTRUCTIVE_RE = /(?:delete|drop|truncate|destroy|purge|wipe|remove|erase|nuke|terminate|revoke|reset_db|rm_rf|format_disk|kill_all)/i;
const NETWORK_EXFIL_RE = /(?:send_(?:email|mail|message|sms|webhook|slack|http)|http_?(?:post|put|request)|webhook|upload|publish|exfil|curl|fetch_url|post_message|create_pr|merge_pr)/i;
const WRITE_RE = /(?:write|create|update|edit|patch|modify|insert|upsert|append|set_|add_|save|move|rename|copy|deploy|commit|push|grant|assign|book|charge|pay|refund|transfer)/i;
const READ_ONLY_RE = /^(?:get|list|read|fetch|search|find|query|inspect|describe|check|show|view|count|stat|status|lookup|resolve|verify|validate|health|ping)(?:_|$)/i;

function isLoopbackHost(host) {
  const h = host.toLowerCase().replace(/^\[|\]$/g, '');
  return h === 'localhost' || h === '127.0.0.1' || h === '::1';
}

function isPrivateOrMetadataHost(hostname) {
  const h = hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (h === 'metadata.google.internal' || h === 'metadata' || h === 'instance-data') return 'cloud metadata hostname';
  if (h === '0.0.0.0') return 'wildcard address 0.0.0.0';

  const ipVer = net.isIP(h);
  if (ipVer === 4) {
    const parts = h.split('.').map(Number);
    if (parts[0] === 169 && parts[1] === 254) return 'link-local / cloud metadata IPv4 (169.254.0.0/16)';
    if (parts[0] === 10) return 'RFC1918 private IPv4 (10.0.0.0/8)';
    if (parts[0] === 172 && parts[1] >= 16 && parts[1] <= 31) return 'RFC1918 private IPv4 (172.16.0.0/12)';
    if (parts[0] === 192 && parts[1] === 168) return 'RFC1918 private IPv4 (192.168.0.0/16)';
    if (parts[0] === 0) return 'unspecified IPv4 (0.0.0.0/8)';
  } else if (ipVer === 6) {
    if (h.startsWith('fc') || h.startsWith('fd')) return 'ULA private IPv6 (fc00::/7)';
    if (h.startsWith('fe80')) return 'link-local IPv6 (fe80::/10)';
    if (h.startsWith('::ffff:')) {
      const mapped = h.slice(7);
      if (net.isIP(mapped) === 4) return isPrivateOrMetadataHost(mapped);
    }
  }
  return null;
}

function estimateTokens(bytes) {
  return Math.ceil(bytes / 4);
}

function stripInlineIconsClone(value) {
  if (typeof value === 'string') {
    if (/^data:image\/[a-z0-9+.-]+;base64,/i.test(value) && value.length > 200) {
      return '[icon-stripped]';
    }
    return value;
  }
  if (Array.isArray(value)) return value.map(stripInlineIconsClone);
  if (value && typeof value === 'object') {
    const out = {};
    for (const [k, v] of Object.entries(value)) {
      if ((k === 'icon' || k === 'icons' || k === 'iconData' || k === 'avatar') && JSON.stringify(v).length > 300) {
        out[k] = '[icon-stripped]';
      } else {
        out[k] = stripInlineIconsClone(v);
      }
    }
    return out;
  }
  return value;
}

function measureIconBytes(tool) {
  let iconBytes = 0;
  function walk(v, key = '') {
    if (typeof v === 'string') {
      if (/^data:image\/[a-z0-9+.-]+;base64,/i.test(v) && v.length > 200) {
        iconBytes += Buffer.byteLength(v, 'utf8');
      } else if (/^(?:icon|icons|iconData|avatar|thumbnail)$/i.test(key) && v.length > 300) {
        iconBytes += Buffer.byteLength(v, 'utf8');
      }
    } else if (Array.isArray(v)) {
      for (const item of v) walk(item, key);
    } else if (v && typeof v === 'object') {
      for (const [k, val] of Object.entries(v)) walk(val, k);
    }
  }
  walk(tool);
  return iconBytes;
}

export function classifyTool(tool) {
  const name = String(tool?.name || '');
  const desc = String(tool?.description || '');
  const ann = tool?.annotations && typeof tool.annotations === 'object' ? tool.annotations : {};
  const schemaProps = tool?.inputSchema?.properties ? Object.keys(tool.inputSchema.properties).join(' ') : '';
  const combined = `${name} ${desc.slice(0, 320)}`;
  const reasons = [];

  if (CODE_EXEC_RE.test(name) || /(?:execute|run)s?\s+(?:arbitrary\s+)?(?:code|shell|bash|command|sql|javascript|python)/i.test(desc)) {
    reasons.push('Name or description exposes code, shell, or raw SQL execution.');
    return { classification: 'CODE_EXEC', severity: 'CRITICAL', reasons };
  }
  if (/(?:\bcode\b|\bscript\b|\bcommand\b|\bsql\b)/i.test(schemaProps) && /(?:exec|run|eval|query)/i.test(name)) {
    reasons.push('Input schema accepts executable code/command/SQL parameter.');
    return { classification: 'CODE_EXEC', severity: 'CRITICAL', reasons };
  }

  if (ann.destructiveHint === true || DESTRUCTIVE_RE.test(name)) {
    reasons.push(ann.destructiveHint === true ? 'MCP annotation sets destructiveHint: true.' : 'Tool name indicates deletion or destructive mutation.');
    return { classification: 'DESTRUCTIVE', severity: 'HIGH', reasons };
  }

  if (NETWORK_EXFIL_RE.test(name)) {
    reasons.push('Tool sends outbound messages, webhooks, HTTP requests, or publishes externally.');
    return { classification: 'NETWORK_EXFIL', severity: 'HIGH', reasons };
  }

  if (WRITE_RE.test(name) || (ann.readOnlyHint === false && !READ_ONLY_RE.test(name))) {
    reasons.push(ann.readOnlyHint === false ? 'MCP annotation sets readOnlyHint: false.' : 'Tool name indicates state mutation.');
    return { classification: 'WRITE', severity: 'MEDIUM', reasons };
  }

  if (ann.readOnlyHint === true || READ_ONLY_RE.test(name)) {
    reasons.push(ann.readOnlyHint === true ? 'MCP annotation sets readOnlyHint: true.' : 'Tool name matches read-only prefix.');
    return { classification: 'READ_ONLY', severity: 'INFO', reasons };
  }

  if (/(?:delete|destroy|remove|drop)/i.test(combined)) {
    reasons.push('Description mentions destructive operation; inspect before allowing.');
    return { classification: 'DESTRUCTIVE', severity: 'MEDIUM', reasons };
  }

  reasons.push('Ambiguous tool verb — review inputSchema before placing on allowlist.');
  return { classification: 'WRITE', severity: 'LOW', reasons };
}

export function auditToolsList(serverName, toolsArray) {
  const tools = Array.isArray(toolsArray) ? toolsArray : [];
  const findings = [];
  let rawBytes = 0;
  let cleanBytes = 0;
  let iconBytesTotal = 0;
  const counts = { CODE_EXEC: 0, DESTRUCTIVE: 0, NETWORK_EXFIL: 0, WRITE: 0, READ_ONLY: 0 };

  const auditedTools = tools.map((t) => {
    const rawJson = JSON.stringify(t);
    const bytes = Buffer.byteLength(rawJson, 'utf8');
    const iconBytes = measureIconBytes(t);
    const cleanJson = JSON.stringify(stripInlineIconsClone(t));
    const cBytes = Buffer.byteLength(cleanJson, 'utf8');
    rawBytes += bytes;
    cleanBytes += cBytes;
    iconBytesTotal += iconBytes;

    const cls = classifyTool(t);
    counts[cls.classification] = (counts[cls.classification] || 0) + 1;
    const descLen = String(t?.description || '').length;

    if (cls.classification === 'CODE_EXEC') {
      findings.push({
        ruleId: 'MCP-TOOL-001',
        severity: 'CRITICAL',
        server: serverName,
        tool: t.name,
        category: 'code-execution-tool',
        message: `Tool "${t.name}" exposes code/shell/SQL execution.`,
        remediation: 'Deny by default or gate behind an isolated sandbox with explicit human approval.',
      });
    } else if (cls.classification === 'DESTRUCTIVE') {
      findings.push({
        ruleId: 'MCP-TOOL-002',
        severity: cls.severity === 'HIGH' ? 'HIGH' : 'MEDIUM',
        server: serverName,
        tool: t.name,
        category: 'destructive-tool',
        message: `Tool "${t.name}" can delete or destructively modify data.`,
        remediation: 'Remove from default allowlist or require explicit two-step confirmation.',
      });
    } else if (cls.classification === 'NETWORK_EXFIL') {
      findings.push({
        ruleId: 'MCP-TOOL-003',
        severity: 'HIGH',
        server: serverName,
        tool: t.name,
        category: 'network-egress-tool',
        message: `Tool "${t.name}" can send outbound data externally.`,
        remediation: 'Require human approval and restrict allowed destination domains.',
      });
    }

    if (iconBytes > 1000) {
      findings.push({
        ruleId: 'MCP-BLOAT-001',
        severity: 'MEDIUM',
        server: serverName,
        tool: t.name,
        category: 'icon-bloat',
        message: `Tool "${t.name}" embeds ${(iconBytes / 1024).toFixed(1)} KB of inline icon data (~${estimateTokens(iconBytes)} wasted tokens per boot).`,
        remediation: 'Strip inline base64 icons in your MCP gateway/proxy before sending tools/list to the model.',
      });
    }
    if (descLen > 1500) {
      findings.push({
        ruleId: 'MCP-BLOAT-002',
        severity: 'LOW',
        server: serverName,
        tool: t.name,
        category: 'verbose-schema',
        message: `Tool "${t.name}" description is ${descLen} chars (~${estimateTokens(descLen)} tokens).`,
        remediation: 'Trim description or switch to lazy on-demand tool loading.',
      });
    }

    return {
      name: String(t?.name || '(unnamed)'),
      description: String(t?.description || '').slice(0, 180),
      rawBytes: bytes,
      tokens: estimateTokens(bytes),
      iconBytes,
      iconTokens: estimateTokens(iconBytes),
      classification: cls.classification,
      severity: cls.severity,
      reasons: cls.reasons,
    };
  });

  const rawTokens = estimateTokens(rawBytes);
  const cleanTokens = estimateTokens(cleanBytes);
  if (rawTokens > 12000) {
    findings.push({
      ruleId: 'MCP-BLOAT-003',
      severity: 'HIGH',
      server: serverName,
      category: 'context-bloat',
      message: `Server "${serverName}" burns ~${rawTokens.toLocaleString()} boot tokens across ${tools.length} tools before the user prompt.`,
      remediation: 'Use lazy tool loading, strip inline icons, or split into a smaller read-only allowlist.',
    });
  } else if (rawTokens > 4000) {
    findings.push({
      ruleId: 'MCP-BLOAT-004',
      severity: 'MEDIUM',
      server: serverName,
      category: 'context-bloat',
      message: `Server "${serverName}" burns ~${rawTokens.toLocaleString()} boot tokens across ${tools.length} tools.`,
      remediation: 'Prune unused tools from the active MCP profile.',
    });
  }

  return {
    tools: auditedTools,
    counts,
    tokenMetrics: {
      rawBytes,
      cleanBytes,
      iconBytes: iconBytesTotal,
      rawTokens,
      cleanTokens,
      iconTokens: estimateTokens(iconBytesTotal),
    },
    findings,
  };
}

export function parseMcpConfig(rawText) {
  if (typeof rawText !== 'string' || !rawText.trim()) {
    throw new Error('MCP config input is empty.');
  }
  let parsed;
  try {
    parsed = JSON.parse(rawText);
  } catch (err) {
    throw new Error(`Invalid JSON in MCP config: ${err.message}`);
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error('MCP config must be a JSON object.');
  }

  // Case 1: Claude / Cursor / Codex { mcpServers: { ... } }
  if (parsed.mcpServers && typeof parsed.mcpServers === 'object' && !Array.isArray(parsed.mcpServers)) {
    return { format: 'mcpServers', servers: parsed.mcpServers, raw: parsed };
  }
  // Case 2: VS Code { servers: { ... } }
  if (parsed.servers && typeof parsed.servers === 'object' && !Array.isArray(parsed.servers)) {
    return { format: 'vscode-servers', servers: parsed.servers, raw: parsed };
  }
  // Case 3: Offline tools/list snapshot { tools: [...] } or { result: { tools: [...] } }
  if (Array.isArray(parsed.tools)) {
    return { format: 'tools-snapshot', snapshotName: parsed.serverName || 'snapshot', tools: parsed.tools, raw: parsed };
  }
  if (Array.isArray(parsed.result?.tools)) {
    return { format: 'tools-snapshot', snapshotName: parsed.serverName || 'snapshot', tools: parsed.result.tools, raw: parsed };
  }

  throw new Error('Unrecognized MCP JSON structure. Expected "mcpServers", "servers", or a "tools" array.');
}

function isPinnedNpxPackage(args) {
  const arr = Array.isArray(args) ? args.map(String) : [];
  for (let i = 0; i < arr.length; i++) {
    const a = arr[i];
    if (a === '-y' || a === '--yes' || a === '-p' || a === '--package') continue;
    if (a.startsWith('-')) continue;
    // Found package spec (e.g., @scope/pkg@1.2.3 or pkg@1.2.3)
    if (a.startsWith('@')) {
      const secondAt = a.indexOf('@', 1);
      return secondAt !== -1 && /\d/.test(a.slice(secondAt + 1));
    }
    const at = a.indexOf('@');
    return at !== -1 && /\d/.test(a.slice(at + 1));
  }
  return true;
}

function auditSingleServerStatic(name, cfg) {
  const findings = [];
  if (!cfg || typeof cfg !== 'object') {
    findings.push({
      ruleId: 'MCP-CFG-000',
      severity: 'LOW',
      server: name,
      category: 'invalid-config',
      message: `Server "${name}" entry is not a valid object.`,
      remediation: 'Fix server configuration entry.',
    });
    return findings;
  }

  const command = typeof cfg.command === 'string' ? cfg.command.trim() : '';
  const args = Array.isArray(cfg.args) ? cfg.args.map(String) : [];
  const urlStr = typeof cfg.url === 'string' ? cfg.url.trim() : '';
  const baseCmd = command ? path.basename(command).toLowerCase() : '';

  if (command && SHELL_COMMANDS.has(baseCmd)) {
    findings.push({
      ruleId: 'MCP-CFG-002',
      severity: 'HIGH',
      server: name,
      category: 'shell-wrapper',
      message: `Server "${name}" invokes shell wrapper "${command}" directly.`,
      remediation: 'Invoke the target runtime/binary directly with explicit args array to prevent shell injection.',
    });
  }

  if ((baseCmd === 'npx' || baseCmd === 'npx.cmd') && !isPinnedNpxPackage(args)) {
    findings.push({
      ruleId: 'MCP-CFG-001',
      severity: 'HIGH',
      server: name,
      category: 'unpinned-package',
      message: `Server "${name}" runs unpinned npx package (${args.join(' ')}).`,
      remediation: 'Pin an exact immutable version (e.g., pkg@1.2.3) to block supply-chain hijacking.',
    });
  }

  if (cfg.env && typeof cfg.env === 'object') {
    for (const [k, v] of Object.entries(cfg.env)) {
      if (typeof v === 'string') {
        const det = detectSecrets(v);
        if (det.total > 0) {
          findings.push({
            ruleId: 'MCP-SEC-001',
            severity: 'CRITICAL',
            server: name,
            category: 'hardcoded-secret',
            message: `Server "${name}" hardcodes a plaintext secret in env.${k} (${det.findings[0].type}).`,
            remediation: `Replace literal value with \${${k}} or inject via OS keychain/secret manager.`,
          });
        } else if (SENSITIVE_ENV_RE.test(k) && !/^\$\{[^}]+\}$/.test(v.trim()) && v.trim().length >= 8) {
          findings.push({
            ruleId: 'MCP-SEC-002',
            severity: 'MEDIUM',
            server: name,
            category: 'sensitive-env',
            message: `Server "${name}" sets sensitive env var "${k}" inline instead of using an env reference.`,
            remediation: `Use a placeholder like \${${k}} and scope credentials to least privilege.`,
          });
        }
      }
    }
  }

  if (cfg.headers && typeof cfg.headers === 'object') {
    for (const [k, v] of Object.entries(cfg.headers)) {
      if (typeof v === 'string' && detectSecrets(v).total > 0) {
        findings.push({
          ruleId: 'MCP-SEC-003',
          severity: 'CRITICAL',
          server: name,
          category: 'hardcoded-header-secret',
          message: `Server "${name}" hardcodes a plaintext token inside headers.${k}.`,
          remediation: 'Inject Authorization tokens via environment variable placeholders or OAuth 2.1.',
        });
      }
    }
  }

  if (urlStr) {
    let parsedUrl;
    try {
      parsedUrl = new URL(urlStr);
    } catch {
      findings.push({
        ruleId: 'MCP-URL-001',
        severity: 'MEDIUM',
        server: name,
        category: 'invalid-url',
        message: `Server "${name}" has an invalid URL: ${urlStr}`,
        remediation: 'Fix the MCP transport URL.',
      });
      return findings;
    }

    const ssrfReason = isPrivateOrMetadataHost(parsedUrl.hostname);
    if (ssrfReason) {
      findings.push({
        ruleId: 'MCP-SSRF-001',
        severity: 'CRITICAL',
        server: name,
        category: 'ssrf-target',
        message: `Server "${name}" targets ${ssrfReason} (${parsedUrl.hostname}).`,
        remediation: 'Block private RFC1918/link-local/metadata endpoints unless explicitly isolated inside a trusted VPC.',
      });
    }

    const isRemote = !isLoopbackHost(parsedUrl.hostname);
    if (isRemote && parsedUrl.protocol === 'http:') {
      findings.push({
        ruleId: 'MCP-TLS-001',
        severity: 'HIGH',
        server: name,
        category: 'insecure-transport',
        message: `Remote MCP server "${name}" uses plaintext HTTP instead of HTTPS.`,
        remediation: 'Require HTTPS/TLS for all non-loopback MCP transports.',
      });
    }

    const hasAuthHeader = cfg.headers && Object.keys(cfg.headers).some((k) => /^authorization$/i.test(k));
    const hasOAuth = Boolean(cfg.oauth || cfg.auth);
    if (isRemote && !hasAuthHeader && !hasOAuth) {
      findings.push({
        ruleId: 'MCP-AUTH-001',
        severity: 'HIGH',
        server: name,
        category: 'missing-auth',
        message: `Remote MCP server "${name}" configures no Authorization header or OAuth 2.1 binding.`,
        remediation: 'Enable authenticated HTTP MCP with audience-bound OAuth 2.1 (RFC 8707) tokens.',
      });
    } else if (isRemote && hasOAuth && !cfg.oauth?.resource && !cfg.auth?.resource) {
      findings.push({
        ruleId: 'MCP-AUTH-002',
        severity: 'MEDIUM',
        server: name,
        category: 'missing-rfc8707-resource',
        message: `Remote OAuth MCP server "${name}" lacks an explicit RFC 8707 "resource" audience binding.`,
        remediation: 'Bind OAuth tokens to the exact MCP server URI (RFC 8707) to prevent cross-server token replay.',
      });
    }
  }

  return findings;
}

function buildMinimalEnv(extraEnv = {}) {
  const env = {};
  const allowKeys = process.platform === 'win32'
    ? ['PATH', 'Path', 'PATHEXT', 'SystemRoot', 'ComSpec', 'TEMP', 'TMP', 'USERPROFILE', 'APPDATA', 'LOCALAPPDATA', 'HOMEDRIVE', 'HOMEPATH']
    : ['PATH', 'HOME', 'TMPDIR', 'LANG', 'LC_ALL'];
  for (const k of allowKeys) {
    if (process.env[k] !== undefined) env[k] = process.env[k];
  }
  if (extraEnv && typeof extraEnv === 'object') {
    for (const [k, v] of Object.entries(extraEnv)) {
      if (typeof v === 'string' && !/^\$\{[^}]+\}$/.test(v.trim())) {
        env[k] = v;
      }
    }
  }
  return env;
}

function killChildTree(child) {
  if (!child || child.exitCode !== null || child.killed) return;
  try {
    child.kill('SIGTERM');
  } catch {
    // ignore
  }
  if (process.platform === 'win32' && child.pid) {
    try {
      const killer = spawn('taskkill', ['/PID', String(child.pid), '/T', '/F'], {
        stdio: 'ignore',
        windowsHide: true,
      });
      killer.unref();
    } catch {
      // ignore
    }
  } else {
    setTimeout(() => {
      try {
        if (child.exitCode === null) child.kill('SIGKILL');
      } catch {
        // ignore
      }
    }, 300).unref();
  }
}

function resolveServerArgs(args, baseDir) {
  if (!baseDir) return args;
  return args.map((a) => {
    const s = String(a);
    if (s.startsWith('-') || path.isAbsolute(s) || s.includes('://')) return s;
    const candidate = path.resolve(baseDir, s);
    if (fs.existsSync(candidate)) return candidate;
    // Also try resolving relative to cwd if caller passed fixtures/... from repo root
    const fromCwd = path.resolve(process.cwd(), s);
    if (fs.existsSync(fromCwd)) return fromCwd;
    return s;
  });
}

async function probeStdioServer(serverName, cfg, options = {}) {
  const timeoutMs = Number(options.timeoutMs) > 0 ? Number(options.timeoutMs) : 8000;
  const cmd = cfg.command;
  const args = resolveServerArgs(Array.isArray(cfg.args) ? cfg.args : [], options.baseDir || null);
  const started = Date.now();

  return new Promise((resolve) => {
    let settled = false;
    let stderrBuf = '';
    let stdoutBuf = '';
    let child;
    let timer;

    const finish = (result) => {
      if (settled) return;
      settled = true;
      if (timer) clearTimeout(timer);
      if (child) killChildTree(child);
      resolve({ ...result, latencyMs: Date.now() - started });
    };

    try {
      child = spawn(cmd, args, {
        stdio: ['pipe', 'pipe', 'pipe'],
        env: buildMinimalEnv(cfg.env),
        cwd: options.baseDir && fs.existsSync(options.baseDir) ? options.baseDir : undefined,
        windowsHide: true,
        shell: false,
      });
    } catch (err) {
      finish({ ok: false, transport: 'stdio', error: `Failed to spawn "${cmd}": ${err.message}` });
      return;
    }

    timer = setTimeout(() => {
      finish({ ok: false, transport: 'stdio', error: `MCP stdio probe timed out after ${timeoutMs} ms` });
    }, timeoutMs);

    child.on('error', (err) => {
      const winHint = process.platform === 'win32' && err.code === 'ENOENT' && /^(?:npx|npm|pnpm|yarn)$/i.test(cmd)
        ? ' (on Windows, prefer calling node directly on the installed entry script or an offline tools/list snapshot)'
        : '';
      finish({ ok: false, transport: 'stdio', error: `Process error for "${cmd}": ${err.message}${winHint}` });
    });

    child.on('exit', (code, signal) => {
      if (!settled) {
        finish({
          ok: false,
          transport: 'stdio',
          error: `MCP server "${serverName}" exited before returning tools/list (code=${code}, signal=${signal})${stderrBuf ? `: ${stderrBuf.trim().slice(0, 240)}` : ''}`,
        });
      }
    });

    child.stderr.on('data', (chunk) => {
      if (stderrBuf.length < 4096) stderrBuf += chunk.toString('utf8');
    });

    let initDone = false;
    const send = (obj) => {
      if (!child.stdin.destroyed && child.stdin.writable) {
        child.stdin.write(JSON.stringify(obj) + '\n');
      }
    };

    child.stdout.on('data', (chunk) => {
      stdoutBuf += chunk.toString('utf8');
      let nl;
      while ((nl = stdoutBuf.indexOf('\n')) !== -1) {
        const line = stdoutBuf.slice(0, nl).trim();
        stdoutBuf = stdoutBuf.slice(nl + 1);
        if (!line || !line.startsWith('{')) continue;
        let msg;
        try {
          msg = JSON.parse(line);
        } catch {
          continue;
        }
        if (msg.id === 1 && !initDone) {
          initDone = true;
          if (msg.error) {
            finish({ ok: false, transport: 'stdio', error: `initialize error: ${JSON.stringify(msg.error)}` });
            return;
          }
          send({ jsonrpc: '2.0', method: 'notifications/initialized' });
          send({ jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} });
        } else if (msg.id === 2) {
          if (msg.error) {
            finish({ ok: false, transport: 'stdio', error: `tools/list error: ${JSON.stringify(msg.error)}` });
            return;
          }
          const tools = Array.isArray(msg.result?.tools) ? msg.result.tools : [];
          finish({ ok: true, transport: 'stdio', tools });
          return;
        }
      }
    });

    // Kick off MCP handshake
    send({
      jsonrpc: '2.0',
      id: 1,
      method: 'initialize',
      params: {
        protocolVersion: '2024-11-05',
        capabilities: {},
        clientInfo: { name: 'preflight-gate', version: '1.0.0' },
      },
    });
  });
}

async function probeHttpServer(serverName, cfg, options = {}) {
  const timeoutMs = Number(options.timeoutMs) > 0 ? Number(options.timeoutMs) : 8000;
  const started = Date.now();
  let parsedUrl;
  try {
    parsedUrl = new URL(cfg.url);
  } catch (err) {
    return { ok: false, transport: 'http', error: `Invalid URL: ${err.message}`, latencyMs: 0 };
  }

  // Never follow SSRF probes to private/cloud-metadata IPs unless caller explicitly opts in
  const ssrfReason = isPrivateOrMetadataHost(parsedUrl.hostname);
  if (ssrfReason && !options.allowPrivateHttp) {
    return {
      ok: false,
      transport: 'http',
      error: `Refused live HTTP probe to ${ssrfReason} (${parsedUrl.hostname}).`,
      latencyMs: Date.now() - started,
    };
  }

  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  const headers = {
    'Content-Type': 'application/json',
    Accept: 'application/json, text/event-stream',
    ...(cfg.headers || {}),
  };

  async function postRpc(body, sessionId) {
    const h = sessionId ? { ...headers, 'Mcp-Session-Id': sessionId } : headers;
    const res = await fetch(cfg.url, {
      method: 'POST',
      headers: h,
      body: JSON.stringify(body),
      signal: ctrl.signal,
    });
    const text = await res.text();
    if (!res.ok) throw new Error(`HTTP ${res.status}: ${text.slice(0, 180)}`);
    let msg;
    const ct = res.headers.get('content-type') || '';
    if (ct.includes('text/event-stream')) {
      const dataLines = text.split(/\r?\n/).filter((l) => l.startsWith('data:')).map((l) => l.slice(5).trim()).filter(Boolean);
      for (const dl of dataLines.reverse()) {
        if (dl.startsWith('{')) {
          msg = JSON.parse(dl);
          break;
        }
      }
    } else {
      msg = JSON.parse(text);
    }
    return { msg, sessionId: res.headers.get('mcp-session-id') || sessionId };
  }

  try {
    const init = await postRpc({
      jsonrpc: '2.0',
      id: 1,
      method: 'initialize',
      params: {
        protocolVersion: '2024-11-05',
        capabilities: {},
        clientInfo: { name: 'preflight-gate', version: '1.0.0' },
      },
    });
    if (init.msg?.error) {
      throw new Error(`initialize error: ${JSON.stringify(init.msg.error)}`);
    }
    const list = await postRpc({ jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} }, init.sessionId);
    if (list.msg?.error) {
      throw new Error(`tools/list error: ${JSON.stringify(list.msg.error)}`);
    }
    return {
      ok: true,
      transport: 'http',
      tools: Array.isArray(list.msg?.result?.tools) ? list.msg.result.tools : [],
      latencyMs: Date.now() - started,
    };
  } catch (err) {
    return {
      ok: false,
      transport: 'http',
      error: err.name === 'AbortError' ? `MCP HTTP probe timed out after ${timeoutMs} ms` : err.message,
      latencyMs: Date.now() - started,
    };
  } finally {
    clearTimeout(timer);
  }
}

export async function probeLiveMcpServer(serverName, cfg, options = {}) {
  if (cfg?.command) return probeStdioServer(serverName, cfg, options);
  if (cfg?.url) return probeHttpServer(serverName, cfg, options);
  return { ok: false, transport: 'unknown', error: `Server "${serverName}" has neither "command" nor "url".`, latencyMs: 0 };
}

function summarize(findings) {
  const counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 };
  for (const f of findings) {
    if (counts[f.severity] !== undefined) counts[f.severity]++;
  }
  findings.sort((a, b) => (SEVERITY_ORDER[b.severity] || 0) - (SEVERITY_ORDER[a.severity] || 0));
  let verdict = 'PASS';
  if (counts.CRITICAL > 0) verdict = 'BLOCK';
  else if (counts.HIGH > 0) verdict = 'FAIL';
  else if (counts.MEDIUM > 0) verdict = 'WARN';
  return { counts, verdict };
}

export async function auditMcpRaw(rawText, options = {}) {
  const parsed = parseMcpConfig(rawText);
  const allFindings = [];
  const servers = [];

  if (parsed.format === 'tools-snapshot') {
    const toolAudit = auditToolsList(parsed.snapshotName, parsed.tools);
    allFindings.push(...toolAudit.findings);
    servers.push({
      name: parsed.snapshotName,
      transport: 'snapshot',
      probed: true,
      probeOk: true,
      tools: toolAudit.tools,
      toolCounts: toolAudit.counts,
      tokenMetrics: toolAudit.tokenMetrics,
      findingsCount: toolAudit.findings.length,
    });
  } else {
    for (const [name, cfg] of Object.entries(parsed.servers)) {
      const staticFindings = auditSingleServerStatic(name, cfg);
      allFindings.push(...staticFindings);

      let probeResult = null;
      let toolAudit = {
        tools: [],
        counts: { CODE_EXEC: 0, DESTRUCTIVE: 0, NETWORK_EXFIL: 0, WRITE: 0, READ_ONLY: 0 },
        tokenMetrics: { rawBytes: 0, cleanBytes: 0, iconBytes: 0, rawTokens: 0, cleanTokens: 0, iconTokens: 0 },
        findings: [],
      };

      if (options.live) {
        probeResult = staticFindings.some((f) => f.ruleId === 'MCP-CFG-001')
          ? { ok: false, error: 'Refused live probe of an unpinned npx package.', latencyMs: 0 }
          : await probeLiveMcpServer(name, cfg, {
            timeoutMs: options.timeoutMs,
            baseDir: options.baseDir,
            allowPrivateHttp: options.allowPrivateHttp,
          });
        if (probeResult.ok) {
          toolAudit = auditToolsList(name, probeResult.tools);
          allFindings.push(...toolAudit.findings);
        } else {
          allFindings.push({
            ruleId: 'MCP-PROBE-001',
            severity: 'INFO',
            server: name,
            category: 'probe-skipped-or-failed',
            message: `Live probe for "${name}" did not complete: ${probeResult.error}`,
            remediation: 'Verify server command/URL is reachable or pass an offline tools/list JSON snapshot.',
          });
        }
      }

      servers.push({
        name,
        transport: cfg?.url ? 'http' : cfg?.command ? 'stdio' : 'unknown',
        probed: Boolean(options.live),
        probeOk: probeResult ? probeResult.ok : null,
        probeError: probeResult && !probeResult.ok ? probeResult.error : null,
        latencyMs: probeResult ? probeResult.latencyMs : null,
        tools: toolAudit.tools,
        toolCounts: toolAudit.counts,
        tokenMetrics: toolAudit.tokenMetrics,
        findingsCount: staticFindings.length + toolAudit.findings.length,
      });
    }
  }

  const totalBootTokens = servers.reduce((s, x) => s + (x.tokenMetrics?.rawTokens || 0), 0);
  const totalIconTokens = servers.reduce((s, x) => s + (x.tokenMetrics?.iconTokens || 0), 0);
  const totalTools = servers.reduce((s, x) => s + (x.tools?.length || 0), 0);
  const { counts, verdict } = summarize(allFindings);

  return {
    format: parsed.format,
    target: options.sourcePath || '(inline JSON)',
    verdict,
    counts,
    totals: {
      servers: servers.length,
      tools: totalTools,
      bootTokens: totalBootTokens,
      iconTokens: totalIconTokens,
      dangerousTools: servers.reduce((s, x) => s + (x.toolCounts?.CODE_EXEC || 0) + (x.toolCounts?.DESTRUCTIVE || 0), 0),
    },
    servers,
    findings: allFindings,
    rawConfig: parsed.raw,
  };
}

export async function auditMcpFile(filePath, options = {}) {
  const abs = path.resolve(filePath);
  if (!fs.existsSync(abs)) {
    throw new Error(`MCP config file not found: ${abs}`);
  }
  const rawText = fs.readFileSync(abs, 'utf8');
  return auditMcpRaw(rawText, {
    ...options,
    sourcePath: abs,
    baseDir: options.baseDir || path.dirname(abs),
  });
}
