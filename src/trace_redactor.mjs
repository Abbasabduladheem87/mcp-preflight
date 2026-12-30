import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { Transform } from 'node:stream';

const MAX_FILE_BYTES = 5 * 1024 * 1024; // 5 MB safety cap per file

const PLACEHOLDER_RE = /(your[_-]?api[_-]?key|your[_-]?token|your[_-]?secret|example|placeholder|changeme|change[_-]?me|replace[_-]?me|dummy|sample|test[_-]?key|fake[_-]?key|insert[_-]?here|todo|none|null|undefined|\*{3,}|x{4,}|0{12,}|<[^>]+>|\$\{[^}]+\})/i;

// Ordered most-specific first so provider prefixes win over generic key=value rules.
const SECRET_PATTERNS = [
  {
    type: 'PEM_PRIVATE_KEY',
    severity: 'CRITICAL',
    regex: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----[\s\S]{16,4096}?-----END (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----/g,
  },
  {
    type: 'ANTHROPIC_KEY',
    severity: 'CRITICAL',
    regex: /\bsk-ant-(?:api\d{2}-|admin\d{2}-)?[A-Za-z0-9_-]{20,160}\b/g,
  },
  {
    type: 'OPENROUTER_KEY',
    severity: 'CRITICAL',
    regex: /\bsk-or-v1-[A-Za-z0-9]{20,128}\b/g,
  },
  {
    type: 'OPENAI_PROJECT_KEY',
    severity: 'CRITICAL',
    regex: /\bsk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{20,180}\b/g,
  },
  {
    type: 'OPENAI_LEGACY_KEY',
    severity: 'CRITICAL',
    regex: /\bsk-[A-Za-z0-9]{32,120}\b/g,
  },
  {
    type: 'GROQ_KEY',
    severity: 'CRITICAL',
    regex: /\bgsk_[A-Za-z0-9]{24,128}\b/g,
  },
  {
    type: 'XAI_KEY',
    severity: 'CRITICAL',
    regex: /\bxai-[A-Za-z0-9]{24,128}\b/g,
  },
  {
    type: 'GOOGLE_API_KEY',
    severity: 'CRITICAL',
    regex: /\bAIza[0-9A-Za-z_-]{30,45}\b/g,
  },
  {
    type: 'GITHUB_FINE_GRAINED_PAT',
    severity: 'CRITICAL',
    regex: /\bgithub_pat_[A-Za-z0-9_]{30,255}\b/g,
  },
  {
    type: 'GITHUB_TOKEN',
    severity: 'CRITICAL',
    regex: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,255}\b/g,
  },
  {
    type: 'AWS_ACCESS_KEY_ID',
    severity: 'HIGH',
    regex: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
  },
  {
    type: 'SLACK_TOKEN',
    severity: 'CRITICAL',
    regex: /\bxox[baprs]-[0-9A-Za-z-]{20,160}\b/g,
  },
  {
    type: 'STRIPE_LIVE_KEY',
    severity: 'CRITICAL',
    regex: /\b(?:sk|rk)_live_[0-9A-Za-z]{20,120}\b/g,
  },
  {
    type: 'HUGGINGFACE_TOKEN',
    severity: 'HIGH',
    regex: /\bhf_[A-Za-z0-9]{24,120}\b/g,
  },
  {
    type: 'SENDGRID_KEY',
    severity: 'CRITICAL',
    regex: /\bSG\.[A-Za-z0-9_-]{16,64}\.[A-Za-z0-9_-]{20,80}\b/g,
  },
  {
    type: 'TWILIO_AUTH_KEY',
    severity: 'HIGH',
    regex: /\bSK[0-9a-f]{32}\b/g,
  },
  {
    type: 'DB_URI_WITH_CREDENTIALS',
    severity: 'CRITICAL',
    regex: /\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqp):\/\/[^:\s'"`]+:[^@\s'"`]{4,}@[^\s'"`]+/gi,
    preserveDbScheme: true,
  },
  {
    type: 'JWT_TOKEN',
    severity: 'HIGH',
    regex: /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{10,}\b/g,
  },
  {
    type: 'BEARER_TOKEN',
    severity: 'HIGH',
    regex: /Bearer\s+([A-Za-z0-9._~+/=-]{24,})/gi,
    group: 1,
    requireEntropy: true,
  },
  {
    type: 'GENERIC_SECRET_ASSIGNMENT',
    severity: 'HIGH',
    regex: /(?:^|[\s,{'"`])(?:[a-zA-Z0-9_.-]*(?:api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|private[_-]?key|password|passwd|db[_-]?pass))\s*['"`]?\s*[:=]\s*['"`]?([A-Za-z0-9/+_=.-]{16,200})['"`]?/gi,
    group: 1,
    requireEntropy: true,
  },
];

function shannonEntropy(str) {
  if (!str) return 0;
  const counts = new Map();
  for (const ch of str) counts.set(ch, (counts.get(ch) || 0) + 1);
  let h = 0;
  for (const c of counts.values()) {
    const p = c / str.length;
    h -= p * Math.log2(p);
  }
  return h;
}

function isLikelyPlaceholder(value) {
  if (!value || value.length < 8) return true;
  if (PLACEHOLDER_RE.test(value)) return true;
  // Ignore plain UUIDs and 40-char pure lowercase git SHAs in generic rules
  if (/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(value)) return true;
  if (/^[0-9a-f]{40}$/.test(value)) return true;
  // Repeated single character
  if (/^(.)\1+$/.test(value)) return true;
  return false;
}

function makePlaceholder(type, raw) {
  const hash = crypto.createHash('sha256').update(String(raw)).digest('hex').slice(0, 8);
  return `[REDACTED:${type}:${hash}]`;
}

function isAlreadyRedacted(value) {
  return value.includes('[REDACTED:');
}

function getLineNumber(text, index) {
  let line = 1;
  for (let i = 0; i < index && i < text.length; i++) {
    if (text.charCodeAt(i) === 10) line++;
  }
  return line;
}

function findSecretMatches(text) {
  if (typeof text !== 'string' || !text.length) return [];
  const rawSpans = [];

  for (const rule of SECRET_PATTERNS) {
    const re = new RegExp(rule.regex.source, rule.regex.flags);
    let m;
    while ((m = re.exec(text)) !== null) {
      let secretVal = m[0];
      let start = m.index;
      let end = m.index + m[0].length;

      if (rule.group && m[rule.group] !== undefined) {
        const grp = m[rule.group];
        const rel = m[0].lastIndexOf(grp);
        if (rel === -1) continue;
        start = m.index + rel;
        end = start + grp.length;
        secretVal = grp;
      }

      if (isAlreadyRedacted(secretVal)) continue;

      if (rule.preserveDbScheme) {
        const atIdx = secretVal.indexOf('@');
        const colonIdx = secretVal.indexOf(':', secretVal.indexOf('://') + 3);
        const passPart = colonIdx !== -1 && atIdx > colonIdx ? secretVal.slice(colonIdx + 1, atIdx) : secretVal;
        if (isLikelyPlaceholder(passPart)) continue;
      } else if (rule.type === 'GENERIC_SECRET_ASSIGNMENT' || rule.type === 'BEARER_TOKEN') {
        if (isLikelyPlaceholder(secretVal)) continue;
        if (secretVal.startsWith('http://') || secretVal.startsWith('https://')) continue;
        if (rule.requireEntropy && shannonEntropy(secretVal) < 3.2) continue;
      } else {
        // Explicit provider prefixes: still skip obvious repeated/dummy examples
        if (/^(?:sk-ant-|sk-proj-|sk-or-v1-|sk-|ghp_|AIza|xox[baprs]-|gsk_|xai-|hf_)(?:x+|0+|\*+|example|your|test|dummy)/i.test(secretVal)) {
          continue;
        }
        if (rule.type === 'OPENAI_LEGACY_KEY' && shannonEntropy(secretVal.slice(3)) < 3.0) continue;
        if (rule.type === 'TWILIO_AUTH_KEY' && shannonEntropy(secretVal.slice(2)) < 3.0) continue;
        if (rule.type === 'AWS_ACCESS_KEY_ID' && secretVal === 'AKIAIOSFODNN7EXAMPLE') continue;
      }

      rawSpans.push({
        start,
        end,
        type: rule.type,
        severity: rule.severity,
        hash: crypto.createHash('sha256').update(secretVal).digest('hex').slice(0, 8),
        length: secretVal.length,
        line: getLineNumber(text, start),
      });

      if (m[0].length === 0) re.lastIndex++;
    }
  }

  // Deduplicate overlapping spans (keep earlier / more-specific rule, or longer match)
  rawSpans.sort((a, b) => a.start - b.start || (b.end - b.start) - (a.end - a.start));
  const accepted = [];
  let cursor = -1;
  for (const span of rawSpans) {
    if (span.start < cursor) continue;
    accepted.push(span);
    cursor = span.end;
  }
  return accepted;
}

export function detectSecrets(text) {
  const matches = findSecretMatches(text);
  const byType = {};
  for (const m of matches) byType[m.type] = (byType[m.type] || 0) + 1;
  return {
    total: matches.length,
    byType,
    // Deliberately never echo raw secret values in detection metadata
    findings: matches.map((m) => ({
      type: m.type,
      severity: m.severity,
      line: m.line,
      hash: m.hash,
      length: m.length,
      placeholder: `[REDACTED:${m.type}:${m.hash}]`,
    })),
  };
}

export function redactText(text) {
  if (typeof text !== 'string' || !text.length) {
    return { redacted: typeof text === 'string' ? text : '', total: 0, byType: {}, findings: [] };
  }
  const matches = findSecretMatches(text);
  if (matches.length === 0) {
    return { redacted: text, total: 0, byType: {}, findings: [] };
  }
  let out = '';
  let last = 0;
  const byType = {};
  const findings = [];
  for (const m of matches) {
    out += text.slice(last, m.start);
    const placeholder = `[REDACTED:${m.type}:${m.hash}]`;
    out += placeholder;
    last = m.end;
    byType[m.type] = (byType[m.type] || 0) + 1;
    findings.push({
      type: m.type,
      severity: m.severity,
      line: m.line,
      hash: m.hash,
      length: m.length,
      placeholder,
    });
  }
  out += text.slice(last);
  return { redacted: out, total: matches.length, byType, findings };
}

export function redactObject(value, stats = { total: 0, byType: {}, findings: [] }) {
  if (typeof value === 'string') {
    const res = redactText(value);
    stats.total += res.total;
    for (const [k, v] of Object.entries(res.byType)) {
      stats.byType[k] = (stats.byType[k] || 0) + v;
    }
    stats.findings.push(...res.findings);
    return res.redacted;
  }
  if (Array.isArray(value)) {
    return value.map((item) => redactObject(item, stats));
  }
  if (value && typeof value === 'object') {
    const out = {};
    for (const [k, v] of Object.entries(value)) {
      out[k] = redactObject(v, stats);
    }
    return out;
  }
  return value;
}

export function redactStructuredContent(raw, filename = '') {
  const lower = filename.toLowerCase();
  const isNdjson = lower.endsWith('.ndjson') || lower.endsWith('.jsonl');
  const isJson = lower.endsWith('.json');

  if (isJson || (!isNdjson && raw.trim().startsWith('{') && !raw.trim().includes('\n{'))) {
    try {
      const parsed = JSON.parse(raw);
      const stats = { total: 0, byType: {}, findings: [] };
      const cleanObj = redactObject(parsed, stats);
      return {
        mode: 'json',
        redacted: JSON.stringify(cleanObj, null, 2) + '\n',
        total: stats.total,
        byType: stats.byType,
        findings: stats.findings,
      };
    } catch {
      // Fall through to plain text redaction if JSON is malformed
    }
  }

  if (isNdjson) {
    const lines = raw.split(/\r?\n/);
    const stats = { total: 0, byType: {}, findings: [] };
    const cleanLines = lines.map((line, idx) => {
      if (!line.trim()) return line;
      try {
        const parsed = JSON.parse(line);
        const before = stats.findings.length;
        const cleanObj = redactObject(parsed, stats);
        for (let i = before; i < stats.findings.length; i++) {
          stats.findings[i].line = idx + 1;
        }
        return JSON.stringify(cleanObj);
      } catch {
        const res = redactText(line);
        stats.total += res.total;
        for (const [k, v] of Object.entries(res.byType)) stats.byType[k] = (stats.byType[k] || 0) + v;
        for (const f of res.findings) stats.findings.push({ ...f, line: idx + 1 });
        return res.redacted;
      }
    });
    return {
      mode: 'ndjson',
      redacted: cleanLines.join('\n'),
      total: stats.total,
      byType: stats.byType,
      findings: stats.findings,
    };
  }

  const res = redactText(raw);
  return { mode: 'text', ...res };
}

export function createRedactingTransform() {
  let remainder = '';
  return new Transform({
    transform(chunk, _enc, cb) {
      const combined = remainder + chunk.toString('utf8');
      const lastNl = combined.lastIndexOf('\n');
      if (lastNl === -1) {
        remainder = combined;
        cb();
        return;
      }
      const complete = combined.slice(0, lastNl + 1);
      remainder = combined.slice(lastNl + 1);
      cb(null, redactText(complete).redacted);
    },
    flush(cb) {
      if (remainder) {
        cb(null, redactText(remainder).redacted);
        remainder = '';
      } else {
        cb();
      }
    },
  });
}

function collectFiles(targetPath) {
  const stat = fs.statSync(targetPath);
  if (stat.isFile()) return [targetPath];
  const out = [];
  const skipDirs = new Set(['.git', 'node_modules', '.venv', 'dist', 'build']);
  function walk(dir) {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      if (skipDirs.has(entry.name)) continue;
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) walk(full);
      else if (entry.isFile()) out.push(full);
    }
  }
  walk(targetPath);
  return out.sort();
}

export function redactFileOrDir(targetPath, options = {}) {
  const abs = path.resolve(targetPath);
  if (!fs.existsSync(abs)) {
    throw new Error(`Target path not found: ${abs}`);
  }
  const files = collectFiles(abs);
  const dryRun = options.dryRun !== false;
  const inPlace = Boolean(options.inPlace) && !dryRun;
  const outPath = options.out ? path.resolve(options.out) : null;

  const fileReports = [];
  const byType = {};
  let total = 0;

  for (const file of files) {
    const stat = fs.statSync(file);
    if (stat.size > MAX_FILE_BYTES) {
      fileReports.push({ file, skipped: true, reason: `exceeds ${MAX_FILE_BYTES} bytes`, total: 0, findings: [] });
      continue;
    }
    const buf = fs.readFileSync(file);
    if (buf.subarray(0, 8192).includes(0)) {
      fileReports.push({ file, skipped: true, reason: 'binary file', total: 0, findings: [] });
      continue;
    }
    const raw = buf.toString('utf8');
    const res = redactStructuredContent(raw, file);
    total += res.total;
    for (const [k, v] of Object.entries(res.byType)) byType[k] = (byType[k] || 0) + v;

    let writtenTo = null;
    if (!dryRun) {
      if (outPath && files.length === 1) {
        fs.mkdirSync(path.dirname(outPath), { recursive: true });
        fs.writeFileSync(outPath, res.redacted, 'utf8');
        writtenTo = outPath;
      } else if (inPlace && res.total > 0) {
        fs.writeFileSync(file, res.redacted, 'utf8');
        writtenTo = file;
      }
    }

    fileReports.push({
      file,
      mode: res.mode,
      skipped: false,
      total: res.total,
      byType: res.byType,
      findings: res.findings,
      writtenTo,
      redactedPreview: options.includeOutput ? res.redacted : undefined,
    });
  }

  return {
    target: abs,
    scannedFiles: files.length,
    totalSecrets: total,
    byType,
    status: total > 0 ? 'FINDINGS' : 'CLEAN',
    files: fileReports,
  };
}
