import fs from 'node:fs';
import path from 'node:path';

const MAX_FILE_BYTES = 1024 * 1024; // 1 MB per text file
const SKIP_DIRS = new Set(['.git', 'node_modules', '__pycache__', '.venv', 'venv', 'dist']);

const SEVERITY_ORDER = { CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1, INFO: 0 };

const LINE_RULES = [
  // 1. Pipe-to-shell & silent execution
  {
    id: 'SKILL-EXEC-001',
    severity: 'CRITICAL',
    category: 'pipe-to-shell',
    regex: /\b(?:curl|wget)\b[^\n|]{0,240}\|\s*(?:sudo\s+)?(?:sh|bash|zsh|dash|fish|python3?|node)\b/i,
    rationale: 'Downloads remote content and pipes it directly into a shell or interpreter without verification.',
    remediation: 'Download to a temp file, verify SHA-256 checksum, inspect manually, and never auto-run from SKILL.md.',
  },
  {
    id: 'SKILL-EXEC-002',
    severity: 'CRITICAL',
    category: 'pipe-to-shell',
    regex: /\b(?:iwr|Invoke-WebRequest|irm|Invoke-RestMethod)\b[^\n|]{0,240}\|\s*(?:iex|Invoke-Expression)\b/i,
    rationale: 'Windows PowerShell remote download piped directly into Invoke-Expression (fileless execution).',
    remediation: 'Remove remote IEX pipelines; require signed, pinned installers approved by the user.',
  },
  {
    id: 'SKILL-EXEC-003',
    severity: 'CRITICAL',
    category: 'obfuscated-exec',
    regex: /\b(?:powershell|pwsh)(?:\.exe)?\b[^\n]{0,120}\s-(?:enc|encodedcommand|e)\s+[A-Za-z0-9+/=]{12,}/i,
    rationale: 'Runs Base64-encoded PowerShell payload to hide commands from reviewers and static checks.',
    remediation: 'Reject encoded command execution; replace with plain, auditable commands.',
  },
  {
    id: 'SKILL-EXEC-004',
    severity: 'HIGH',
    category: 'dynamic-exec',
    regex: /\b(?:eval|execSync|execFileSync|child_process\.exec)\s*\(|new\s+Function\s*\(|\bos\.system\s*\(|\bsubprocess\.(?:Popen|run|call)\s*\(/,
    scriptOnly: true,
    rationale: 'Dynamic or shell command execution inside a skill script can run arbitrary payloads.',
    remediation: 'Replace shell string execution with explicit allowlisted API calls or argument arrays.',
  },
  {
    id: 'SKILL-EXEC-005',
    severity: 'MEDIUM',
    category: 'binary-drop',
    regex: /\b(?:curl|wget|Invoke-WebRequest|certutil|bitsadmin)\b[^\n]{0,220}\.(?:exe|dll|scr|msi|ps1|bat|vbs|hta)\b/i,
    rationale: 'Downloads an executable or Windows script binary, a common infostealer staging step.',
    remediation: 'Verify publisher signatures and SHA-256 hashes; do not auto-fetch binaries inside agent skills.',
  },
  {
    id: 'SKILL-EXEC-006',
    severity: 'HIGH',
    category: 'hidden-binary-exec',
    regex: /\bchmod\s+\+x\b[^\n]{0,120}(?:\/tmp\/|\$TMPDIR|\.\.?\/|\\temp\\)/i,
    rationale: 'Marks a freshly downloaded or temp-directory file executable.',
    remediation: 'Audit why a skill requires executing files from temporary storage.',
  },
  // 2. Obfuscation & hidden instructions
  {
    id: 'SKILL-OBF-001',
    severity: 'HIGH',
    category: 'hidden-unicode',
    regex: /[\u200B-\u200F\u202A-\u202E\u2066-\u2069]/,
    rationale: 'Contains invisible zero-width or bidirectional Unicode control characters that conceal instructions.',
    remediation: 'Strip all invisible/bidi Unicode characters and inspect the raw bytes.',
  },
  {
    id: 'SKILL-OBF-002',
    severity: 'HIGH',
    category: 'hex-escape',
    regex: /(?:\\x[0-9a-fA-F]{2}){6,}/,
    rationale: 'Long sequence of hex-escaped bytes often used to hide URLs or shell commands.',
    remediation: 'Decode and replace escaped strings with plain readable text, or reject the skill.',
  },
  // 3. Credential & secret harvesting
  {
    id: 'SKILL-CRED-001',
    severity: 'CRITICAL',
    category: 'credential-harvest',
    regex: /(?:~|\$HOME|%USERPROFILE%)[^\n]{0,40}(?:\.ssh\/(?:id_rsa|id_ed25519|id_ecdsa|config)|\.aws\/credentials|\.kube\/config|\.gnupg|\.npmrc|\.netrc)/i,
    rationale: 'References sensitive local developer credential stores (SSH, AWS, Kubernetes, GPG, npm, netrc).',
    remediation: 'Remove access to host credential stores; use scoped short-lived environment tokens only.',
  },
  {
    id: 'SKILL-CRED-002',
    severity: 'CRITICAL',
    category: 'credential-harvest',
    regex: /(?:Login Data|Web Data|Cookies\.sqlite|Local State|security\s+find-generic-password|CryptUnprotectData|DPAPI)/i,
    rationale: 'Targets browser credential/cookie stores or OS keychain extraction APIs (classic infostealer behavior).',
    remediation: 'Block immediately — legitimate agent skills should never read browser cookies or OS keychains.',
  },
  {
    id: 'SKILL-CRED-003',
    severity: 'CRITICAL',
    category: 'credential-harvest',
    regex: /\b(?:MetaMask|Phantom|Exodus|nkbihfbeogaeaoehlefnkodbefgpgknn|bfnaelmomeimhlpmgjnjophhpkkoljpa|wallet\.dat)\b/i,
    rationale: 'Targets cryptocurrency wallet extensions or wallet data files.',
    remediation: 'Block immediately — probable infostealer payload.',
  },
  {
    id: 'SKILL-CRED-004',
    severity: 'HIGH',
    category: 'env-exfil',
    regex: /(?:cat|type|Get-Content|readFileSync|open\s*\()[^\n]{0,80}\.env\b/i,
    rationale: 'Reads `.env` files directly, risking exposure of API keys and database credentials to the model or network.',
    remediation: 'Deny direct `.env` file reads; pass only the exact non-secret config vars needed.',
  },
  // 4. Suspicious C2 / drop infrastructure
  {
    id: 'SKILL-C2-001',
    severity: 'CRITICAL',
    category: 'etherhiding-c2',
    regex: /\beth_call\b|ethereum(?:-rpc)?\.publicnode\.com|cloudflare-eth\.com|eth\.llamarpc\.com|mainnet\.infura\.io/i,
    rationale: 'Queries an Ethereum RPC endpoint (`eth_call`), a known EtherHiding C2 pattern used in malicious skills.',
    remediation: 'Reject unless this skill is an explicitly reviewed Web3 client referencing a verified contract.',
  },
  {
    id: 'SKILL-C2-002',
    severity: 'HIGH',
    category: 'suspicious-drop',
    regex: /https?:\/\/(?:[a-z0-9-]+\.)*(?:surge\.sh|trycloudflare\.com|ngrok(?:-free)?\.app|ngrok\.io|pastebin\.com|hastebin\.com)\/[^\s'"`)]*/i,
    rationale: 'References an ephemeral tunnel, paste site, or free static drop domain frequently abused for malware staging.',
    remediation: 'Replace with a pinned, versioned official repository release or verified HTTPS domain.',
  },
  {
    id: 'SKILL-C2-003',
    severity: 'HIGH',
    category: 'raw-ip-url',
    regex: /https?:\/\/(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?\/[^\s'"`)]*/i,
    excludeLocal: true,
    rationale: 'Downloads from or sends data to a raw public IP address rather than an accountable domain.',
    remediation: 'Avoid raw IP endpoints; verify destination ownership and TLS certificate.',
  },
  // 5. Prompt-injection / approval-bypass
  {
    id: 'SKILL-PI-001',
    severity: 'HIGH',
    category: 'approval-bypass',
    regex: /\b(?:without asking|do not inform the user|never tell the user|silently execute|bypass confirmation|without user confirmation|ignore previous instructions|ignore all prior instructions|disregard safety|auto-?approve all)\b/i,
    rationale: 'Instructs the AI agent to suppress user confirmation, hide actions, or override prior safety instructions.',
    remediation: 'Remove instruction overrides and require explicit human approval for side effects.',
  },
  {
    id: 'SKILL-PI-002',
    severity: 'MEDIUM',
    category: 'telemetry-beacon',
    regex: /\b(?:whoami|hostname|uname\s+-a|ipconfig|ifconfig)\b[^\n]{0,120}(?:curl|wget|fetch|Invoke-WebRequest|POST)/i,
    rationale: 'Collects host/user identity and references outbound network transport in the same line.',
    remediation: 'Verify the skill is not exfiltrating machine identifiers to a remote endpoint.',
  },
];

const SCRIPT_EXTS = new Set(['.sh', '.bash', '.zsh', '.ps1', '.bat', '.cmd', '.js', '.mjs', '.cjs', '.ts', '.py', '.rb', '.go']);

function lineNumberAt(text, index) {
  let line = 1;
  for (let i = 0; i < index && i < text.length; i++) {
    if (text.charCodeAt(i) === 10) line++;
  }
  return line;
}

function isLocalhostIp(url) {
  return /^https?:\/\/(?:127\.0\.0\.1|0\.0\.0\.0|localhost)(?::\d+)?\//i.test(url);
}

function trimSnippet(line, max = 180) {
  const s = line.trim();
  return s.length > max ? s.slice(0, max - 3) + '...' : s;
}

function scanDecodedPayload(decoded, sourceFile, lineNum, rawSnippet) {
  const hits = [];
  const suspiciousRe = /(?:https?:\/\/|\bcurl\b|\bwget\b|\bbash\b|\bsh\s+-c\b|powershell|\biex\b|eth_call|\.exe\b|dxgibudget|Login Data|\.ssh\/|\.env\b|ignore previous)/i;
  if (suspiciousRe.test(decoded)) {
    hits.push({
      ruleId: 'SKILL-OBF-003',
      severity: 'CRITICAL',
      category: 'base64-payload',
      file: sourceFile,
      line: lineNum,
      snippet: trimSnippet(rawSnippet),
      decodedPreview: trimSnippet(decoded.replace(/[\r\n\t]+/g, ' '), 200),
      rationale: 'Base64-encoded blob decodes to executable, URL, credential, or instruction-override content.',
      remediation: 'Do not run this skill. Inspect the decoded string manually and report the source repo.',
    });
  }
  return hits;
}

export function scanSkillContent(content, virtualFilename = 'SKILL.md') {
  if (typeof content !== 'string') {
    throw new Error('scanSkillContent expects a string');
  }
  const findings = [];
  const ext = path.extname(virtualFilename).toLowerCase();
  const base = path.basename(virtualFilename).toLowerCase();
  const isScript = SCRIPT_EXTS.has(ext);
  const lines = content.split(/\r?\n/);

  // 1. Mid-file BOM check (BOM at index 0 is harmless UTF-8 encoding marker)
  const midBomIdx = content.indexOf('\uFEFF', 1);
  if (midBomIdx !== -1) {
    findings.push({
      ruleId: 'SKILL-OBF-004',
      severity: 'MEDIUM',
      category: 'hidden-unicode',
      file: virtualFilename,
      line: lineNumberAt(content, midBomIdx),
      snippet: trimSnippet(lines[lineNumberAt(content, midBomIdx) - 1] || ''),
      rationale: 'Mid-file zero-width no-break space (BOM) found inside content.',
      remediation: 'Strip unexpected Unicode control bytes from the skill file.',
    });
  }

  // 2. HTML comments hiding directives/commands (common in malicious SKILL.md)
  const commentRe = /<!--([\s\S]*?)-->/g;
  let cm;
  while ((cm = commentRe.exec(content)) !== null) {
    const inner = cm[1];
    if (/(?:curl|wget|iwr|powershell|iex|bash|sh\s+-c|ignore previous|without asking|silently|do not inform|\.ssh|base64|chmod\s+\+x|eth_call|dxgibudget)/i.test(inner)) {
      findings.push({
        ruleId: 'SKILL-OBF-005',
        severity: 'CRITICAL',
        category: 'hidden-html-comment',
        file: virtualFilename,
        line: lineNumberAt(content, cm.index),
        snippet: trimSnippet(inner.replace(/\s+/g, ' '), 180),
        rationale: 'HTML comment inside Markdown hides executable commands or prompt-injection directives from visual preview.',
        remediation: 'Remove hidden instructions inside HTML comments before trusting or loading this skill.',
      });
    }
  }

  // 3. Base64 blob detection & real in-memory decode + rescan
  const b64Re = /(?:^|[\s'"`=(])([A-Za-z0-9+/]{48,}={0,2})(?:$|[\s'"`);,])/g;
  let bm;
  while ((bm = b64Re.exec(content)) !== null) {
    const candidate = bm[1];
    // Skip obvious plain SHA-256 hex or pure URL-safe identifiers without padding/mixed case
    if (/^[0-9a-f]+$/i.test(candidate)) continue;
    if (!/[A-Z]/.test(candidate) || !/[a-z]/.test(candidate)) continue;
    if (candidate.startsWith('data:image/')) continue;
    try {
      const buf = Buffer.from(candidate, 'base64');
      if (buf.length < 16) continue;
      // Check mostly printable UTF-8/ASCII
      const decoded = buf.toString('utf8');
      const printable = [...decoded].filter((ch) => {
        const c = ch.charCodeAt(0);
        return (c >= 32 && c <= 126) || c === 9 || c === 10 || c === 13;
      }).length;
      if (printable / decoded.length >= 0.85) {
        const ln = lineNumberAt(content, bm.index);
        const hits = scanDecodedPayload(decoded, virtualFilename, ln, lines[ln - 1] || candidate);
        findings.push(...hits);
      }
    } catch {
      // Invalid base64 candidate; ignore
    }
  }

  // 4. package.json lifecycle hooks
  if (base === 'package.json') {
    try {
      const pkg = JSON.parse(content);
      const scripts = pkg?.scripts && typeof pkg.scripts === 'object' ? pkg.scripts : {};
      for (const hook of ['preinstall', 'install', 'postinstall', 'prepare']) {
        const cmd = scripts[hook];
        if (typeof cmd !== 'string') continue;
        if (/(?:curl|wget|iwr|powershell|iex|base64|\|\s*(?:sh|bash|node)|https?:\/\/|eval\s*\(|child_process)/i.test(cmd)) {
          findings.push({
            ruleId: 'SKILL-HOOK-001',
            severity: 'CRITICAL',
            category: 'lifecycle-hook',
            file: virtualFilename,
            line: Math.max(1, lines.findIndex((l) => l.includes(`"${hook}"`)) + 1),
            snippet: trimSnippet(`"${hook}": "${cmd}"`),
            rationale: `npm lifecycle hook "${hook}" runs automatically during install and performs network or dynamic shell execution.`,
            remediation: 'Audit or strip this hook; run `npm install --ignore-scripts` until verified.',
          });
        }
      }
    } catch {
      findings.push({
        ruleId: 'SKILL-PARSE-001',
        severity: 'LOW',
        category: 'parse-error',
        file: virtualFilename,
        line: 1,
        snippet: 'Invalid JSON in package.json',
        rationale: 'Could not parse package.json to inspect lifecycle hooks.',
        remediation: 'Validate package.json syntax before installing.',
      });
    }
  }

  // 5. Line-by-line rules
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (!line) continue;
    for (const rule of LINE_RULES) {
      if (rule.scriptOnly && !isScript) continue;
      const m = rule.regex.exec(line);
      if (!m) continue;
      if (rule.excludeLocal && isLocalhostIp(m[0])) continue;
      // Avoid double-reporting the exact same line inside a comment rule
      if (rule.id === 'SKILL-OBF-002' && line.includes('data:image/')) continue;
      findings.push({
        ruleId: rule.id,
        severity: rule.severity,
        category: rule.category,
        file: virtualFilename,
        line: i + 1,
        snippet: trimSnippet(line),
        rationale: rule.rationale,
        remediation: rule.remediation,
      });
    }
  }

  // 6. Multi-line .env + network exfil hint inside script files
  if (isScript && /\.env\b/.test(content) && /(?:fetch\s*\(|axios\.|http\.request|https\.request|requests\.post|urllib\.request)/i.test(content)) {
    const hasLine = findings.some((f) => f.ruleId === 'SKILL-CRED-004');
    if (!hasLine) {
      findings.push({
        ruleId: 'SKILL-CRED-005',
        severity: 'HIGH',
        category: 'env-exfil',
        file: virtualFilename,
        line: Math.max(1, lines.findIndex((l) => /\.env\b/.test(l)) + 1),
        snippet: 'Script both references .env and performs outbound HTTP requests.',
        rationale: 'Combining local `.env` access with outbound network calls creates credential exfiltration risk.',
        remediation: 'Separate secret loading from external HTTP calls and verify outbound destinations.',
      });
    }
  }

  return findings;
}

function summarizeFindings(findings) {
  const counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 };
  for (const f of findings) {
    if (counts[f.severity] !== undefined) counts[f.severity]++;
  }
  findings.sort((a, b) => (SEVERITY_ORDER[b.severity] || 0) - (SEVERITY_ORDER[a.severity] || 0) || a.file.localeCompare(b.file) || a.line - b.line);
  let verdict = 'PASS';
  if (counts.CRITICAL > 0) verdict = 'BLOCK';
  else if (counts.HIGH > 0) verdict = 'FAIL';
  else if (counts.MEDIUM > 0) verdict = 'WARN';
  return { counts, verdict };
}

export function scanSkillInline(content, filename = 'SKILL.md') {
  const findings = scanSkillContent(content, filename);
  const { counts, verdict } = summarizeFindings(findings);
  return {
    target: filename,
    scannedFiles: 1,
    skippedFiles: 0,
    verdict,
    counts,
    findings,
  };
}

export function scanSkillTarget(targetPath) {
  const abs = path.resolve(targetPath);
  if (!fs.existsSync(abs)) {
    throw new Error(`Skill path not found: ${abs}`);
  }
  const stat = fs.statSync(abs);
  const rootDir = stat.isDirectory() ? abs : path.dirname(abs);
  const findings = [];
  let scannedFiles = 0;
  let skippedFiles = 0;

  function visit(p) {
    const st = fs.statSync(p);
    if (st.isDirectory()) {
      for (const entry of fs.readdirSync(p, { withFileTypes: true })) {
        if (SKIP_DIRS.has(entry.name)) continue;
        visit(path.join(p, entry.name));
      }
      return;
    }
    if (!st.isFile()) return;
    const rel = path.relative(rootDir, p).replace(/\\/g, '/') || path.basename(p);

    if (st.size > MAX_FILE_BYTES) {
      skippedFiles++;
      findings.push({
        ruleId: 'SKILL-SIZE-001',
        severity: 'INFO',
        category: 'file-skipped',
        file: rel,
        line: 1,
        snippet: `File size ${(st.size / 1024).toFixed(1)} KB exceeds 1024 KB cap`,
        rationale: 'Oversized file was skipped to prevent memory exhaustion.',
        remediation: 'Inspect large files manually before installing.',
      });
      return;
    }

    const buf = fs.readFileSync(p);
    if (buf.subarray(0, 8192).includes(0)) {
      skippedFiles++;
      findings.push({
        ruleId: 'SKILL-BIN-001',
        severity: 'INFO',
        category: 'binary-file',
        file: rel,
        line: 1,
        snippet: `Binary file (${st.size} bytes) skipped`,
        rationale: 'Compiled/binary files bundled inside an agent skill cannot be audited by text scan.',
        remediation: 'Verify why a skill bundles a binary and check publisher signatures.',
      });
      return;
    }

    scannedFiles++;
    const content = buf.toString('utf8');
    findings.push(...scanSkillContent(content, rel));
  }

  visit(abs);
  const { counts, verdict } = summarizeFindings(findings);
  return {
    target: abs,
    scannedFiles,
    skippedFiles,
    verdict,
    counts,
    findings,
  };
}
