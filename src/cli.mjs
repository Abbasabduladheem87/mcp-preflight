#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { auditMcpFile } from './mcp_auditor.mjs';
import { generateHardenedPolicy } from './policy_generator.mjs';
import { startServer } from './server.mjs';
import { scanSkillTarget } from './skill_scanner.mjs';
import { redactFileOrDir } from './trace_redactor.mjs';

const USE_COLOR = Boolean(process.stdout.isTTY) && !process.env.NO_COLOR;
const C = {
  reset: USE_COLOR ? '\x1b[0m' : '',
  bold: USE_COLOR ? '\x1b[1m' : '',
  dim: USE_COLOR ? '\x1b[2m' : '',
  red: USE_COLOR ? '\x1b[38;2;204;112;93m' : '',
  green: USE_COLOR ? '\x1b[38;2;52;211;153m' : '',
  amber: USE_COLOR ? '\x1b[38;2;245;158;11m' : '',
  cyan: USE_COLOR ? '\x1b[38;2;56;189;248m' : '',
};

function sevColor(sev) {
  if (sev === 'CRITICAL' || sev === 'BLOCK') return C.red + C.bold;
  if (sev === 'HIGH' || sev === 'FAIL') return C.red;
  if (sev === 'MEDIUM' || sev === 'WARN') return C.amber;
  if (sev === 'PASS' || sev === 'CLEAN') return C.green + C.bold;
  return C.dim;
}

function parseFlags(argv) {
  const positional = [];
  const flags = {};
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a.startsWith('--')) {
      const key = a.slice(2);
      if (['json', 'live', 'in-place', 'dry-run', 'help'].includes(key)) {
        flags[key] = true;
      } else if (i + 1 < argv.length) {
        flags[key] = argv[++i];
      } else {
        throw new Error(`Missing value for flag --${key}`);
      }
    } else if (a === '-h') {
      flags.help = true;
    } else {
      positional.push(a);
    }
  }
  return { positional, flags };
}

function printHelp() {
  console.log(`${C.bold}MCP & Agent Skill Preflight Gate${C.reset} v1.0.0

Usage:
  node src/cli.mjs scan-skill <path> [--json]
  node src/cli.mjs audit-mcp <mcp-config-or-snapshot.json> [--live] [--timeout <ms>] [--emit-policy <file>] [--emit-config <file>] [--json]
  node src/cli.mjs redact <file-or-dir> [--dry-run | --in-place | --out <file>] [--json]
  node src/cli.mjs full-audit --skills <path> --mcp <file> --traces <path> [--live] [--emit-policy <file>] [--json]
  node src/cli.mjs serve [--port <port>]

Exit codes:
  0  PASS / CLEAN (no CRITICAL or HIGH findings)
  2  BLOCK / FAIL (CRITICAL or HIGH findings detected)
  1  Runtime or argument error`);
}

function printSkillReport(rep) {
  console.log(`\n${C.bold}[SKILL SCAN]${C.reset} ${rep.target}`);
  console.log(`  Files scanned: ${rep.scannedFiles} (skipped: ${rep.skippedFiles}) | Verdict: ${sevColor(rep.verdict)}${rep.verdict}${C.reset}`);
  console.log(`  CRITICAL: ${rep.counts.CRITICAL}  HIGH: ${rep.counts.HIGH}  MEDIUM: ${rep.counts.MEDIUM}  LOW: ${rep.counts.LOW}  INFO: ${rep.counts.INFO}`);
  for (const f of rep.findings.slice(0, 25)) {
    console.log(`  ${sevColor(f.severity)}${f.severity.padEnd(8)}${C.reset} ${f.ruleId}  ${f.file}:${f.line} — ${f.category}`);
    console.log(`           ${C.dim}${f.snippet}${C.reset}`);
    if (f.decodedPreview) {
      console.log(`           ${C.amber}decoded: ${f.decodedPreview}${C.reset}`);
    }
  }
  if (rep.findings.length > 25) {
    console.log(`  ${C.dim}... and ${rep.findings.length - 25} more findings (use --json for full list).${C.reset}`);
  }
}

function printMcpReport(rep) {
  console.log(`\n${C.bold}[MCP AUDIT]${C.reset} ${rep.target} (${rep.format})`);
  console.log(`  Servers: ${rep.totals.servers} | Tools: ${rep.totals.tools} | Boot tokens: ~${rep.totals.bootTokens.toLocaleString()} (icons: ~${rep.totals.iconTokens.toLocaleString()}) | Verdict: ${sevColor(rep.verdict)}${rep.verdict}${C.reset}`);
  for (const s of rep.servers) {
    const probeNote = s.probed ? (s.probeOk ? `${C.green}probed OK${C.reset} (${s.latencyMs}ms)` : `${C.amber}probe skipped/failed${C.reset}`) : `${C.dim}static only${C.reset}`;
    console.log(`  - ${C.cyan}${s.name}${C.reset} [${s.transport}] ${probeNote} | tools: ${s.tools.length} | tokens: ~${s.tokenMetrics.rawTokens.toLocaleString()} | code_exec: ${s.toolCounts.CODE_EXEC} destructive: ${s.toolCounts.DESTRUCTIVE}`);
  }
  for (const f of rep.findings.slice(0, 25)) {
    console.log(`  ${sevColor(f.severity)}${f.severity.padEnd(8)}${C.reset} ${f.ruleId}  [${f.server}] ${f.message}`);
  }
}

function printRedactReport(rep) {
  console.log(`\n${C.bold}[TRACE REDACTOR]${C.reset} ${rep.target}`);
  console.log(`  Files scanned: ${rep.scannedFiles} | Secrets found: ${rep.totalSecrets} | Status: ${sevColor(rep.status === 'CLEAN' ? 'CLEAN' : 'HIGH')}${rep.status}${C.reset}`);
  if (Object.keys(rep.byType).length > 0) {
    const breakdown = Object.entries(rep.byType).map(([k, v]) => `${k}=${v}`).join(', ');
    console.log(`  Breakdown: ${breakdown}`);
  }
  for (const fr of rep.files) {
    if (fr.skipped) continue;
    if (fr.total > 0) {
      console.log(`  - ${path.basename(fr.file)}: ${fr.total} secret(s) (${fr.writtenTo ? `written -> ${fr.writtenTo}` : 'dry-run'})`);
    }
  }
}

function hasHighOrCritical(counts) {
  return (counts?.CRITICAL || 0) > 0 || (counts?.HIGH || 0) > 0;
}

async function main() {
  const { positional, flags } = parseFlags(process.argv.slice(2));
  const cmd = positional[0];

  if (!cmd || flags.help || cmd === 'help') {
    printHelp();
    return 0;
  }

  if (cmd === 'serve') {
    const port = flags.port ? Number(flags.port) : 4820;
    await startServer({ port });
    return null; // keeps process alive
  }

  if (cmd === 'scan-skill') {
    const target = positional[1];
    if (!target) throw new Error('scan-skill requires a file or directory path.');
    const rep = scanSkillTarget(target);
    if (flags.json) console.log(JSON.stringify(rep, null, 2));
    else printSkillReport(rep);
    return hasHighOrCritical(rep.counts) ? 2 : 0;
  }

  if (cmd === 'audit-mcp') {
    const target = positional[1];
    if (!target) throw new Error('audit-mcp requires an MCP config or tools snapshot JSON path.');
    const rep = await auditMcpFile(target, {
      live: Boolean(flags.live),
      timeoutMs: flags.timeout ? Number(flags.timeout) : 8000,
    });
    let generated = null;
    if (flags['emit-policy'] || flags['emit-config']) {
      generated = generateHardenedPolicy(rep, rep.rawConfig);
      if (flags['emit-policy']) {
        fs.writeFileSync(path.resolve(flags['emit-policy']), JSON.stringify(generated.policy, null, 2) + '\n', 'utf8');
      }
      if (flags['emit-config'] && generated.sanitizedConfig) {
        fs.writeFileSync(path.resolve(flags['emit-config']), JSON.stringify(generated.sanitizedConfig, null, 2) + '\n', 'utf8');
      }
    }
    const output = { ...rep, rawConfig: undefined, ...(generated ? { policySummary: generated.policy.summary } : {}) };
    if (flags.json) console.log(JSON.stringify(output, null, 2));
    else {
      printMcpReport(rep);
      if (flags['emit-policy']) console.log(`  Policy written -> ${path.resolve(flags['emit-policy'])}`);
      if (flags['emit-config']) {
        if (generated.sanitizedConfig) console.log(`  Sanitized config written -> ${path.resolve(flags['emit-config'])}`);
        else console.log('  No sanitized config written: a tools/list snapshot has no server config.');
      }
    }
    return hasHighOrCritical(rep.counts) ? 2 : 0;
  }

  if (cmd === 'redact') {
    const target = positional[1];
    if (!target) throw new Error('redact requires a file or directory path.');
    const dryRun = flags['dry-run'] ? true : !(flags['in-place'] || flags.out);
    const rep = redactFileOrDir(target, {
      dryRun,
      inPlace: Boolean(flags['in-place']),
      out: flags.out || null,
    });
    if (flags.json) console.log(JSON.stringify(rep, null, 2));
    else printRedactReport(rep);
    return rep.totalSecrets > 0 ? 2 : 0;
  }

  if (cmd === 'full-audit') {
    const results = {};
    let shouldFail = false;
    if (flags.skills) {
      results.skills = scanSkillTarget(flags.skills);
      if (hasHighOrCritical(results.skills.counts)) shouldFail = true;
    }
    if (flags.mcp) {
      const mcp = await auditMcpFile(flags.mcp, {
        live: Boolean(flags.live),
        timeoutMs: flags.timeout ? Number(flags.timeout) : 8000,
      });
      if (flags['emit-policy']) {
        const gen = generateHardenedPolicy(mcp, mcp.rawConfig);
        fs.writeFileSync(path.resolve(flags['emit-policy']), JSON.stringify(gen.policy, null, 2) + '\n', 'utf8');
      }
      results.mcp = { ...mcp, rawConfig: undefined };
      if (hasHighOrCritical(mcp.counts)) shouldFail = true;
    }
    if (flags.traces) {
      results.traces = redactFileOrDir(flags.traces, { dryRun: true });
      if (results.traces.totalSecrets > 0) shouldFail = true;
    }
    if (!flags.skills && !flags.mcp && !flags.traces) {
      throw new Error('full-audit requires at least one of --skills, --mcp, or --traces.');
    }
    if (flags.json) {
      console.log(JSON.stringify({ verdict: shouldFail ? 'BLOCK' : 'PASS', ...results }, null, 2));
    } else {
      if (results.skills) printSkillReport(results.skills);
      if (results.mcp) printMcpReport(results.mcp);
      if (results.traces) printRedactReport(results.traces);
      console.log(`\n${C.bold}OVERALL VERDICT:${C.reset} ${sevColor(shouldFail ? 'BLOCK' : 'PASS')}${shouldFail ? 'BLOCK — resolve findings above' : 'PASS'}${C.reset}`);
    }
    return shouldFail ? 2 : 0;
  }

  throw new Error(`Unknown command: ${cmd}. Run with --help for usage.`);
}

main()
  .then((code) => {
    if (typeof code === 'number') process.exit(code);
  })
  .catch((err) => {
    console.error(`[ERROR] ${err.message}`);
    process.exit(1);
  });
