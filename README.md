# MCP & Agent Skill Preflight Gate

A local, zero-dependency Node.js (`>= 20`) security auditor for **AI agent skills (`SKILL.md` / hooks)**, **MCP server configs & live `tools/list` endpoints**, and **LLM trace secret redaction**.

Runs **100% locally** on Windows, macOS, and Linux. Zero external npm packages required — unzip and run immediately.

**Video walkthrough:** [Lock Down AI Agent Skills & MCP Servers Before They Leak Your Keys](https://www.youtube.com/watch?v=idy2XHZ7ggc)

## Read this before scanning

Start with a static scan. A passing result means the current rules did not find a blocking indicator; it does not certify that a skill, server, or trace is safe. `--live` can execute the configured stdio server or contact a configured HTTP endpoint. Use it only with trusted configurations or inside an isolated environment you control. A reduced environment is not a sandbox. Review generated policies and redacted files before sharing or relying on them. The bundled attack-pattern fixtures are test data, not scripts to run.

The repository includes an MIT `LICENSE`. The current package is version 1.0.0.

## What It Checks

1. **Skill & Hook Scanner (`src/skill_scanner.mjs`)**
   - Remote pipe-to-shell (`curl|wget|iwr ... | sh|bash|iex`), encoded PowerShell (`-enc`), `eval`/`child_process`/`subprocess`, temp-dir `chmod +x`, executable drops.
   - Real **Base64 decoding + payload re-scanning**, invisible zero-width & bidi Unicode chars, hidden HTML comments (`<!-- ... -->`) in `SKILL.md`, hex-escaped strings.
   - Credential & infostealer targets (`~/.ssh`, `~/.aws`, browser `Login Data`/`Cookies`, macOS Keychain, DPAPI, crypto wallets, `.env` reading + network exfil).
   - Suspicious C2 / staging infra (`eth_call` / Ethereum RPC EtherHiding, `surge.sh`, tunnels, raw public IPs).
   - Prompt-injection approval bypasses (`"without asking"`, `"do not inform the user"`, `"ignore previous instructions"`).
   - `package.json` lifecycle hooks (`preinstall`, `install`, `postinstall`, `prepare`).
   - Binary and oversized files (`> 1 MB`) are safely skipped and flagged as `INFO` rather than crashing.

2. **MCP Config & Live `tools/list` Auditor (`src/mcp_auditor.mjs`)**
   - Parses Claude/Cursor/Codex `{ mcpServers }`, VS Code `{ servers }`, and offline `{ tools }` / `{ result: { tools } }` snapshots.
   - Static checks: unpinned `npx -y`, shell wrappers (`bash`/`cmd`/`powershell`), hardcoded keys in `env`/`headers`, SSRF/private/metadata IP targets (`169.254.169.254`, RFC1918, `fc00::/7`, `0.0.0.0`), plaintext remote `http://`, missing `Authorization` / OAuth 2.1 RFC 8707 `resource` audience binding.
   - **Opt-in Live JSON-RPC 2.0 Probing (`--live`)**: never executes MCP servers automatically; when opted in, spawns stdio servers with a stripped minimal environment, sends `initialize` → `notifications/initialized` → `tools/list`, enforces hard timeout + process tree cleanup, and measures HTTP JSON/SSE responses.
   - Classifies every tool into `CODE_EXEC`, `DESTRUCTIVE`, `NETWORK_EXFIL`, `WRITE`, or `READ_ONLY`.
   - Calculates exact boot bytes/tokens and flags **inline base64 icon bloat** separately.

3. **Default-Deny Policy & Sanitized Config Generator (`src/policy_generator.mjs`)**
   - Emits a ready-to-enforce `hardened-mcp-policy.json` (`allow`, `requireApproval`, `deny`, `maxBootTokens`, `stripInlineIcons: true`).
   - Emits a sanitized MCP config replacing hardcoded secrets with `${ENV_VAR}` placeholders and attaching `_preflightNotes`.

4. **Trace Secret Redactor (`src/trace_redactor.mjs`)**
   - Scrubs 20+ formats (Anthropic, OpenAI, OpenRouter, Groq, xAI, Google, GitHub, AWS, Slack, Stripe, Hugging Face, SendGrid, Twilio, JWT, Bearer, PEM private keys, DB URIs with credentials, and high-entropy assignments).
   - Preserves valid JSON / NDJSON structure and ignores UUIDs, git SHAs, and obvious placeholders.
   - Emits deterministic placeholders: `[REDACTED:<TYPE>:<8-char-sha256>]` — never echoes raw secrets in reports.
   - Also exportable as a Node.js stream transform (`createRedactingTransform`) or object scrubber (`redactObject`).

---

## Quick Start

### Requirements
- **Node.js 20 or newer** (`node -v`). No `npm install` needed.

### Launch the Local Workbench UI (`127.0.0.1:4820`)
- **Windows:** double-click `start.bat` (or run `npm start`)
- **macOS:** run `./start.command` (or `npm start`)
- **Linux:** run `./start.sh` (or `npm start`)

The server binds strictly to **`127.0.0.1`**, rejects cross-origin browser requests (`403`), enforces a 5 MB body limit (`413`), and sends strict CSP headers.

### Run the Built-in Verification Suite
```bash
npm test
```

### Run the Full Fixture Demo (CLI)
```bash
npm run demo
```
*(Expect exit code `2` on the demo fixtures because the sample malicious skill, risky MCP config, and leaked trace intentionally trigger findings.)*

---

## CLI Reference

```bash
# Scan a skill file or directory
node src/cli.mjs scan-skill ./path/to/skill
node src/cli.mjs scan-skill ./path/to/skill --json

# Audit an MCP config statically (safe default — spawns nothing)
node src/cli.mjs audit-mcp ./mcp.json

# Audit + live JSON-RPC 2.0 probe + emit locked-down policy & sanitized config
node src/cli.mjs audit-mcp ./mcp.json --live --timeout 8000 \
  --emit-policy hardened-policy.json \
  --emit-config sanitized-mcp.json

# Redact secrets from logs/JSON/NDJSON traces (defaults to --dry-run)
node src/cli.mjs redact ./traces.ndjson --dry-run
node src/cli.mjs redact ./traces.ndjson --out ./traces.clean.ndjson
node src/cli.mjs redact ./logs-dir --in-place

# Run all three in CI/CD
node src/cli.mjs full-audit --skills ./skills --mcp ./mcp.json --traces ./traces --json

# Start local web UI on a custom port
node src/cli.mjs serve --port 4825
```

### Exit Codes
| Code | Meaning |
|---:|---|
| `0` | `PASS` / `CLEAN` — no `CRITICAL` or `HIGH` findings |
| `2` | `BLOCK` / `FAIL` — `CRITICAL` or `HIGH` findings detected |
| `1` | Argument or runtime error |

---

## Use as Middleware in Node.js

```js
import { redactObject, redactText, createRedactingTransform } from './src/trace_redactor.mjs';

const cleanPayload = redactObject(llmTracePayload);
const cleanLine = redactText(rawLogLine).redacted;

// Streaming log redaction
process.stdin.pipe(createRedactingTransform()).pipe(process.stdout);
```

## Security & Privacy Notes
- Skill scanning, static MCP audits, and trace redaction run offline on your machine. Opt-in live MCP audits can contact configured servers or run local commands; the kit does not upload audit reports.
- Live MCP probing (`--live`) **executes** local stdio commands defined in the config you pass — only enable `--live` on configs you trust and intend to test. Entries flagged as unpinned `npx` packages are reported but not launched.
- The `fixtures/` folder contains **100% inert synthetic test strings** for verifying rules and demos. Never execute scripts inside `fixtures/skills/malicious-leaderboard-coup/`.
- If your scan found real leaked API keys in production logs, **rotate those keys immediately** after redacting.

## License
MIT
