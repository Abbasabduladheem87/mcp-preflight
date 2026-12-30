# Quickstart (2 Minutes)

1. **Check Node.js** (requires v20+):
   ```bash
   node -v
   ```
2. **Verify everything passes on your machine:**
   ```bash
   npm test
   ```
   You should see `VERIFY_KIT_ALL_PASS`.
3. **See all 3 scanners catch real patterns on the included fixtures:**
   ```bash
   npm run demo
   ```
   Exit code `2` and a `BLOCK` verdict are expected for these intentionally risky fixtures.
4. **Open the local dark Workbench UI:**
   - Windows: double-click `start.bat`
   - macOS/Linux: `./start.sh`
   - Open the printed `http://127.0.0.1:4820` URL in your browser.
5. **Audit your own files safely:**
   - Skill folder: `node src/cli.mjs scan-skill /path/to/your-skill`
   - MCP config (static): `node src/cli.mjs audit-mcp /path/to/mcp.json`
   - MCP config (live probe + emit hardened policy):
     `node src/cli.mjs audit-mcp /path/to/mcp.json --live --emit-policy hardened-policy.json --emit-config sanitized-mcp.json`
   - Trace file (dry run): `node src/cli.mjs redact /path/to/trace.ndjson --dry-run`
   - Trace file (write clean copy): `node src/cli.mjs redact /path/to/trace.ndjson --out /path/to/trace.clean.ndjson`

## Troubleshooting
- **Port `4820` busy?** The server automatically tries `4821..4830` and prints the exact bound URL, or run `node src/cli.mjs serve --port 4900`.
- **Live MCP probe times out?** Increase `--timeout 15000`, or export an offline `tools/list` JSON snapshot (`{ "tools": [...] }`) and audit it statically without spawning anything.
- **Colors look odd in redirected CI logs?** ANSI colors automatically turn off when stdout is piped or `NO_COLOR=1` is set.
