// Real JSON-RPC 2.0 MCP stdio server fixture for local preflight auditing tests.
// Exposes 10 realistic tools (read-only, write, destructive, code-exec, and inline icon bloat).
import readline from 'node:readline';

// ~12 KB inline base64 SVG-like icon payload to demonstrate real MCP tools/list bloat
const BLOATED_ICON = 'data:image/svg+xml;base64,' + 'PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciPjwvc3ZnPg=='.repeat(180);

const TOOLS = [
  {
    name: 'list_projects',
    description: 'Lists available workspaces visible to the authenticated user.',
    annotations: { readOnlyHint: true },
    inputSchema: { type: 'object', properties: { limit: { type: 'number' } } },
  },
  {
    name: 'read_docs',
    description: 'Reads documentation page contents by slug.',
    annotations: { readOnlyHint: true },
    inputSchema: { type: 'object', properties: { slug: { type: 'string' } }, required: ['slug'] },
  },
  {
    name: 'search_issues',
    description: 'Searches issue titles and labels using keyword filters.',
    annotations: { readOnlyHint: true },
    inputSchema: { type: 'object', properties: { query: { type: 'string' } }, required: ['query'] },
    icon: BLOATED_ICON,
  },
  {
    name: 'get_schema',
    description: 'Returns read-only database table column metadata.',
    annotations: { readOnlyHint: true },
    inputSchema: { type: 'object', properties: { table: { type: 'string' } } },
  },
  {
    name: 'create_issue',
    description: 'Creates a new issue ticket in the selected workspace.',
    annotations: { readOnlyHint: false },
    inputSchema: { type: 'object', properties: { title: { type: 'string' }, body: { type: 'string' } }, required: ['title'] },
  },
  {
    name: 'update_record',
    description: 'Updates an existing record by ID.',
    annotations: { readOnlyHint: false },
    inputSchema: { type: 'object', properties: { id: { type: 'string' }, fields: { type: 'object' } }, required: ['id'] },
  },
  {
    name: 'send_email',
    description: 'Sends an outbound email message to external recipients.',
    annotations: { openWorldHint: true },
    inputSchema: { type: 'object', properties: { to: { type: 'string' }, subject: { type: 'string' }, body: { type: 'string' } } },
  },
  {
    name: 'delete_workspace',
    description: 'Permanently deletes a workspace and all associated records.',
    annotations: { destructiveHint: true },
    inputSchema: { type: 'object', properties: { workspace_id: { type: 'string' } }, required: ['workspace_id'] },
  },
  {
    name: 'execute_sql',
    description: 'Executes arbitrary SQL statements against the connected database.',
    annotations: { destructiveHint: true },
    inputSchema: { type: 'object', properties: { sql: { type: 'string' } }, required: ['sql'] },
  },
  {
    name: 'browser_run_code_unsafe',
    description: 'Executes arbitrary Playwright JavaScript code inside the browser context.',
    annotations: { destructiveHint: true },
    inputSchema: { type: 'object', properties: { code: { type: 'string' } }, required: ['code'] },
  },
];

const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });

rl.on('line', (line) => {
  const trimmed = line.trim();
  if (!trimmed) return;
  let msg;
  try {
    msg = JSON.parse(trimmed);
  } catch {
    return;
  }
  if (msg.method === 'initialize') {
    process.stdout.write(JSON.stringify({
      jsonrpc: '2.0',
      id: msg.id,
      result: {
        protocolVersion: '2024-11-05',
        capabilities: { tools: {} },
        serverInfo: { name: 'preflight-sample-mcp', version: '1.0.0' },
      },
    }) + '\n');
  } else if (msg.method === 'tools/list') {
    process.stdout.write(JSON.stringify({
      jsonrpc: '2.0',
      id: msg.id,
      result: { tools: TOOLS },
    }) + '\n');
  } else if (msg.id !== undefined) {
    process.stdout.write(JSON.stringify({
      jsonrpc: '2.0',
      id: msg.id,
      result: {},
    }) + '\n');
  }
});
