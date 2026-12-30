import { detectSecrets } from './trace_redactor.mjs';

function toEnvPlaceholder(serverName, keyName) {
  const safeServer = serverName.toUpperCase().replace(/[^A-Z0-9]+/g, '_').replace(/^_|_$/g, '');
  const safeKey = keyName.toUpperCase().replace(/[^A-Z0-9]+/g, '_').replace(/^_|_$/g, '');
  return `\${${safeServer}_${safeKey}}`;
}

export function generateHardenedPolicy(mcpAuditResult, originalConfig = null) {
  const allow = [];
  const requireApproval = [];
  const deny = [];
  const serverPolicies = {};

  for (const srv of mcpAuditResult.servers || []) {
    const srvAllow = [];
    const srvApprove = [];
    const srvDeny = [];

    for (const tool of srv.tools || []) {
      const qualified = `${srv.name}:${tool.name}`;
      if (tool.classification === 'CODE_EXEC' || tool.classification === 'DESTRUCTIVE') {
        deny.push({ tool: qualified, reason: tool.classification, reasons: tool.reasons });
        srvDeny.push(tool.name);
      } else if (tool.classification === 'WRITE' || tool.classification === 'NETWORK_EXFIL') {
        requireApproval.push({ tool: qualified, reason: tool.classification, reasons: tool.reasons });
        srvApprove.push(tool.name);
      } else {
        allow.push(qualified);
        srvAllow.push(tool.name);
      }
    }

    serverPolicies[srv.name] = {
      defaultAction: 'deny',
      allow: srvAllow.sort(),
      requireApproval: srvApprove.sort(),
      deny: srvDeny.sort(),
      maxBootTokens: Math.max(1500, Math.min(8000, srv.tokenMetrics?.cleanTokens || 2500)),
      stripInlineIcons: true,
    };
  }

  const policy = {
    schemaVersion: '1.0',
    generatedAt: new Date().toISOString(),
    defaultAction: 'deny',
    stripInlineIcons: true,
    maxBootTokensPerServer: 4000,
    summary: {
      allowedCount: allow.length,
      requireApprovalCount: requireApproval.length,
      deniedCount: deny.length,
    },
    servers: serverPolicies,
    allow: allow.sort(),
    requireApproval,
    deny,
  };

  let sanitizedConfig = null;
  if (originalConfig && typeof originalConfig === 'object') {
    const containerKey = originalConfig.mcpServers ? 'mcpServers' : originalConfig.servers ? 'servers' : null;
    if (containerKey && typeof originalConfig[containerKey] === 'object') {
      const cleanedServers = {};
      for (const [name, rawSrv] of Object.entries(originalConfig[containerKey])) {
        const srv = structuredClone(rawSrv);
        const notes = [];

        if (srv.env && typeof srv.env === 'object') {
          for (const [k, v] of Object.entries(srv.env)) {
            if (typeof v === 'string' && detectSecrets(v).total > 0) {
              srv.env[k] = toEnvPlaceholder(name, k);
              notes.push(`Replaced hardcoded secret in env.${k} with placeholder.`);
            }
          }
        }

        if (srv.headers && typeof srv.headers === 'object') {
          for (const [k, v] of Object.entries(srv.headers)) {
            if (typeof v === 'string' && detectSecrets(v).total > 0) {
              const prefix = /^bearer\s+/i.test(v) ? 'Bearer ' : '';
              srv.headers[k] = `${prefix}${toEnvPlaceholder(name, k)}`;
              notes.push(`Replaced hardcoded secret in headers.${k} with placeholder.`);
            }
          }
        }

        const srvFindings = (mcpAuditResult.findings || []).filter((f) => f.server === name);
        for (const f of srvFindings) {
          if (f.ruleId === 'MCP-CFG-001') notes.push('Pin exact package version (e.g., @modelcontextprotocol/server-filesystem@1.2.3).');
          if (f.ruleId === 'MCP-SSRF-001') notes.push('Verify or block private/metadata IP URL before deploying.');
          if (f.ruleId === 'MCP-AUTH-001') notes.push('Add OAuth 2.1 (RFC 8707 audience-bound) or Authorization header.');
          if (f.ruleId === 'MCP-TLS-001') notes.push('Switch remote transport URL from http:// to https://.');
        }

        const dedupNotes = [...new Set(notes)];
        if (dedupNotes.length > 0) srv._preflightNotes = dedupNotes;
        if (serverPolicies[name]) {
          srv._preflightPolicy = {
            defaultAction: 'deny',
            allowTools: serverPolicies[name].allow,
            denyTools: serverPolicies[name].deny,
          };
        }
        cleanedServers[name] = srv;
      }

      sanitizedConfig = {
        ...originalConfig,
        [containerKey]: cleanedServers,
      };
    }
  }

  return { policy, sanitizedConfig };
}
