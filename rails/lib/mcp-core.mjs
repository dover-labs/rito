// SPDX-License-Identifier: Apache-2.0
// Zero-dependency Model Context Protocol (MCP 2025-03-26) JSON-RPC 2.0 runtime.
// Supports stdio (default) and optional loopback HTTP, with --offline and --read-only gates.
import http from 'node:http';
import readline from 'node:readline';
import { canonicalJson } from './canonical.mjs';

export const MCP_PROTOCOL_VERSION = '2025-03-26';

const MUTATING_VERB_RE =
  /^(anchor|broadcast|burn|charge|commit|create|delete|deploy|deposit|destroy|drop|edit|execute|grant|install|kill|merge|mint|modify|move|order|pay|post|publish|purchase|push|refund|remove|rename|reset|revoke|sell|send|set|sign|spend|store|submit|swap|sweep|trade|transfer|uninstall|update|upload|withdraw)(_|$)/i;

export function isMutatingToolName(name) {
  return MUTATING_VERB_RE.test(String(name || ''));
}

export function createMcpServer({
  name,
  version,
  tools,
  resources = [],
  offline = true,
  readOnly = true,
}) {
  const toolMap = new Map();
  for (const t of tools) {
    const mutating = Boolean(t.mutating) || isMutatingToolName(t.name);
    const openWorld = Boolean(t.openWorld);
    toolMap.set(t.name, {
      ...t,
      mutating,
      openWorld,
      annotations: {
        readOnlyHint: !mutating,
        destructiveHint: false,
        idempotentHint: !mutating,
        openWorldHint: openWorld,
        ...(t.annotations || {}),
      },
    });
  }

  const resourceMap = new Map(resources.map((r) => [r.uri, r]));

  function visibleTools() {
    const out = [];
    for (const t of toolMap.values()) {
      if (readOnly && t.mutating) continue;
      if (offline && t.openWorld) continue;
      out.push({
        name: t.name,
        description: t.description,
        inputSchema: t.inputSchema || { type: 'object', properties: {}, additionalProperties: false },
        annotations: t.annotations,
      });
    }
    return out;
  }

  async function handleRequest(req) {
    if (!req || req.jsonrpc !== '2.0' || typeof req.method !== 'string') {
      return {
        jsonrpc: '2.0',
        id: req?.id ?? null,
        error: { code: -32600, message: 'Invalid JSON-RPC 2.0 request' },
      };
    }

    // Notifications carry no id and expect no reply.
    if (req.id === undefined && req.method.startsWith('notifications/')) {
      return null;
    }

    try {
      switch (req.method) {
        case 'initialize':
          return {
            jsonrpc: '2.0',
            id: req.id,
            result: {
              protocolVersion: MCP_PROTOCOL_VERSION,
              capabilities: {
                tools: { listChanged: false },
                resources: { subscribe: false, listChanged: false },
              },
              serverInfo: { name, version },
            },
          };

        case 'ping':
          return { jsonrpc: '2.0', id: req.id, result: {} };

        case 'tools/list':
          return {
            jsonrpc: '2.0',
            id: req.id,
            result: { tools: visibleTools() },
          };

        case 'tools/call': {
          const toolName = req.params?.name;
          const args = req.params?.arguments ?? {};
          const tool = toolMap.get(toolName);
          if (!tool) {
            return {
              jsonrpc: '2.0',
              id: req.id,
              error: { code: -32602, message: `Unknown tool: ${toolName}` },
            };
          }
          if (readOnly && tool.mutating) {
            return {
              jsonrpc: '2.0',
              id: req.id,
              result: {
                isError: true,
                content: [{ type: 'text', text: canonicalJson({ ok: false, error: 'READ_ONLY_BLOCKED', tool: toolName }) }],
              },
            };
          }
          if (offline && tool.openWorld) {
            return {
              jsonrpc: '2.0',
              id: req.id,
              result: {
                isError: true,
                content: [{ type: 'text', text: canonicalJson({ ok: false, error: 'OFFLINE_BLOCKED', tool: toolName }) }],
              },
            };
          }
          const data = await tool.handler(args, { offline, readOnly });
          return {
            jsonrpc: '2.0',
            id: req.id,
            result: {
              content: [{ type: 'text', text: canonicalJson(data) }],
              structuredContent: data,
            },
          };
        }

        case 'resources/list':
          return {
            jsonrpc: '2.0',
            id: req.id,
            result: {
              resources: resources.map(({ uri, name: rName, description, mimeType }) => ({
                uri,
                name: rName,
                description,
                mimeType: mimeType || 'application/json',
              })),
            },
          };

        case 'resources/read': {
          const uri = req.params?.uri;
          const res = resourceMap.get(uri);
          if (!res) {
            return {
              jsonrpc: '2.0',
              id: req.id,
              error: { code: -32602, message: `Unknown resource: ${uri}` },
            };
          }
          const content = await res.read();
          return {
            jsonrpc: '2.0',
            id: req.id,
            result: {
              contents: [{
                uri,
                mimeType: res.mimeType || 'application/json',
                text: typeof content === 'string' ? content : canonicalJson(content),
              }],
            },
          };
        }

        default:
          return {
            jsonrpc: '2.0',
            id: req.id,
            error: { code: -32601, message: `Method not found: ${req.method}` },
          };
      }
    } catch (err) {
      return {
        jsonrpc: '2.0',
        id: req.id,
        result: {
          isError: true,
          content: [{
            type: 'text',
            text: canonicalJson({ ok: false, error: err instanceof Error ? err.message : String(err) }),
          }],
        },
      };
    }
  }

  function startStdio() {
    const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
    rl.on('line', async (line) => {
      const trimmed = line.trim();
      if (!trimmed) return;
      let parsed;
      try {
        parsed = JSON.parse(trimmed);
      } catch {
        process.stdout.write(`${JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } })}\n`);
        return;
      }
      const reply = await handleRequest(parsed);
      if (reply !== null) {
        process.stdout.write(`${JSON.stringify(reply)}\n`);
      }
    });
    return rl;
  }

  function startHttp({ host = '127.0.0.1', port = 0 } = {}) {
    const server = http.createServer((req, res) => {
      res.setHeader('X-Content-Type-Options', 'nosniff');
      res.setHeader('Cache-Control', 'no-store');
      if (req.method === 'GET' && req.url === '/health') {
        res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
        res.end(canonicalJson({ ok: true, name, version, offline, readOnly }));
        return;
      }
      if (req.method !== 'POST' || req.url !== '/mcp') {
        res.writeHead(404, { 'Content-Type': 'application/json; charset=utf-8' });
        res.end(canonicalJson({ ok: false, error: 'NOT_FOUND' }));
        return;
      }
      const chunks = [];
      let total = 0;
      req.on('data', (c) => {
        total += c.length;
        if (total > 1024 * 1024) {
          req.destroy();
          return;
        }
        chunks.push(c);
      });
      req.on('end', async () => {
        let parsed;
        try {
          parsed = JSON.parse(Buffer.concat(chunks).toString('utf8'));
        } catch {
          res.writeHead(400, { 'Content-Type': 'application/json; charset=utf-8' });
          res.end(canonicalJson({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } }));
          return;
        }
        const reply = await handleRequest(parsed);
        res.writeHead(reply === null ? 202 : 200, { 'Content-Type': 'application/json; charset=utf-8' });
        res.end(reply === null ? '' : JSON.stringify(reply));
      });
    });
    return new Promise((resolve, reject) => {
      server.once('error', reject);
      server.listen(port, host, () => resolve(server));
    });
  }

  return { handleRequest, startStdio, startHttp, visibleTools };
}

export function parseMcpCliFlags(argv = process.argv.slice(2)) {
  let offline = true;
  let readOnly = true;
  let httpBind = null;
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === '--offline' || a === '--air-gap') offline = true;
    else if (a === '--online') offline = false;
    else if (a === '--read-only') readOnly = true;
    else if (a === '--allow-writes') readOnly = false;
    else if (a === '--http') httpBind = argv[++i] || '127.0.0.1:0';
  }
  return { offline, readOnly, httpBind };
}
