// SPDX-License-Identifier: Apache-2.0
// Zero-dependency stateless loopback HTTP/JSON server for Dover Labs reference APIs.
import http from 'node:http';
import { canonicalJson } from './canonical.mjs';

const MAX_BODY_BYTES = 1024 * 1024;

function sendJson(res, status, payload) {
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
    'Referrer-Policy': 'no-referrer',
    'Cache-Control': 'no-store',
  });
  res.end(canonicalJson(payload));
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > MAX_BODY_BYTES) {
        reject(new Error('BODY_TOO_LARGE'));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (chunks.length === 0) return resolve({});
      try {
        resolve(JSON.parse(Buffer.concat(chunks).toString('utf8')));
      } catch {
        reject(new Error('INVALID_JSON'));
      }
    });
    req.on('error', reject);
  });
}

export function createStatelessApiServer({ name, version, manifest, openapi, routes }) {
  const server = http.createServer(async (req, res) => {
    const url = new URL(req.url || '/', 'http://127.0.0.1');
    const key = `${req.method} ${url.pathname}`;

    if (key === 'GET /health') {
      return sendJson(res, 200, { ok: true, service: name, version, stateless: true });
    }
    if (key === 'GET /rails/manifest.json') {
      return sendJson(res, 200, manifest);
    }
    if (key === 'GET /openapi.json') {
      return sendJson(res, 200, openapi);
    }

    const handler = routes[key];
    if (!handler) {
      return sendJson(res, 404, { ok: false, error: 'NOT_FOUND', path: url.pathname });
    }

    try {
      const body = req.method === 'POST' || req.method === 'PUT' ? await readJsonBody(req) : {};
      const out = await handler({ query: Object.fromEntries(url.searchParams.entries()), body });
      return sendJson(res, 200, out);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      const status = msg === 'BODY_TOO_LARGE' ? 413 : msg === 'INVALID_JSON' ? 400 : 422;
      return sendJson(res, status, { ok: false, error: msg });
    }
  });

  return {
    server,
    listen({ host = '127.0.0.1', port = 0 } = {}) {
      return new Promise((resolve, reject) => {
        server.once('error', reject);
        server.listen(port, host, () => resolve(server));
      });
    },
  };
}
