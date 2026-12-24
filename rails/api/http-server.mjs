#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createStatelessApiServer } from '../lib/http-core.mjs';
import { listChainAdapters, prepareChainIntent, verifyChainReceipt } from '../chain/registry.mjs';
import { listMeteringAdapters } from '../metering/registry.mjs';
import { listStorageAdapters, prepareStoragePutIntent, verifyStorageBlob, verifyStorageReceipt } from '../storage/registry.mjs';
import { verifyDisputeWindow } from '../agentic/mcp-server.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const MANIFEST = JSON.parse(fs.readFileSync(path.resolve(HERE, '../manifest.json'), 'utf8'));
const OPENAPI = JSON.parse(fs.readFileSync(path.resolve(HERE, 'openapi.json'), 'utf8'));

export function createRitoApiServer() {
  return createStatelessApiServer({
    name: MANIFEST.id,
    version: MANIFEST.version,
    manifest: MANIFEST,
    openapi: OPENAPI,
    routes: {
      'GET /v1/capabilities': () => ({
        ok: true,
        protocol: 'rito',
        categories: { chain: listChainAdapters(), storage: listStorageAdapters(), metering: listMeteringAdapters() },
      }),
      'POST /v1/verify/window': ({ body }) => verifyDisputeWindow(body),
      'POST /v1/verify/receipt': ({ body }) => verifyChainReceipt(body.receipt, body.policy || {}),
      'POST /v1/prepare/tx': ({ body }) => prepareChainIntent(body.adapter, body.action, body.params || {}),
      'POST /v1/prepare/storage': ({ body }) =>
        prepareStoragePutIntent(body.adapter, Buffer.from(body.contentBase64 || '', 'base64'), body.opts || {}),
      'POST /v1/verify/storage': ({ body }) =>
        typeof body.contentBase64 === 'string'
          ? verifyStorageBlob(Buffer.from(body.contentBase64, 'base64'), body.receipt, body.opts || {})
          : verifyStorageReceipt(body.receipt, body.opts || {}),
    },
  });
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const api = createRitoApiServer();
  const srv = await api.listen({ host: process.env.RITO_API_HOST || '127.0.0.1', port: Number(process.env.RITO_API_PORT || 0) });
  const addr = srv.address();
  process.stdout.write(`${JSON.stringify({ ok: true, listening: `http://${addr.address}:${addr.port}` })}\n`);
}
