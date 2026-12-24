// SPDX-License-Identifier: Apache-2.0
import assert from 'node:assert/strict';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { createRitoMcpServer } from '../agentic/mcp-server.mjs';
import { createRitoApiServer } from '../api/http-server.mjs';
import { listChainAdapters, prepareChainIntent, verifyChainReceipt } from '../chain/registry.mjs';
import { sha256Prefixed } from '../lib/canonical.mjs';
import { scanRailsTree } from '../lib/opsec-scan.mjs';
import * as walrus from '../storage/walrus/adapter.mjs';
import { verifyStorageBlob } from '../storage/registry.mjs';

const RAILS_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

test('rito opsec scan and manifest invariants pass', () => {
  const res = scanRailsTree(RAILS_DIR);
  assert.equal(res.ok, true, JSON.stringify(res));
});

test('rito chain adapters prepare unsigned dispute intents and verify receipts', () => {
  assert.deepEqual(listChainAdapters().map((a) => a.id).sort(), ['bitcoin', 'evm', 'solana', 'sui']);
  const h = `sha256:${'12'.repeat(32)}`;
  const evmTx = prepareChainIntent('evm', 'open_case', {
    contractAddress: `0x${'44'.repeat(20)}`,
    caseId: h,
    procedureRoot: h,
    outcomeDigest: h,
    windowDurationMs: 86400000,
  });
  assert.equal(evmTx.unsignedOnly, true);
  assert.equal(evmTx.payload.data.startsWith('0x'), true);

  const suiTx = prepareChainIntent('sui', 'open_case', {
    packageId: `0x${'55'.repeat(32)}`,
    procedureRoot: h,
    outcomeDigest: h,
    windowDurationMs: 86400000,
  });
  assert.equal(suiTx.unsignedOnly, true);
  assert.equal(verifyChainReceipt({ adapter: 'evm', protocol: 'rito', caseId: h, outcomeDigest: h, txHash: `0x${'ab'.repeat(32)}`, contract: `0x${'44'.repeat(20)}`, finalizedMs: 1766500000000 }, { pinnedContract: `0x${'44'.repeat(20)}` }).ok, true);
});

test('rito MCP server verifies dispute windows and blocks mutating tools in read-only mode', async () => {
  const mcp = createRitoMcpServer({ offline: true, readOnly: true });
  const list = await mcp.handleRequest({ jsonrpc: '2.0', id: 1, method: 'tools/list', params: {} });
  assert.equal(list.result.tools.some((t) => t.name === 'verify_dispute_window'), true);
  assert.equal(list.result.tools.some((t) => t.name === 'store_blob_local'), false);

  const win = await mcp.handleRequest({
    jsonrpc: '2.0',
    id: 2,
    method: 'tools/call',
    params: { name: 'verify_dispute_window', arguments: { openMs: 1000, windowDurationMs: 5000, nowMs: 7000 } },
  });
  assert.equal(win.result.structuredContent.canFinalize, true);
  assert.equal(win.result.structuredContent.canConsumeConsequence, true);

  const blob = Buffer.from('rito-zk-receipt', 'utf8');
  const rec = walrus.buildReceipt({ contentSha256: sha256Prefixed(blob), byteLength: blob.length, blobId: 'R'.repeat(43), certifiedEpoch: 1, endEpoch: 9 });
  assert.equal(verifyStorageBlob(blob, rec, { currentEpoch: 4 }).ok, true);
});

test('rito stateless HTTP API responds to health and window checks', async () => {
  const api = createRitoApiServer();
  const srv = await api.listen({ host: '127.0.0.1', port: 0 });
  const { port } = srv.address();
  try {
    const res = await fetch(`http://127.0.0.1:${port}/v1/verify/window`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ openMs: 1000, windowDurationMs: 5000, nowMs: 3000 }),
    }).then((r) => r.json());
    assert.equal(res.challengeOpen, true);
    assert.equal(res.canFinalize, false);
  } finally {
    srv.close();
  }
});
