#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Opt-in MCP server for Rito core-v1 (stdio default, optional --http loopback, --offline & --read-only defaults).
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { isNonNegativeInt } from '../lib/canonical.mjs';
import { createMcpServer, parseMcpCliFlags } from '../lib/mcp-core.mjs';
import { listChainAdapters, prepareChainIntent, verifyChainReceipt } from '../chain/registry.mjs';
import { listMeteringAdapters } from '../metering/registry.mjs';
import { writeLocalBlob } from '../storage/local-cas/adapter.mjs';
import { listStorageAdapters, prepareStoragePutIntent, verifyStorageBlob, verifyStorageReceipt } from '../storage/registry.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const MANIFEST_PATH = path.resolve(HERE, '../manifest.json');

/** Deterministic integer bounded-dispute-window verifier matching RitoDisputeWindow.lean. */
export function verifyDisputeWindow({ openMs, windowDurationMs, nowMs, challenged = false, consumedCount = 0 }) {
  if (!isNonNegativeInt(openMs) || !isNonNegativeInt(windowDurationMs) || windowDurationMs < 1 || !isNonNegativeInt(nowMs)) {
    return { ok: false, reason: 'INVALID_WINDOW_TIMESTAMPS' };
  }
  const closeMs = openMs + windowDurationMs;
  const challengeOpen = nowMs >= openMs && nowMs <= closeMs && !challenged;
  const canFinalize = nowMs > closeMs && !challenged;
  const canConsumeConsequence = canFinalize && consumedCount === 0;
  return {
    ok: true,
    openMs,
    closeMs,
    nowMs,
    challenged: Boolean(challenged),
    challengeOpen,
    canFinalize,
    canConsumeConsequence,
  };
}

export function buildRitoTools() {
  return [
    {
      name: 'list_rails_capabilities',
      description: 'List opt-in Rito rail categories and nested adapters (chain, storage, metering).',
      mutating: false,
      openWorld: false,
      handler: () => ({
        ok: true,
        protocol: 'rito',
        categories: {
          chain: listChainAdapters(),
          storage: listStorageAdapters(),
          metering: listMeteringAdapters(),
        },
      }),
    },
    {
      name: 'verify_dispute_window',
      description: 'Evaluate bounded dispute-window finality and single-use consequence rules in exact integer time.',
      mutating: false,
      openWorld: false,
      inputSchema: {
        type: 'object',
        required: ['openMs', 'windowDurationMs', 'nowMs'],
        properties: {
          openMs: { type: 'integer' },
          windowDurationMs: { type: 'integer' },
          nowMs: { type: 'integer' },
          challenged: { type: 'boolean' },
          consumedCount: { type: 'integer' },
        },
      },
      handler: (args) => verifyDisputeWindow(args),
    },
    {
      name: 'prepare_dispute_tx',
      description: 'Build an unsigned Rito dispute-gate transaction intent (dover.chain-intent/1) for an external signer.',
      mutating: false,
      openWorld: false,
      inputSchema: {
        type: 'object',
        required: ['adapter', 'action', 'params'],
        properties: { adapter: { type: 'string' }, action: { type: 'string' }, params: { type: 'object' } },
      },
      handler: ({ adapter, action, params }) => prepareChainIntent(adapter, action, params || {}),
    },
    {
      name: 'verify_chain_receipt',
      description: 'Verify a Rito dispute finality receipt offline against a pinned contract/package policy.',
      mutating: false,
      openWorld: false,
      inputSchema: {
        type: 'object',
        required: ['receipt'],
        properties: { receipt: { type: 'object' }, policy: { type: 'object' } },
      },
      handler: ({ receipt, policy }) => verifyChainReceipt(receipt, policy || {}),
    },
    {
      name: 'prepare_storage_put_intent',
      description: 'Prepare an unsigned content-addressed storage intent for Rito procedures, guests, or zk receipts.',
      mutating: false,
      openWorld: false,
      inputSchema: {
        type: 'object',
        required: ['adapter', 'contentBase64'],
        properties: { adapter: { type: 'string' }, contentBase64: { type: 'string' }, opts: { type: 'object' } },
      },
      handler: ({ adapter, contentBase64, opts }) =>
        prepareStoragePutIntent(adapter, Buffer.from(contentBase64, 'base64'), opts || {}),
    },
    {
      name: 'verify_storage_receipt',
      description: 'Verify a content-addressed storage receipt (and optional raw bytes) offline.',
      mutating: false,
      openWorld: false,
      inputSchema: {
        type: 'object',
        required: ['receipt'],
        properties: { receipt: { type: 'object' }, contentBase64: { type: 'string' }, opts: { type: 'object' } },
      },
      handler: ({ receipt, contentBase64, opts }) =>
        typeof contentBase64 === 'string'
          ? verifyStorageBlob(Buffer.from(contentBase64, 'base64'), receipt, opts || {})
          : verifyStorageReceipt(receipt, opts || {}),
    },
    {
      name: 'store_blob_local',
      description: 'Write a procedure or receipt blob into a scoped local CAS directory (mutating).',
      mutating: true,
      openWorld: false,
      inputSchema: {
        type: 'object',
        required: ['storeDir', 'contentBase64'],
        properties: { storeDir: { type: 'string' }, contentBase64: { type: 'string' }, mediaType: { type: 'string' } },
      },
      handler: ({ storeDir, contentBase64, mediaType }) =>
        writeLocalBlob(storeDir, Buffer.from(contentBase64, 'base64'), { mediaType }),
    },
  ];
}

export function createRitoMcpServer(opts = {}) {
  const manifest = JSON.parse(fs.readFileSync(MANIFEST_PATH, 'utf8'));
  return createMcpServer({
    name: manifest.id,
    version: manifest.version,
    tools: buildRitoTools(),
    resources: [
      {
        uri: 'dover://rito/rails/manifest.json',
        name: 'Rito Rails Manifest',
        description: 'Neutral capability descriptor (dover.rail/1)',
        mimeType: 'application/json',
        read: () => manifest,
      },
    ],
    offline: opts.offline ?? true,
    readOnly: opts.readOnly ?? true,
  });
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const { offline, readOnly, httpBind } = parseMcpCliFlags();
  const mcp = createRitoMcpServer({ offline, readOnly });
  if (httpBind) {
    const [host, portStr] = httpBind.split(':');
    await mcp.startHttp({ host: host || '127.0.0.1', port: Number(portStr || 0) });
  } else {
    mcp.startStdio();
  }
}
