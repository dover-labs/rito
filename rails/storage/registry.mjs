// SPDX-License-Identifier: Apache-2.0
// Category router for opt-in content-addressed storage adapters.
import { filterEnabledAdapters } from '../lib/plugin-loader.mjs';
import * as arweave from './arweave/adapter.mjs';
import * as filecoin from './filecoin/adapter.mjs';
import * as ipfs from './ipfs/adapter.mjs';
import * as localCas from './local-cas/adapter.mjs';
import * as walrus from './walrus/adapter.mjs';

const ALL_ADAPTERS = Object.freeze({
  'local-cas': localCas,
  walrus,
  ipfs,
  arweave,
  filecoin,
});

function activeAdapters() {
  return filterEnabledAdapters('storage', ALL_ADAPTERS);
}

export function listStorageAdapters() {
  return Object.values(activeAdapters()).map((a) => a.describe());
}

export function getStorageAdapter(id) {
  const adapter = activeAdapters()[String(id || '')];
  if (!adapter) throw new Error(`Unknown or disabled storage adapter: ${id}`);
  return adapter;
}

export function prepareStoragePutIntent(adapterId, bytes, opts = {}) {
  return getStorageAdapter(adapterId).preparePutIntent(bytes, opts);
}

export function verifyStorageReceipt(receipt, opts = {}) {
  if (!receipt || typeof receipt.adapter !== 'string') {
    return { ok: false, reason: 'MISSING_ADAPTER' };
  }
  const adapter = activeAdapters()[receipt.adapter];
  if (!adapter) return { ok: false, reason: `UNSUPPORTED_OR_DISABLED_STORAGE_ADAPTER:${receipt.adapter}` };
  return adapter.verifyReceipt(receipt, opts);
}

export function verifyStorageBlob(bytes, receipt, opts = {}) {
  if (!receipt || typeof receipt.adapter !== 'string') {
    return { ok: false, reason: 'MISSING_ADAPTER' };
  }
  const adapter = activeAdapters()[receipt.adapter];
  if (!adapter) return { ok: false, reason: `UNSUPPORTED_OR_DISABLED_STORAGE_ADAPTER:${receipt.adapter}` };
  return adapter.verifyBlob(bytes, receipt, opts);
}
