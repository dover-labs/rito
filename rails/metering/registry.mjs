// SPDX-License-Identifier: Apache-2.0
// Category router for strictly opt-in operator metering adapters.
import { filterEnabledAdapters } from '../lib/plugin-loader.mjs';
import * as l402 from './l402/adapter.mjs';
import * as x402 from './x402/adapter.mjs';

const ALL_ADAPTERS = Object.freeze({ x402, l402 });

function activeAdapters() {
  return filterEnabledAdapters('metering', ALL_ADAPTERS);
}

export function listMeteringAdapters() {
  return Object.values(activeAdapters()).map((a) => a.describe());
}

export function getMeteringAdapter(id) {
  const adapter = activeAdapters()[String(id || '')];
  if (!adapter) throw new Error(`Unknown or disabled metering adapter: ${id}`);
  return adapter;
}
