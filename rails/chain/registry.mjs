// SPDX-License-Identifier: Apache-2.0
// Plug-and-play category router for opt-in chain adapters.
import { filterEnabledAdapters } from '../lib/plugin-loader.mjs';
import * as bitcoin from './bitcoin/adapter.mjs';
import * as evm from './evm/adapter.mjs';
import * as solana from './solana/adapter.mjs';
import * as sui from './sui/adapter.mjs';

const ALL_ADAPTERS = Object.freeze({ evm, sui, bitcoin, solana });
const activeAdapters = () => filterEnabledAdapters('chain', ALL_ADAPTERS);

export const listChainAdapters = () => Object.values(activeAdapters()).map((a) => a.describe());
export const getChainAdapter = (id) => {
  const a = activeAdapters()[String(id || '')];
  if (!a) throw new Error(`Unknown or disabled chain adapter: ${id}`);
  return a;
};
export const prepareChainIntent = (adapterId, action, params = {}) => getChainAdapter(adapterId).prepareIntent(action, params);
export const verifyChainReceipt = (receipt, policy = {}) => getChainAdapter(receipt?.adapter).verifyReceipt(receipt, policy);
