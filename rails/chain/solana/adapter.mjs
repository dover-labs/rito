// SPDX-License-Identifier: Apache-2.0
import { createSolanaChainAdapter } from './factory.mjs';
const adapter = createSolanaChainAdapter('rito');
export const describe = adapter.describe;
export const prepareIntent = adapter.prepareIntent;
export const verifyReceipt = adapter.verifyReceipt;
