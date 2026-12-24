// SPDX-License-Identifier: Apache-2.0
import { createBitcoinChainAdapter } from './factory.mjs';
const adapter = createBitcoinChainAdapter('rito');
export const describe = adapter.describe;
export const prepareIntent = adapter.prepareIntent;
export const verifyReceipt = adapter.verifyReceipt;
