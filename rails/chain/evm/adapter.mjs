// SPDX-License-Identifier: Apache-2.0
// EVM chain adapter for Rito bounded dispute windows (unsigned calldata builder + receipt verifier).
import { canonicalSha256Prefixed, isNonNegativeInt, normalizeHex32 } from '../../lib/canonical.mjs';
import { encodeAbiCall, evmEventTopic } from '../../lib/keccak256.mjs';

const EVM_ADDR_RE = /^0x[0-9a-fA-F]{40}$/;
export const CASE_FINALIZED_TOPIC0 = evmEventTopic('CaseFinalized(bytes32,bytes32,uint64)');

export function describe() {
  return {
    id: 'evm',
    category: 'chain',
    airGapCompatible: true,
    unsignedOnly: true,
    noSpendKeys: true,
    contracts: ['RitoDisputeGate'],
    eventTopic0: { CaseFinalized: CASE_FINALIZED_TOPIC0 },
    summary: 'Unsigned EVM Rito dispute-window calldata builder and finality receipt verifier.',
  };
}

export function prepareIntent(action, params = {}) {
  const network = String(params.network || 'eip155:1');
  const contractAddress = String(params.contractAddress || '');
  if (!EVM_ADDR_RE.test(contractAddress)) throw new Error('contractAddress must be a 20-byte 0x hex address');

  let method;
  let calldata;
  if (action === 'open_case') {
    const windowDurationMs = Number(params.windowDurationMs);
    if (!isNonNegativeInt(windowDurationMs) || windowDurationMs < 1) throw new Error('windowDurationMs must be >= 1');
    method = 'openCase(bytes32,bytes32,bytes32,uint64)';
    calldata = encodeAbiCall(method, [
      { type: 'bytes32', value: normalizeHex32(params.caseId, 'caseId') },
      { type: 'bytes32', value: normalizeHex32(params.procedureRoot, 'procedureRoot') },
      { type: 'bytes32', value: normalizeHex32(params.outcomeDigest, 'outcomeDigest') },
      { type: 'uint64', value: BigInt(windowDurationMs) },
    ]);
  } else if (action === 'challenge') {
    method = 'submitChallenge(bytes32,bytes32)';
    calldata = encodeAbiCall(method, [
      { type: 'bytes32', value: normalizeHex32(params.caseId, 'caseId') },
      { type: 'bytes32', value: normalizeHex32(params.challengeDigest, 'challengeDigest') },
    ]);
  } else if (action === 'finalize') {
    method = 'finalizeCase(bytes32)';
    calldata = encodeAbiCall(method, [{ type: 'bytes32', value: normalizeHex32(params.caseId, 'caseId') }]);
  } else if (action === 'consume_consequence') {
    method = 'consumeConsequence(bytes32,bytes32)';
    calldata = encodeAbiCall(method, [
      { type: 'bytes32', value: normalizeHex32(params.caseId, 'caseId') },
      { type: 'bytes32', value: normalizeHex32(params.consequenceId, 'consequenceId') },
    ]);
  } else {
    throw new Error(`Unsupported Rito EVM action: ${action}`);
  }

  const body = {
    schema: 'dover.chain-intent/1',
    category: 'chain',
    adapter: 'evm',
    protocol: 'rito',
    action,
    unsignedOnly: true,
    network,
    target: contractAddress.toLowerCase(),
    payload: { to: contractAddress.toLowerCase(), value: '0x0', method, data: calldata },
  };
  return { ...body, intentDigest: canonicalSha256Prefixed(body) };
}

export function verifyReceipt(receipt, policy = {}) {
  if (!receipt || receipt.adapter !== 'evm' || receipt.protocol !== 'rito') {
    return { ok: false, reason: 'INVALID_RECEIPT_ADAPTER' };
  }
  try {
    normalizeHex32(receipt.caseId, 'caseId');
    normalizeHex32(receipt.outcomeDigest, 'outcomeDigest');
    normalizeHex32(receipt.txHash, 'txHash');
  } catch (e) {
    return { ok: false, reason: e.message };
  }
  if (!EVM_ADDR_RE.test(String(receipt.contract || ''))) return { ok: false, reason: 'INVALID_CONTRACT' };
  if (policy.pinnedContract && receipt.contract.toLowerCase() !== String(policy.pinnedContract).toLowerCase()) {
    return { ok: false, reason: 'CONTRACT_NOT_PINNED' };
  }
  if (!isNonNegativeInt(receipt.finalizedMs) || receipt.finalizedMs === 0) return { ok: false, reason: 'MISSING_FINALIZED_TIME' };
  return { ok: true, adapter: 'evm', protocol: 'rito', caseId: receipt.caseId, finalizedMs: receipt.finalizedMs };
}
