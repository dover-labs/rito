// SPDX-License-Identifier: Apache-2.0
// Sui Move chain adapter for Rito bounded dispute windows.
import { canonicalSha256Prefixed, isNonNegativeInt, normalizeHex32 } from '../../lib/canonical.mjs';

const SUI_ID_RE = /^0x[0-9a-fA-F]{1,64}$/;

export function describe() {
  return {
    id: 'sui',
    category: 'chain',
    airGapCompatible: true,
    unsignedOnly: true,
    noSpendKeys: true,
    modules: ['rito_dispute::dispute_gate'],
    summary: 'Unsigned Sui Move PTB intent builder and dispute finality verifier.',
  };
}

export function prepareIntent(action, params = {}) {
  const network = String(params.network || 'sui:mainnet');
  const packageId = String(params.packageId || '');
  if (!SUI_ID_RE.test(packageId)) throw new Error('packageId must be a valid 0x Sui package ID');
  const pkg = packageId.toLowerCase();

  let target;
  let moveArgs;
  if (action === 'open_case') {
    const windowDurationMs = Number(params.windowDurationMs);
    if (!isNonNegativeInt(windowDurationMs) || windowDurationMs < 1) throw new Error('windowDurationMs must be >= 1');
    target = `${pkg}::dispute_gate::open_case`;
    moveArgs = [
      { kind: 'pure', type: 'vector<u8>', valueHex: `0x${normalizeHex32(params.procedureRoot, 'procedureRoot')}` },
      { kind: 'pure', type: 'vector<u8>', valueHex: `0x${normalizeHex32(params.outcomeDigest, 'outcomeDigest')}` },
      { kind: 'pure', type: 'u64', value: String(windowDurationMs) },
      { kind: 'object', objectId: '0x6' },
    ];
  } else if (action === 'finalize') {
    if (!SUI_ID_RE.test(String(params.caseObjectId || ''))) throw new Error('caseObjectId is required');
    target = `${pkg}::dispute_gate::finalize_case`;
    moveArgs = [{ kind: 'object', objectId: params.caseObjectId.toLowerCase() }, { kind: 'object', objectId: '0x6' }];
  } else if (action === 'consume_consequence') {
    if (!SUI_ID_RE.test(String(params.caseObjectId || ''))) throw new Error('caseObjectId is required');
    target = `${pkg}::dispute_gate::consume_consequence`;
    moveArgs = [
      { kind: 'object', objectId: params.caseObjectId.toLowerCase() },
      { kind: 'pure', type: 'vector<u8>', valueHex: `0x${normalizeHex32(params.consequenceId, 'consequenceId')}` },
    ];
  } else {
    throw new Error(`Unsupported Rito Sui action: ${action}`);
  }

  const body = {
    schema: 'dover.chain-intent/1',
    category: 'chain',
    adapter: 'sui',
    protocol: 'rito',
    action,
    unsignedOnly: true,
    network,
    target,
    payload: { command: 'MoveCall', target, typeArguments: [], arguments: moveArgs },
  };
  return { ...body, intentDigest: canonicalSha256Prefixed(body) };
}

export function verifyReceipt(receipt, policy = {}) {
  if (!receipt || receipt.adapter !== 'sui' || receipt.protocol !== 'rito') {
    return { ok: false, reason: 'INVALID_RECEIPT_ADAPTER' };
  }
  if (!SUI_ID_RE.test(String(receipt.package || ''))) return { ok: false, reason: 'INVALID_PACKAGE_ID' };
  if (policy.pinnedPackage && receipt.package.toLowerCase() !== String(policy.pinnedPackage).toLowerCase()) {
    return { ok: false, reason: 'PACKAGE_NOT_PINNED' };
  }
  if (!isNonNegativeInt(receipt.finalizedMs) || receipt.finalizedMs === 0) return { ok: false, reason: 'MISSING_FINALIZED_TIME' };
  return { ok: true, adapter: 'sui', protocol: 'rito', caseObjectId: receipt.caseObjectId, finalizedMs: receipt.finalizedMs };
}
