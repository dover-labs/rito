// SPDX-License-Identifier: Apache-2.0
// Solana Memo / Anchor instruction adapter (unsigned instruction intent + finalized slot receipt verifier).
// Never holds keys, never generates seeds, never signs or broadcasts transactions.
import { canonicalSha256Prefixed, isNonNegativeInt, normalizeHex32 } from '../../lib/canonical.mjs';

const BASE58_RE = /^[1-9A-HJ-NP-Za-km-z]{32,88}$/;
export const SOLANA_MEMO_PROGRAM_ID = 'MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr';

export function createSolanaChainAdapter(protocol) {
  function describe() {
    return {
      id: 'solana',
      category: 'chain',
      airGapCompatible: true,
      unsignedOnly: true,
      noSpendKeys: true,
      defaultProgramId: SOLANA_MEMO_PROGRAM_ID,
      summary: `Unsigned Solana instruction intent builder and finalized slot receipt verifier for ${protocol}.`,
    };
  }

  function prepareIntent(action, params = {}) {
    const network = String(params.network || 'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp');
    const programId = String(params.programId || SOLANA_MEMO_PROGRAM_ID);
    if (!BASE58_RE.test(programId)) throw new Error('programId must be a valid base58 Solana program address');
    const digestInput = params.root || params.artifactDigest || params.actDigest || params.bundleDigest || params.caseId;
    const digestHex = normalizeHex32(digestInput, 'digest');
    const memoUtf8 = `dover:${protocol}:${String(action || 'anchor')}:sha256:${digestHex}`;

    const body = {
      schema: 'dover.chain-intent/1',
      category: 'chain',
      adapter: 'solana',
      protocol,
      action: String(action || 'anchor'),
      unsignedOnly: true,
      network,
      target: programId,
      payload: {
        programId,
        keys: [],
        dataUtf8: memoUtf8,
        dataBase64: Buffer.from(memoUtf8, 'utf8').toString('base64'),
      },
    };
    return { ...body, intentDigest: canonicalSha256Prefixed(body) };
  }

  function verifyReceipt(receipt, policy = {}) {
    if (!receipt || receipt.adapter !== 'solana') {
      return { ok: false, reason: 'INVALID_RECEIPT_ADAPTER' };
    }
    try {
      const digestHex = normalizeHex32(receipt.commitmentDigest || receipt.anchored_root || receipt.artifactDigest, 'commitmentDigest');
      if (!BASE58_RE.test(String(receipt.signature || ''))) return { ok: false, reason: 'INVALID_SOLANA_SIGNATURE' };
      const programId = String(receipt.programId || SOLANA_MEMO_PROGRAM_ID);
      if (!BASE58_RE.test(programId)) return { ok: false, reason: 'INVALID_PROGRAM_ID' };
      if (policy.pinnedProgramId && programId !== String(policy.pinnedProgramId)) {
        return { ok: false, reason: 'PROGRAM_NOT_PINNED' };
      }
      if (!isNonNegativeInt(receipt.slot) || receipt.slot < 1) return { ok: false, reason: 'INVALID_SLOT' };
      if (!isNonNegativeInt(receipt.blockTimeMs) || receipt.blockTimeMs === 0) return { ok: false, reason: 'MISSING_BLOCK_TIME_BOUND' };
      if (receipt.commitment && receipt.commitment !== 'finalized') return { ok: false, reason: 'NOT_FINALIZED' };
      return {
        ok: true,
        adapter: 'solana',
        protocol,
        commitmentDigest: `sha256:${digestHex}`,
        slot: receipt.slot,
        timeBoundMs: receipt.blockTimeMs,
      };
    } catch (e) {
      return { ok: false, reason: e.message };
    }
  }

  return { describe, prepareIntent, verifyReceipt };
}
