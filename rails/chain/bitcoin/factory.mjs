// SPDX-License-Identifier: Apache-2.0
// Bitcoin OP_RETURN / Taproot commitment adapter (unsigned output intent + finalized block receipt verifier).
// Never holds keys, never generates seeds, never signs or broadcasts transactions.
import { canonicalSha256Prefixed, isNonNegativeInt, normalizeHex32 } from '../../lib/canonical.mjs';

const DOMAIN_TAG_HEX = Buffer.from('DOVR', 'ascii').toString('hex'); // 444f5652

export function createBitcoinChainAdapter(protocol) {
  function describe() {
    return {
      id: 'bitcoin',
      category: 'chain',
      airGapCompatible: true,
      unsignedOnly: true,
      noSpendKeys: true,
      commitmentFormat: 'OP_RETURN(DOVR || sha256_32)',
      summary: `Unsigned Bitcoin OP_RETURN commitment intent builder and finalized block verifier for ${protocol}.`,
    };
  }

  function prepareIntent(action, params = {}) {
    const network = String(params.network || 'bip122:000000000019d6689c085ae165831e93');
    const digestInput = params.root || params.artifactDigest || params.actDigest || params.bundleDigest || params.caseId;
    const digestHex = normalizeHex32(digestInput, 'digest');
    // OP_RETURN (0x6a) + OP_PUSHBYTES_36 (0x24) + "DOVR" (4 bytes) + 32-byte digest
    const scriptPubKeyHex = `6a24${DOMAIN_TAG_HEX}${digestHex}`;

    const body = {
      schema: 'dover.chain-intent/1',
      category: 'chain',
      adapter: 'bitcoin',
      protocol,
      action: String(action || 'anchor'),
      unsignedOnly: true,
      network,
      target: 'op_return',
      payload: {
        outputAmountSats: 0,
        scriptPubKeyHex,
        domainTag: 'DOVR',
        commitmentDigest: `sha256:${digestHex}`,
        psbtNote: 'Attach as a 0-sat OP_RETURN output in an external hardware or PSBT wallet.',
      },
    };
    return { ...body, intentDigest: canonicalSha256Prefixed(body) };
  }

  function verifyReceipt(receipt, policy = {}) {
    if (!receipt || receipt.adapter !== 'bitcoin') {
      return { ok: false, reason: 'INVALID_RECEIPT_ADAPTER' };
    }
    try {
      const digestHex = normalizeHex32(receipt.commitmentDigest || receipt.anchored_root || receipt.artifactDigest, 'commitmentDigest');
      normalizeHex32(receipt.txid, 'txid');
      normalizeHex32(receipt.blockHash, 'blockHash');
      const expectedScript = `6a24${DOMAIN_TAG_HEX}${digestHex}`;
      if (receipt.scriptPubKeyHex && String(receipt.scriptPubKeyHex).toLowerCase() !== expectedScript) {
        return { ok: false, reason: 'OP_RETURN_SCRIPT_MISMATCH' };
      }
      if (!isNonNegativeInt(receipt.blockHeight) || receipt.blockHeight < 1) {
        return { ok: false, reason: 'INVALID_BLOCK_HEIGHT' };
      }
      if (!isNonNegativeInt(receipt.blockTimestampMs) || receipt.blockTimestampMs === 0) {
        return { ok: false, reason: 'MISSING_BLOCK_TIME_BOUND' };
      }
      const minConf = isNonNegativeInt(policy.minConfirmations) ? policy.minConfirmations : 1;
      if (isNonNegativeInt(receipt.confirmations) && receipt.confirmations < minConf) {
        return { ok: false, reason: 'INSUFFICIENT_CONFIRMATIONS' };
      }
      return {
        ok: true,
        adapter: 'bitcoin',
        protocol,
        commitmentDigest: `sha256:${digestHex}`,
        blockHeight: receipt.blockHeight,
        timeBoundMs: receipt.blockTimestampMs,
      };
    } catch (e) {
      return { ok: false, reason: e.message };
    }
  }

  return { describe, prepareIntent, verifyReceipt };
}
