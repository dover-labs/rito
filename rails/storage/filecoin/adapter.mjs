// SPDX-License-Identifier: Apache-2.0
// Decentralized verifiable archival storage adapter: Filecoin (PieceCID / deal receipt verifier).
import { canonicalSha256Prefixed, isNonNegativeInt, normalizeHex32, sha256Hex } from '../../lib/canonical.mjs';

const PIECE_CID_RE = /^baga6ea4seaq[a-z2-7]{40,80}$/;

export function describe() {
  return {
    id: 'filecoin',
    category: 'storage',
    airGapCompatible: true,
    network: 'internet',
    unsignedOnly: true,
    summary: 'Filecoin CAR/PieceCID SHA-256 binding, unsigned storage deal intent, and deal epoch verifier.',
  };
}

export function preparePutIntent(bytes, opts = {}) {
  const buf = typeof bytes === 'string' ? Buffer.from(bytes, 'utf8') : Buffer.from(bytes);
  const hash = sha256Hex(buf);
  const durationEpochs = isNonNegativeInt(opts.durationEpochs) && opts.durationEpochs > 0 ? opts.durationEpochs : 518400;
  const body = {
    schema: 'dover.storage-intent/1',
    category: 'storage',
    adapter: 'filecoin',
    unsignedOnly: true,
    network: opts.network || 'filecoin:mainnet',
    contentSha256: `sha256:${hash}`,
    byteLength: buf.length,
    mediaType: opts.mediaType || 'application/vnd.ipld.car',
    durationEpochs,
    verifiedDeal: Boolean(opts.verifiedDeal),
  };
  return { ...body, intentDigest: canonicalSha256Prefixed(body) };
}

export function buildReceipt({
  contentSha256,
  byteLength,
  pieceCid,
  dealId,
  startEpoch = 1,
  endEpoch = 518401,
  providerId = 'f01000',
  network = 'filecoin:mainnet',
  mediaType = 'application/vnd.ipld.car',
}) {
  const hash = normalizeHex32(contentSha256, 'contentSha256');
  if (!isNonNegativeInt(byteLength)) throw new Error('byteLength must be a non-negative integer');
  if (typeof pieceCid !== 'string' || !PIECE_CID_RE.test(pieceCid)) {
    throw new Error('pieceCid must be a valid Filecoin CommP v1 PieceCID (baga6ea4seaq...)');
  }
  if (!isNonNegativeInt(dealId) || dealId < 1) throw new Error('dealId must be a positive integer');
  if (!isNonNegativeInt(startEpoch) || !isNonNegativeInt(endEpoch) || endEpoch <= startEpoch) {
    throw new Error('endEpoch must be an integer greater than startEpoch');
  }
  const body = {
    schema: 'dover.storage-receipt/1',
    category: 'storage',
    adapter: 'filecoin',
    contentSha256: `sha256:${hash}`,
    byteLength,
    locator: `fil://${network}/${dealId}/${pieceCid}`,
    mediaType,
    proof: { kind: 'filecoin-deal/1', network, pieceCid, dealId, providerId, startEpoch, endEpoch },
  };
  return { ...body, receiptDigest: canonicalSha256Prefixed(body) };
}

export function verifyReceipt(receipt, opts = {}) {
  if (!receipt || receipt.schema !== 'dover.storage-receipt/1' || receipt.adapter !== 'filecoin') {
    return { ok: false, reason: 'INVALID_SCHEMA_OR_ADAPTER' };
  }
  let hash;
  try {
    hash = normalizeHex32(receipt.contentSha256, 'contentSha256');
  } catch (e) {
    return { ok: false, reason: e.message };
  }
  const p = receipt.proof;
  if (!p || p.kind !== 'filecoin-deal/1' || !PIECE_CID_RE.test(String(p.pieceCid || '')) || !isNonNegativeInt(p.dealId) || p.dealId < 1) {
    return { ok: false, reason: 'INVALID_FILECOIN_PROOF' };
  }
  if (!isNonNegativeInt(p.startEpoch) || !isNonNegativeInt(p.endEpoch) || p.endEpoch <= p.startEpoch) {
    return { ok: false, reason: 'INVALID_EPOCH_RANGE' };
  }
  if (isNonNegativeInt(opts.currentEpoch) && opts.currentEpoch >= p.endEpoch) {
    return { ok: false, reason: 'DEAL_EPOCH_EXPIRED' };
  }
  const expectedLocator = `fil://${p.network}/${p.dealId}/${p.pieceCid}`;
  if (receipt.locator !== expectedLocator) return { ok: false, reason: 'LOCATOR_MISMATCH' };
  const { receiptDigest, ...body } = receipt;
  if (receiptDigest !== canonicalSha256Prefixed(body)) return { ok: false, reason: 'RECEIPT_DIGEST_MISMATCH' };
  return { ok: true, adapter: 'filecoin', contentSha256: `sha256:${hash}`, pieceCid: p.pieceCid, dealId: p.dealId };
}

export function verifyBlob(bytes, receipt, opts = {}) {
  const rec = verifyReceipt(receipt, opts);
  if (!rec.ok) return rec;
  const buf = typeof bytes === 'string' ? Buffer.from(bytes, 'utf8') : Buffer.from(bytes);
  const actual = `sha256:${sha256Hex(buf)}`;
  if (actual !== receipt.contentSha256) return { ok: false, reason: 'CONTENT_DIGEST_MISMATCH' };
  if (buf.length !== receipt.byteLength) return { ok: false, reason: 'BYTE_LENGTH_MISMATCH' };
  return { ...rec, byteLength: buf.length };
}
