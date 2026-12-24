// SPDX-License-Identifier: Apache-2.0
// Permanent archival storage adapter: Arweave (unsigned data-item intent + receipt verifier).
import { canonicalSha256Prefixed, isNonNegativeInt, normalizeHex32, sha256Hex } from '../../lib/canonical.mjs';

const AR_TX_RE = /^[A-Za-z0-9_-]{43}$/;

export function describe() {
  return {
    id: 'arweave',
    category: 'storage',
    airGapCompatible: true,
    network: 'internet',
    unsignedOnly: true,
    summary: 'Arweave SHA-256 data-item digest binding, unsigned upload intent, and archival receipt verification.',
  };
}

export function preparePutIntent(bytes, opts = {}) {
  const buf = typeof bytes === 'string' ? Buffer.from(bytes, 'utf8') : Buffer.from(bytes);
  const hash = sha256Hex(buf);
  const body = {
    schema: 'dover.storage-intent/1',
    category: 'storage',
    adapter: 'arweave',
    unsignedOnly: true,
    contentSha256: `sha256:${hash}`,
    byteLength: buf.length,
    mediaType: opts.mediaType || 'application/octet-stream',
    tags: [
      { name: 'Content-Type', value: opts.mediaType || 'application/octet-stream' },
      { name: 'Content-SHA256', value: `sha256:${hash}` },
      { name: 'App-Name', value: opts.protocol || 'dover-protocol' },
    ],
  };
  return { ...body, intentDigest: canonicalSha256Prefixed(body) };
}

export function buildReceipt({
  contentSha256,
  byteLength,
  txId,
  blockHeight = 0,
  mediaType = 'application/octet-stream',
}) {
  const hash = normalizeHex32(contentSha256, 'contentSha256');
  if (!isNonNegativeInt(byteLength)) throw new Error('byteLength must be a non-negative integer');
  if (typeof txId !== 'string' || !AR_TX_RE.test(txId)) {
    throw new Error('txId must be a 43-character base64url Arweave transaction ID');
  }
  if (!isNonNegativeInt(blockHeight)) throw new Error('blockHeight must be a non-negative integer');
  const body = {
    schema: 'dover.storage-receipt/1',
    category: 'storage',
    adapter: 'arweave',
    contentSha256: `sha256:${hash}`,
    byteLength,
    locator: `ar://${txId}`,
    mediaType,
    proof: { kind: 'arweave-tx/1', txId, blockHeight },
  };
  return { ...body, receiptDigest: canonicalSha256Prefixed(body) };
}

export function verifyReceipt(receipt) {
  if (!receipt || receipt.schema !== 'dover.storage-receipt/1' || receipt.adapter !== 'arweave') {
    return { ok: false, reason: 'INVALID_SCHEMA_OR_ADAPTER' };
  }
  let hash;
  try {
    hash = normalizeHex32(receipt.contentSha256, 'contentSha256');
  } catch (e) {
    return { ok: false, reason: e.message };
  }
  const p = receipt.proof;
  if (!p || p.kind !== 'arweave-tx/1' || !AR_TX_RE.test(String(p.txId || ''))) {
    return { ok: false, reason: 'INVALID_ARWEAVE_TX' };
  }
  if (receipt.locator !== `ar://${p.txId}`) return { ok: false, reason: 'LOCATOR_MISMATCH' };
  const { receiptDigest, ...body } = receipt;
  if (receiptDigest !== canonicalSha256Prefixed(body)) return { ok: false, reason: 'RECEIPT_DIGEST_MISMATCH' };
  return { ok: true, adapter: 'arweave', contentSha256: `sha256:${hash}`, txId: p.txId, blockHeight: p.blockHeight };
}

export function verifyBlob(bytes, receipt) {
  const rec = verifyReceipt(receipt);
  if (!rec.ok) return rec;
  const buf = typeof bytes === 'string' ? Buffer.from(bytes, 'utf8') : Buffer.from(bytes);
  const actual = `sha256:${sha256Hex(buf)}`;
  if (actual !== receipt.contentSha256) return { ok: false, reason: 'CONTENT_DIGEST_MISMATCH' };
  if (buf.length !== receipt.byteLength) return { ok: false, reason: 'BYTE_LENGTH_MISMATCH' };
  return { ...rec, byteLength: buf.length };
}
