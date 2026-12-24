// SPDX-License-Identifier: Apache-2.0
// Decentralized blob storage adapter: Walrus (unsigned intent + offline receipt verifier).
import { canonicalSha256Prefixed, isNonNegativeInt, normalizeHex32, sha256Hex } from '../../lib/canonical.mjs';

const BASE64URL_RE = /^[A-Za-z0-9_-]{32,128}$/;

export function describe() {
  return {
    id: 'walrus',
    category: 'storage',
    airGapCompatible: true,
    network: 'internet',
    unsignedOnly: true,
    summary: 'Walrus blob/quilt digest binding, unsigned publication intent, and epoch availability receipt verification.',
  };
}

export function preparePutIntent(bytes, opts = {}) {
  const buf = typeof bytes === 'string' ? Buffer.from(bytes, 'utf8') : Buffer.from(bytes);
  const hash = sha256Hex(buf);
  const epochs = isNonNegativeInt(opts.epochs) && opts.epochs > 0 ? opts.epochs : 5;
  const network = opts.network || 'walrus:mainnet';
  const publisherUrl = opts.publisherUrl || null;
  const body = {
    schema: 'dover.storage-intent/1',
    category: 'storage',
    adapter: 'walrus',
    unsignedOnly: true,
    network,
    contentSha256: `sha256:${hash}`,
    byteLength: buf.length,
    mediaType: opts.mediaType || 'application/octet-stream',
    epochs,
    deletable: Boolean(opts.deletable),
    publisherEndpoint: publisherUrl ? `${publisherUrl.replace(/\/$/, '')}/v1/blobs?epochs=${epochs}` : null,
    certificationBinding: {
      note: 'Submit bytes through an external Walrus publisher or signed Sui blob registration; bind returned blobId into dover.storage-receipt/1.',
    },
  };
  return { ...body, intentDigest: canonicalSha256Prefixed(body) };
}

export function buildReceipt({
  contentSha256,
  byteLength,
  blobId,
  network = 'walrus:mainnet',
  certifiedEpoch = 1,
  endEpoch = 6,
  suiObjectId = null,
  mediaType = 'application/octet-stream',
}) {
  const hash = normalizeHex32(contentSha256, 'contentSha256');
  if (!isNonNegativeInt(byteLength)) throw new Error('byteLength must be a non-negative integer');
  if (typeof blobId !== 'string' || !BASE64URL_RE.test(blobId)) {
    throw new Error('blobId must be a valid base64url Walrus blob identifier');
  }
  if (!isNonNegativeInt(certifiedEpoch) || !isNonNegativeInt(endEpoch) || endEpoch <= certifiedEpoch) {
    throw new Error('endEpoch must be an integer greater than certifiedEpoch');
  }
  const body = {
    schema: 'dover.storage-receipt/1',
    category: 'storage',
    adapter: 'walrus',
    contentSha256: `sha256:${hash}`,
    byteLength,
    locator: `walrus://${network}/${blobId}`,
    mediaType,
    proof: {
      kind: 'walrus-blob-cert/1',
      network,
      blobId,
      certifiedEpoch,
      endEpoch,
      ...(suiObjectId ? { suiObjectId } : {}),
    },
  };
  return { ...body, receiptDigest: canonicalSha256Prefixed(body) };
}

export function verifyReceipt(receipt, opts = {}) {
  if (!receipt || receipt.schema !== 'dover.storage-receipt/1' || receipt.adapter !== 'walrus') {
    return { ok: false, reason: 'INVALID_SCHEMA_OR_ADAPTER' };
  }
  let hash;
  try {
    hash = normalizeHex32(receipt.contentSha256, 'contentSha256');
  } catch (e) {
    return { ok: false, reason: e.message };
  }
  const p = receipt.proof;
  if (!p || p.kind !== 'walrus-blob-cert/1' || !BASE64URL_RE.test(String(p.blobId || ''))) {
    return { ok: false, reason: 'INVALID_WALRUS_PROOF' };
  }
  if (!isNonNegativeInt(p.certifiedEpoch) || !isNonNegativeInt(p.endEpoch) || p.endEpoch <= p.certifiedEpoch) {
    return { ok: false, reason: 'INVALID_EPOCH_RANGE' };
  }
  if (isNonNegativeInt(opts.currentEpoch) && opts.currentEpoch >= p.endEpoch) {
    return { ok: false, reason: 'BLOB_EPOCH_EXPIRED' };
  }
  const expectedLocator = `walrus://${p.network}/${p.blobId}`;
  if (receipt.locator !== expectedLocator) return { ok: false, reason: 'LOCATOR_MISMATCH' };
  const { receiptDigest, ...body } = receipt;
  if (receiptDigest !== canonicalSha256Prefixed(body)) return { ok: false, reason: 'RECEIPT_DIGEST_MISMATCH' };
  return {
    ok: true,
    adapter: 'walrus',
    contentSha256: `sha256:${hash}`,
    blobId: p.blobId,
    certifiedEpoch: p.certifiedEpoch,
    endEpoch: p.endEpoch,
  };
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
