// SPDX-License-Identifier: Apache-2.0
// Decentralized content-addressed storage adapter: IPFS CIDv1 (raw + sha2-256).
// Computes and verifies RFC 4648 base32 CIDv1 directly from SHA-256 with zero dependencies.
import { canonicalSha256Prefixed, isNonNegativeInt, normalizeHex32, sha256Hex } from '../../lib/canonical.mjs';

const BASE32_ALPHABET = 'abcdefghijklmnopqrstuvwxyz234567';

function encodeBase32Lower(bytes) {
  let bits = 0;
  let value = 0;
  let out = '';
  for (const byte of bytes) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      out += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) {
    out += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  }
  return out;
}

/** Derives canonical raw-codec SHA-256 CIDv1 (`b` multibase prefix + [0x01, 0x55, 0x12, 0x20, ...sha256]). */
export function sha256ToCidV1Raw(sha256Input) {
  const hex = normalizeHex32(sha256Input, 'contentSha256');
  const header = Buffer.from([0x01, 0x55, 0x12, 0x20]);
  const digest = Buffer.from(hex, 'hex');
  return `b${encodeBase32Lower(Buffer.concat([header, digest]))}`;
}

export function describe() {
  return {
    id: 'ipfs',
    category: 'storage',
    airGapCompatible: true,
    network: 'internet',
    unsignedOnly: true,
    summary: 'Deterministic IPFS CIDv1 (raw/sha2-256) derivation, unsigned pin intent, and offline CID verification.',
  };
}

export function preparePutIntent(bytes, opts = {}) {
  const buf = typeof bytes === 'string' ? Buffer.from(bytes, 'utf8') : Buffer.from(bytes);
  const hash = sha256Hex(buf);
  const cid = sha256ToCidV1Raw(hash);
  const body = {
    schema: 'dover.storage-intent/1',
    category: 'storage',
    adapter: 'ipfs',
    unsignedOnly: true,
    contentSha256: `sha256:${hash}`,
    byteLength: buf.length,
    mediaType: opts.mediaType || 'application/octet-stream',
    cid,
    locator: `ipfs://${cid}`,
  };
  return { ...body, intentDigest: canonicalSha256Prefixed(body) };
}

export function buildReceipt({ contentSha256, byteLength, mediaType = 'application/octet-stream', pinningService = 'self-hosted' }) {
  const hash = normalizeHex32(contentSha256, 'contentSha256');
  if (!isNonNegativeInt(byteLength)) throw new Error('byteLength must be a non-negative integer');
  const cid = sha256ToCidV1Raw(hash);
  const body = {
    schema: 'dover.storage-receipt/1',
    category: 'storage',
    adapter: 'ipfs',
    contentSha256: `sha256:${hash}`,
    byteLength,
    locator: `ipfs://${cid}`,
    mediaType,
    proof: { kind: 'ipfs-cidv1-raw-sha256/1', cid, codec: 'raw', multihash: 'sha2-256', pinningService },
  };
  return { ...body, receiptDigest: canonicalSha256Prefixed(body) };
}

export function verifyReceipt(receipt) {
  if (!receipt || receipt.schema !== 'dover.storage-receipt/1' || receipt.adapter !== 'ipfs') {
    return { ok: false, reason: 'INVALID_SCHEMA_OR_ADAPTER' };
  }
  let hash;
  try {
    hash = normalizeHex32(receipt.contentSha256, 'contentSha256');
  } catch (e) {
    return { ok: false, reason: e.message };
  }
  const expectedCid = sha256ToCidV1Raw(hash);
  if (receipt.proof?.cid !== expectedCid) return { ok: false, reason: 'CID_SHA256_MISMATCH' };
  if (receipt.locator !== `ipfs://${expectedCid}`) return { ok: false, reason: 'LOCATOR_MISMATCH' };
  const { receiptDigest, ...body } = receipt;
  if (receiptDigest !== canonicalSha256Prefixed(body)) return { ok: false, reason: 'RECEIPT_DIGEST_MISMATCH' };
  return { ok: true, adapter: 'ipfs', contentSha256: `sha256:${hash}`, cid: expectedCid };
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
