// SPDX-License-Identifier: Apache-2.0
// Air-gap-safe local Content-Addressed Store (CAS) adapter.
import fs from 'node:fs';
import path from 'node:path';
import { canonicalSha256Prefixed, isNonNegativeInt, normalizeHex32, sha256Hex } from '../../lib/canonical.mjs';

export function describe() {
  return {
    id: 'local-cas',
    category: 'storage',
    airGapCompatible: true,
    network: 'none',
    unsignedOnly: true,
    summary: 'Air-gapped local SHA-256 content-addressed blob store.',
  };
}

export function preparePutIntent(bytes, opts = {}) {
  const buf = typeof bytes === 'string' ? Buffer.from(bytes, 'utf8') : Buffer.from(bytes);
  const hash = sha256Hex(buf);
  const relPath = `sha256/${hash.slice(0, 2)}/${hash}`;
  return {
    schema: 'dover.storage-intent/1',
    category: 'storage',
    adapter: 'local-cas',
    unsignedOnly: true,
    contentSha256: `sha256:${hash}`,
    byteLength: buf.length,
    mediaType: opts.mediaType || 'application/octet-stream',
    locator: `cas://${relPath}`,
    relativePath: relPath,
  };
}

export function buildReceipt({ contentSha256, byteLength, mediaType = 'application/octet-stream', rootLabel = 'local' }) {
  const hash = normalizeHex32(contentSha256, 'contentSha256');
  if (!isNonNegativeInt(byteLength)) throw new Error('byteLength must be a non-negative integer');
  const body = {
    schema: 'dover.storage-receipt/1',
    category: 'storage',
    adapter: 'local-cas',
    contentSha256: `sha256:${hash}`,
    byteLength,
    locator: `cas://sha256/${hash.slice(0, 2)}/${hash}`,
    mediaType,
    proof: { kind: 'local-sha256', rootLabel },
  };
  return { ...body, receiptDigest: canonicalSha256Prefixed(body) };
}

export function verifyReceipt(receipt) {
  if (!receipt || receipt.schema !== 'dover.storage-receipt/1' || receipt.adapter !== 'local-cas') {
    return { ok: false, reason: 'INVALID_SCHEMA_OR_ADAPTER' };
  }
  let hash;
  try {
    hash = normalizeHex32(receipt.contentSha256, 'contentSha256');
  } catch (e) {
    return { ok: false, reason: e.message };
  }
  const expectedLocator = `cas://sha256/${hash.slice(0, 2)}/${hash}`;
  if (receipt.locator !== expectedLocator) return { ok: false, reason: 'LOCATOR_MISMATCH' };
  const { receiptDigest, ...body } = receipt;
  const computed = canonicalSha256Prefixed(body);
  if (receiptDigest !== computed) return { ok: false, reason: 'RECEIPT_DIGEST_MISMATCH' };
  return { ok: true, adapter: 'local-cas', contentSha256: `sha256:${hash}`, locator: expectedLocator };
}

export function verifyBlob(bytes, receipt) {
  const rec = verifyReceipt(receipt);
  if (!rec.ok) return rec;
  const buf = typeof bytes === 'string' ? Buffer.from(bytes, 'utf8') : Buffer.from(bytes);
  const actual = `sha256:${sha256Hex(buf)}`;
  if (actual !== receipt.contentSha256) return { ok: false, reason: 'CONTENT_DIGEST_MISMATCH' };
  if (buf.length !== receipt.byteLength) return { ok: false, reason: 'BYTE_LENGTH_MISMATCH' };
  return { ok: true, adapter: 'local-cas', contentSha256: actual, byteLength: buf.length };
}

/** Explicit opt-in local write helper (never invoked in read-only mode). */
export function writeLocalBlob(storeDir, bytes, opts = {}) {
  const buf = typeof bytes === 'string' ? Buffer.from(bytes, 'utf8') : Buffer.from(bytes);
  const intent = preparePutIntent(buf, opts);
  const fullPath = path.join(storeDir, intent.relativePath);
  fs.mkdirSync(path.dirname(fullPath), { recursive: true });
  fs.writeFileSync(fullPath, buf);
  return buildReceipt({
    contentSha256: intent.contentSha256,
    byteLength: buf.length,
    mediaType: intent.mediaType,
  });
}
