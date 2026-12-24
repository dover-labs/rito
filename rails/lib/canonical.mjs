// SPDX-License-Identifier: Apache-2.0
// Deterministic canonical JSON, SHA-256 digests, and domain-separated hashing.
import crypto from 'node:crypto';

/** Canonical sorted-key UTF-8 JSON (rejects non-finite numbers and floats where unsupported). */
export function canonicalJson(value) {
  if (value === null || value === undefined) return 'null';
  if (typeof value === 'boolean') return value ? 'true' : 'false';
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) throw new Error('Non-finite number in canonical JSON');
    return Object.is(value, -0) ? '0' : JSON.stringify(value);
  }
  if (typeof value === 'bigint') return value.toString(10);
  if (typeof value === 'string') return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map((v) => canonicalJson(v)).join(',')}]`;
  if (typeof value === 'object') {
    const keys = Object.keys(value)
      .filter((k) => value[k] !== undefined)
      .sort();
    return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(value[k])}`).join(',')}}`;
  }
  throw new Error(`Unsupported value type in canonical JSON: ${typeof value}`);
}

export function sha256Hex(input) {
  const buf = typeof input === 'string' ? Buffer.from(input, 'utf8') : Buffer.from(input);
  return crypto.createHash('sha256').update(buf).digest('hex');
}

export function sha256Prefixed(input) {
  return `sha256:${sha256Hex(input)}`;
}

export function canonicalSha256Hex(value) {
  return sha256Hex(canonicalJson(value));
}

export function canonicalSha256Prefixed(value) {
  return `sha256:${canonicalSha256Hex(value)}`;
}

/** Envelope v1 domain-separated digest: SHA-256("<ns>\0<version>\0<kind>\0" || canonical(value)). */
export function envelopeDigest(ns, version, kind, value) {
  const prefix = Buffer.from(`${ns}\0${version}\0${kind}\0`, 'utf8');
  const body = Buffer.from(canonicalJson(value), 'utf8');
  return `sha256:${crypto.createHash('sha256').update(prefix).update(body).digest('hex')}`;
}

export function normalizeHex32(raw, fieldName = 'hash') {
  if (typeof raw !== 'string') throw new Error(`${fieldName} must be a string`);
  let hex = raw.trim().toLowerCase();
  if (hex.startsWith('sha256:')) hex = hex.slice(7);
  if (hex.startsWith('0x')) hex = hex.slice(2);
  if (!/^[0-9a-f]{64}$/.test(hex)) {
    throw new Error(`${fieldName} must be a 32-byte hex digest`);
  }
  return hex;
}

export function isNonNegativeInt(n) {
  return typeof n === 'number' && Number.isInteger(n) && n >= 0 && Number.isSafeInteger(n);
}

/** Computes manifest digest excluding `digestSha256`. */
export function computeManifestDigest(manifest) {
  const { digestSha256: _ignored, ...rest } = manifest;
  return canonicalSha256Hex(rest);
}
