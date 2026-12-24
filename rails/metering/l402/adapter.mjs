// SPDX-License-Identifier: Apache-2.0
// Opt-in HTTP 402 metering adapter: L402 challenge & SHA-256 preimage verifier.
import { canonicalSha256Prefixed, normalizeHex32, sha256Hex } from '../../lib/canonical.mjs';

const UINT_RE = /^[0-9]+$/;

export function describe() {
  return {
    id: 'l402',
    category: 'metering',
    airGapCompatible: true,
    unsignedOnly: true,
    noSpendKeys: true,
    summary: 'Unsigned HTTP 402 L402 challenge builder and offline SHA-256 preimage verifier.',
  };
}

export function buildChallenge({
  resource,
  amountSats,
  paymentHashHex,
  macaroonB64Url = 'stub-macaroon',
  invoice = 'lnbc1stub',
  expiresAt = null,
}) {
  const amt = String(amountSats ?? '');
  if (!UINT_RE.test(amt) || amt === '0') throw new Error('amountSats must be a positive integer string');
  const paymentHash = normalizeHex32(paymentHashHex, 'paymentHashHex');
  const body = {
    schema: 'dover.metering-challenge/1',
    category: 'metering',
    adapter: 'l402',
    unsignedOnly: true,
    resource,
    amount: amt,
    unit: 'BTC:sats',
    ...(expiresAt ? { expiresAt } : {}),
    headers: {
      'WWW-Authenticate': `L402 macaroon="${macaroonB64Url}", invoice="${invoice}"`,
      'X-Payment-Hash': paymentHash,
    },
  };
  return { ...body, challengeDigest: canonicalSha256Prefixed(body) };
}

export function verifyReceipt(receipt, challenge) {
  if (!receipt || receipt.adapter !== 'l402' || !challenge || challenge.adapter !== 'l402') {
    return { ok: false, reason: 'ADAPTER_MISMATCH' };
  }
  if (receipt.challengeDigest !== challenge.challengeDigest) {
    return { ok: false, reason: 'CHALLENGE_DIGEST_MISMATCH' };
  }
  let preimageHex;
  try {
    preimageHex = normalizeHex32(receipt.preimageHex, 'preimageHex');
  } catch (e) {
    return { ok: false, reason: e.message };
  }
  const computedHash = sha256Hex(Buffer.from(preimageHex, 'hex'));
  if (computedHash !== challenge.headers['X-Payment-Hash']) {
    return { ok: false, reason: 'PREIMAGE_HASH_MISMATCH' };
  }
  return { ok: true, adapter: 'l402', challengeDigest: challenge.challengeDigest, paymentHash: computedHash };
}
