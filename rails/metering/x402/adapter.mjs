// SPDX-License-Identifier: Apache-2.0
// Opt-in HTTP 402 metering adapter: x402 v2 unsigned challenge & zero-PII receipt verifier.
import { canonicalJson, canonicalSha256Prefixed, normalizeHex32 } from '../../lib/canonical.mjs';

const UINT_RE = /^[0-9]+$/;

export function describe() {
  return {
    id: 'x402',
    category: 'metering',
    airGapCompatible: true,
    unsignedOnly: true,
    noSpendKeys: true,
    summary: 'Unsigned HTTP 402 challenge builder and canonical receipt verifier (x402 v2).',
  };
}

export function buildChallenge({
  resource,
  amountMicroUnits,
  network = 'eip155:8453',
  asset = 'USDC',
  payTo,
  expiresAt = null,
}) {
  const amt = String(amountMicroUnits ?? '');
  if (!UINT_RE.test(amt) || amt === '0') throw new Error('amountMicroUnits must be a positive integer string');
  if (!payTo || typeof payTo !== 'string') throw new Error('payTo address is required');
  const payload = { version: 2, scheme: 'exact', network, asset, amount: amt, payTo, resource };
  const headerValue = Buffer.from(canonicalJson(payload), 'utf8').toString('base64url');
  const body = {
    schema: 'dover.metering-challenge/1',
    category: 'metering',
    adapter: 'x402',
    unsignedOnly: true,
    resource,
    amount: amt,
    unit: `${asset}:micro-units`,
    ...(expiresAt ? { expiresAt } : {}),
    headers: { 'PAYMENT-REQUIRED': headerValue },
  };
  return { ...body, challengeDigest: canonicalSha256Prefixed(body) };
}

export function verifyReceipt(receipt, challenge) {
  if (!receipt || receipt.adapter !== 'x402' || !challenge || challenge.adapter !== 'x402') {
    return { ok: false, reason: 'ADAPTER_MISMATCH' };
  }
  if (receipt.challengeDigest !== challenge.challengeDigest) {
    return { ok: false, reason: 'CHALLENGE_DIGEST_MISMATCH' };
  }
  if (String(receipt.paidAmount) !== String(challenge.amount)) {
    return { ok: false, reason: 'AMOUNT_MISMATCH' };
  }
  try {
    normalizeHex32(receipt.settlementTxHash, 'settlementTxHash');
  } catch (e) {
    return { ok: false, reason: e.message };
  }
  return { ok: true, adapter: 'x402', challengeDigest: challenge.challengeDigest, settled: true };
}
