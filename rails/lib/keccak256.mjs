// SPDX-License-Identifier: Apache-2.0
// Pure zero-dependency Keccak-256 (original padding 0x01) and minimal EVM ABI encoder.

const MASK64 = 0xffffffffffffffffn;
const RC = [
  0x0000000000000001n, 0x0000000000008082n, 0x800000000000808an, 0x8000000080008000n,
  0x000000000000808bn, 0x0000000080000001n, 0x8000000080008081n, 0x8000000000008009n,
  0x000000000000008an, 0x0000000000000088n, 0x0000000080008009n, 0x000000008000000an,
  0x000000008000808bn, 0x800000000000008bn, 0x8000000000008089n, 0x8000000000008003n,
  0x8000000000008002n, 0x8000000000000080n, 0x000000000000800an, 0x800000008000000an,
  0x8000000080008081n, 0x8000000000008080n, 0x0000000080000001n, 0x8000000080008008n,
];
const RHO = [
  0, 1, 62, 28, 27,
  36, 44, 6, 55, 20,
  3, 10, 43, 25, 39,
  41, 45, 15, 21, 8,
  18, 2, 61, 56, 14,
];
const PI = [
  0, 10, 20, 5, 15,
  16, 1, 11, 21, 6,
  7, 17, 2, 12, 22,
  23, 8, 18, 3, 13,
  14, 24, 9, 19, 4,
];

function rotl64(x, n) {
  const k = BigInt(n);
  if (k === 0n) return x;
  return ((x << k) | (x >> (64n - k))) & MASK64;
}

function keccakF1600(state) {
  const c = new Array(5);
  const d = new Array(5);
  const b = new Array(25);
  for (let round = 0; round < 24; round += 1) {
    for (let x = 0; x < 5; x += 1) {
      c[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20];
    }
    for (let x = 0; x < 5; x += 1) {
      d[x] = c[(x + 4) % 5] ^ rotl64(c[(x + 1) % 5], 1);
    }
    for (let i = 0; i < 25; i += 1) {
      state[i] = (state[i] ^ d[i % 5]) & MASK64;
    }
    for (let i = 0; i < 25; i += 1) {
      b[PI[i]] = rotl64(state[i], RHO[i]);
    }
    for (let y = 0; y < 25; y += 5) {
      for (let x = 0; x < 5; x += 1) {
        state[y + x] = (b[y + x] ^ ((~b[y + ((x + 1) % 5)] & MASK64) & b[y + ((x + 2) % 5)])) & MASK64;
      }
    }
    state[0] = (state[0] ^ RC[round]) & MASK64;
  }
}

export function keccak256Bytes(input) {
  const bytes = typeof input === 'string' ? Buffer.from(input, 'utf8') : Buffer.from(input);
  const rate = 136;
  const state = new Array(25).fill(0n);

  const padLen = rate - (bytes.length % rate);
  const padded = Buffer.alloc(bytes.length + padLen);
  bytes.copy(padded, 0);
  padded[bytes.length] = 0x01;
  padded[padded.length - 1] |= 0x80;

  for (let offset = 0; offset < padded.length; offset += rate) {
    for (let i = 0; i < rate / 8; i += 1) {
      let lane = 0n;
      const base = offset + i * 8;
      for (let j = 0; j < 8; j += 1) {
        lane |= BigInt(padded[base + j]) << BigInt(j * 8);
      }
      state[i] ^= lane;
    }
    keccakF1600(state);
  }

  const out = Buffer.alloc(32);
  for (let i = 0; i < 4; i += 1) {
    let lane = state[i];
    for (let j = 0; j < 8; j += 1) {
      out[i * 8 + j] = Number(lane & 0xffn);
      lane >>= 8n;
    }
  }
  return out;
}

export function keccak256Hex(input) {
  return `0x${keccak256Bytes(input).toString('hex')}`;
}

export function evmSelector(signature) {
  return `0x${keccak256Bytes(signature).subarray(0, 4).toString('hex')}`;
}

export function evmEventTopic(signature) {
  return keccak256Hex(signature);
}

export function encodeUintWord(value) {
  const n = typeof value === 'bigint' ? value : BigInt(value);
  if (n < 0n || n >= (1n << 256n)) throw new Error('uint out of range');
  return n.toString(16).padStart(64, '0');
}

export function encodeBytes32Word(hex) {
  let clean = String(hex).trim().toLowerCase();
  if (clean.startsWith('sha256:')) clean = clean.slice(7);
  if (clean.startsWith('0x')) clean = clean.slice(2);
  if (!/^[0-9a-f]{64}$/.test(clean)) throw new Error(`Invalid bytes32: ${hex}`);
  return clean;
}

export function encodeAddressWord(addr) {
  let clean = String(addr).trim().toLowerCase();
  if (clean.startsWith('0x')) clean = clean.slice(2);
  if (!/^[0-9a-f]{40}$/.test(clean)) throw new Error(`Invalid EVM address: ${addr}`);
  return clean.padStart(64, '0');
}

export function encodeBoolWord(flag) {
  return encodeUintWord(flag ? 1n : 0n);
}

export function encodeDynamicBytes(input) {
  const buf = typeof input === 'string'
    ? (input.startsWith('0x') ? Buffer.from(input.slice(2), 'hex') : Buffer.from(input, 'utf8'))
    : Buffer.from(input);
  const paddedLen = Math.ceil(buf.length / 32) * 32;
  const padded = Buffer.alloc(paddedLen);
  buf.copy(padded, 0);
  return `${encodeUintWord(BigInt(buf.length))}${padded.toString('hex')}`;
}

/**
 * Encodes static + dynamic EVM ABI arguments:
 * Each item in `args` is `{ type: 'bytes32'|'uint64'|'uint256'|'address'|'bool'|'bytes'|'string', value }`.
 */
export function encodeAbiCall(signature, args = []) {
  const selector = evmSelector(signature);
  const headParts = [];
  const tailParts = [];
  let dynamicOffset = args.length * 32;

  for (const arg of args) {
    if (arg.type === 'bytes32') {
      headParts.push(encodeBytes32Word(arg.value));
    } else if (arg.type === 'uint64' || arg.type === 'uint256' || arg.type === 'uint8') {
      headParts.push(encodeUintWord(arg.value));
    } else if (arg.type === 'address') {
      headParts.push(encodeAddressWord(arg.value));
    } else if (arg.type === 'bool') {
      headParts.push(encodeBoolWord(Boolean(arg.value)));
    } else if (arg.type === 'bytes' || arg.type === 'string') {
      headParts.push(encodeUintWord(BigInt(dynamicOffset)));
      const enc = encodeDynamicBytes(arg.type === 'string' ? Buffer.from(String(arg.value), 'utf8') : arg.value);
      tailParts.push(enc);
      dynamicOffset += enc.length / 2;
    } else {
      throw new Error(`Unsupported ABI type: ${arg.type}`);
    }
  }
  return `${selector}${headParts.join('')}${tailParts.join('')}`;
}
