import { ed25519 } from '@noble/curves/ed25519';
import { sha256 } from '@noble/hashes/sha256';
import { hkdf } from '@noble/hashes/hkdf';
import { xsalsa20poly1305 } from '@noble/ciphers/salsa';

const ED25519_L = ed25519.CURVE.n;
const SIDE_SYMMETRIC = 0x53; // ASCII 'S'
// spake2.ParamsEd25519.S (group.arbitrary_element(seed=b"symmetric"))
const S_HEX = '6f00dae87c1be1a73b5922ef431cd8f57879569c222d22b1cd71e8546ab8e6f1';
const POINT_S = ed25519.ExtendedPoint.fromHex(S_HEX);
const BASE = ed25519.ExtendedPoint.BASE;

const encoder = new TextEncoder();
const decoder = new TextDecoder();

export const NONCE_SIZE = 24;
export const KEY_SIZE = 32;

export function utf8ToBytes(str: string): Uint8Array {
  return encoder.encode(str);
}

export function bytesToUtf8(bytes: Uint8Array): string {
  return decoder.decode(bytes);
}

export function bytesToHex(bytes: Uint8Array): string {
  let hex = '';
  for (let i = 0; i < bytes.length; i++) {
    hex += bytes[i].toString(16).padStart(2, '0');
  }
  return hex;
}

export function hexToBytes(hex: string): Uint8Array {
  if (hex.length % 2 !== 0) {
    throw new Error('Invalid hex string length');
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    const byte = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
    if (Number.isNaN(byte)) {
      throw new Error('Invalid hex character');
    }
    out[i] = byte;
  }
  return out;
}

export function concatBytes(...arrays: Uint8Array[]): Uint8Array {
  let total = 0;
  for (const a of arrays) total += a.length;
  const out = new Uint8Array(total);
  let offset = 0;
  for (const a of arrays) {
    out.set(a, offset);
    offset += a.length;
  }
  return out;
}

export function randomBytes(length: number): Uint8Array {
  const out = new Uint8Array(length);
  crypto.getRandomValues(out);
  return out;
}

function bytesToBigIntBE(bytes: Uint8Array): bigint {
  let n = 0n;
  for (let i = 0; i < bytes.length; i++) {
    n = (n << 8n) | BigInt(bytes[i]);
  }
  return n;
}

function compareBytes(a: Uint8Array, b: Uint8Array): number {
  const len = Math.min(a.length, b.length);
  for (let i = 0; i < len; i++) {
    if (a[i] !== b[i]) return a[i] - b[i];
  }
  return a.length - b.length;
}

function scalarMult(point: typeof BASE, scalar: bigint): typeof BASE {
  const s = ((scalar % ED25519_L) + ED25519_L) % ED25519_L;
  if (s === 0n) return ed25519.ExtendedPoint.ZERO;
  return point.multiply(s);
}

function passwordToScalar(pw: Uint8Array): bigint {
  // Matches spake2.ed25519_group.password_to_scalar(pw, 32, L)
  const oversized = hkdf(sha256, pw, new Uint8Array(0), utf8ToBytes('SPAKE2 pw'), 32 + 16);
  return bytesToBigIntBE(oversized) % ED25519_L;
}

function randomScalar(): bigint {
  while (true) {
    const s = bytesToBigIntBE(randomBytes(32 + 16)) % ED25519_L;
    if (s !== 0n) return s;
  }
}

export class SPAKE2Symmetric {
  private readonly pw: Uint8Array;
  private readonly idSymmetric: Uint8Array;
  private readonly xyScalar: bigint;
  private readonly pwScalar: bigint;
  private outboundMsg: Uint8Array | null = null;
  private finished = false;

  constructor(password: Uint8Array, idSymmetric: Uint8Array) {
    this.pw = password;
    this.idSymmetric = idSymmetric;
    this.xyScalar = randomScalar();
    this.pwScalar = passwordToScalar(password);
  }

  start(): Uint8Array {
    if (this.outboundMsg) {
      throw new Error('SPAKE2 start() can only be called once');
    }
    const xyElem = scalarMult(BASE, this.xyScalar);
    const blinding = scalarMult(POINT_S, this.pwScalar);
    const msgElem = xyElem.add(blinding);
    this.outboundMsg = msgElem.toRawBytes();
    return concatBytes(new Uint8Array([SIDE_SYMMETRIC]), this.outboundMsg);
  }

  finish(inboundSideAndMsg: Uint8Array): Uint8Array {
    if (this.finished) {
      throw new Error('SPAKE2 finish() can only be called once');
    }
    if (!this.outboundMsg) {
      throw new Error('SPAKE2 start() must be called before finish()');
    }
    this.finished = true;

    if (inboundSideAndMsg.length !== 33 || inboundSideAndMsg[0] !== SIDE_SYMMETRIC) {
      throw new Error('Invalid SPAKE2 symmetric message');
    }

    const inboundMsg = inboundSideAndMsg.subarray(1);
    const inboundElem = ed25519.ExtendedPoint.fromHex(inboundMsg);
    const inboundCanonical = inboundElem.toRawBytes();

    if (compareBytes(inboundCanonical, this.outboundMsg) === 0) {
      throw new Error('SPAKE2 reflection detected');
    }

    const unblinding = scalarMult(POINT_S, -this.pwScalar);
    const kElem = scalarMult(inboundElem.add(unblinding), this.xyScalar);
    const kBytes = kElem.toRawBytes();

    const [firstMsg, secondMsg] =
      compareBytes(inboundMsg, this.outboundMsg) <= 0
        ? [inboundMsg, this.outboundMsg]
        : [this.outboundMsg, inboundMsg];

    const transcript = concatBytes(
      sha256(this.pw),
      sha256(this.idSymmetric),
      firstMsg,
      secondMsg,
      kBytes,
    );
    return sha256(transcript);
  }
}

export function deriveKey(key: Uint8Array, purpose: Uint8Array, length = KEY_SIZE): Uint8Array {
  return hkdf(sha256, key, new Uint8Array(0), purpose, length);
}

export function derivePhaseKey(key: Uint8Array, side: string, phase: string): Uint8Array {
  const purpose = concatBytes(
    utf8ToBytes('wormhole:phase:'),
    sha256(utf8ToBytes(side)),
    sha256(utf8ToBytes(phase)),
  );
  return deriveKey(key, purpose, KEY_SIZE);
}

export function encryptData(key: Uint8Array, plaintext: Uint8Array): Uint8Array {
  const nonce = randomBytes(NONCE_SIZE);
  const box = xsalsa20poly1305(key, nonce);
  const ciphertext = box.encrypt(plaintext);
  return concatBytes(nonce, ciphertext);
}

export function decryptData(key: Uint8Array, encrypted: Uint8Array): Uint8Array {
  if (encrypted.length < NONCE_SIZE + 16) {
    throw new Error('Ciphertext too short');
  }
  const nonce = encrypted.subarray(0, NONCE_SIZE);
  const ciphertext = encrypted.subarray(NONCE_SIZE);
  const box = xsalsa20poly1305(key, nonce);
  return box.decrypt(ciphertext);
}

export function computeVerifier(key: Uint8Array): Uint8Array {
  return deriveKey(key, utf8ToBytes('wormhole:verifier'), 32);
}
