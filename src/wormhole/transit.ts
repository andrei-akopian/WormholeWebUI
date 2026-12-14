import { sha256 } from '@noble/hashes/sha256';
import { xsalsa20poly1305 } from '@noble/ciphers/salsa';
import {
  bytesToHex,
  bytesToUtf8,
  concatBytes,
  deriveKey,
  randomBytes,
  utf8ToBytes,
} from './crypto.ts';

export const DEFAULT_TRANSIT_RELAY_URL = 'wss://relay.mw.leastauthority.com/v1';
export const DEFAULT_TRANSIT_TCP_HINT = {
  type: 'direct-tcp-v1' as const,
  hostname: 'relay.mw.leastauthority.com',
  port: 4001,
};

const BUG339_APPID = 'lothar.com/wormhole/text-or-file-xfer';
const CHUNK_SIZE = 64 * 1024;
const NONCE_SIZE = 24;

export function deriveTransitKey(wormholeKey: Uint8Array): Uint8Array {
  return deriveKey(wormholeKey, utf8ToBytes(`${BUG339_APPID}/transit-key`), 32);
}

export function buildRelayHints(transitRelayUrl: string): Record<string, unknown>[] {
  const hints: Record<string, unknown>[] = [
    { type: 'websocket-v1', url: transitRelayUrl },
  ];
  try {
    const parsed = new URL(transitRelayUrl);
    if (parsed.hostname === DEFAULT_TRANSIT_TCP_HINT.hostname) {
      hints.push(DEFAULT_TRANSIT_TCP_HINT);
    } else if (parsed.port) {
      hints.push({
        type: 'direct-tcp-v1',
        hostname: parsed.hostname,
        port: Number(parsed.port),
      });
    }
  } catch {
    // Ignore invalid URL parsing here; WebSocket constructor will report it.
  }
  return [{ type: 'relay-v1', hints }];
}

function buildSenderHandshake(transitKey: Uint8Array): Uint8Array {
  const id = deriveKey(transitKey, utf8ToBytes('transit_sender'), 32);
  return utf8ToBytes(`transit sender ${bytesToHex(id)} ready\n\n`);
}

function buildReceiverHandshake(transitKey: Uint8Array): Uint8Array {
  const id = deriveKey(transitKey, utf8ToBytes('transit_receiver'), 32);
  return utf8ToBytes(`transit receiver ${bytesToHex(id)} ready\n\n`);
}

function buildRelayHandshake(transitKey: Uint8Array, side: string): Uint8Array {
  const token = deriveKey(transitKey, utf8ToBytes('transit_relay_token'), 32);
  return utf8ToBytes(`please relay ${bytesToHex(token)} for side ${side}\n`);
}

function encodeNonce(counter: bigint): Uint8Array {
  const nonce = new Uint8Array(NONCE_SIZE);
  let n = counter;
  for (let i = NONCE_SIZE - 1; i >= 0; i--) {
    nonce[i] = Number(n & 0xffn);
    n >>= 8n;
  }
  return nonce;
}

function decodeNonce(nonce: Uint8Array): bigint {
  let n = 0n;
  for (let i = 0; i < nonce.length; i++) {
    n = (n << 8n) | BigInt(nonce[i]);
  }
  return n;
}

function startsWithBytes(buf: Uint8Array, prefix: Uint8Array): boolean {
  if (buf.length < prefix.length) return false;
  for (let i = 0; i < prefix.length; i++) {
    if (buf[i] !== prefix[i]) return false;
  }
  return true;
}

export class TransitConnection {
  private ws: WebSocket;
  private readonly isSender: boolean;
  private readonly sendKey: Uint8Array;
  private readonly receiveKey: Uint8Array;
  private readonly expectedHandshake: Uint8Array;
  private readonly sendHandshake: Uint8Array;
  private readonly relayHandshake: Uint8Array;

  private buf: Uint8Array = new Uint8Array(0);
  private state: 'relay' | 'handshake' | 'go' | 'records' | 'closed' = 'relay';
  private sendNonce = 0n;
  private receiveNonce = 0n;
  private recordQueue: Uint8Array[] = [];
  private recordWaiters: Array<{
    resolve: (rec: Uint8Array) => void;
    reject: (err: Error) => void;
  }> = [];
  private readyResolve!: () => void;
  private readyReject!: (err: Error) => void;
  private closedError: Error | null = null;
  readonly ready: Promise<void>;

  constructor(relayUrl: string, transitKey: Uint8Array, isSender: boolean) {
    this.isSender = isSender;
    const side = bytesToHex(randomBytes(8));
    this.relayHandshake = buildRelayHandshake(transitKey, side);

    if (isSender) {
      this.sendHandshake = buildSenderHandshake(transitKey);
      this.expectedHandshake = buildReceiverHandshake(transitKey);
      this.sendKey = deriveKey(transitKey, utf8ToBytes('transit_record_sender_key'), 32);
      this.receiveKey = deriveKey(transitKey, utf8ToBytes('transit_record_receiver_key'), 32);
    } else {
      this.sendHandshake = buildReceiverHandshake(transitKey);
      this.expectedHandshake = buildSenderHandshake(transitKey);
      this.sendKey = deriveKey(transitKey, utf8ToBytes('transit_record_receiver_key'), 32);
      this.receiveKey = deriveKey(transitKey, utf8ToBytes('transit_record_sender_key'), 32);
    }

    this.ready = new Promise<void>((resolve, reject) => {
      this.readyResolve = resolve;
      this.readyReject = reject;
    });

    this.ws = new WebSocket(relayUrl);
    this.ws.binaryType = 'arraybuffer';

    this.ws.addEventListener('open', () => {
      this.ws.send(this.relayHandshake);
    });

    this.ws.addEventListener('message', (ev) => {
      if (this.state === 'closed') return;
      const chunk =
        ev.data instanceof ArrayBuffer
          ? new Uint8Array(ev.data)
          : utf8ToBytes(String(ev.data));
      this.onData(chunk);
    });

    this.ws.addEventListener('error', () => {
      this.fail(new Error(`Transit WebSocket error (${relayUrl})`));
    });

    this.ws.addEventListener('close', () => {
      if (this.state !== 'closed') {
        this.fail(new Error('Transit WebSocket closed unexpectedly'));
      }
    });
  }

  private fail(err: Error): void {
    if (this.state === 'closed') return;
    this.state = 'closed';
    this.closedError = err;
    this.readyReject(err);
    while (this.recordWaiters.length > 0) {
      this.recordWaiters.shift()!.reject(err);
    }
    try {
      this.ws.close();
    } catch {
      // Ignore
    }
  }

  private onData(chunk: Uint8Array): void {
    this.buf = this.buf.length === 0 ? chunk : concatBytes(this.buf, chunk);

    while (this.state !== 'closed') {
      if (this.state === 'relay') {
        const expectedOk = utf8ToBytes('ok\n');
        if (this.buf.length < expectedOk.length) return;
        if (!startsWithBytes(this.buf, expectedOk)) {
          this.fail(new Error(`Unexpected transit relay response: ${bytesToUtf8(this.buf)}`));
          return;
        }
        this.buf = this.buf.subarray(expectedOk.length);
        this.state = 'handshake';
        this.ws.send(this.sendHandshake);
        continue;
      }

      if (this.state === 'handshake') {
        if (this.buf.length < this.expectedHandshake.length) return;
        if (!startsWithBytes(this.buf, this.expectedHandshake)) {
          this.fail(new Error('Transit peer handshake mismatch'));
          return;
        }
        this.buf = this.buf.subarray(this.expectedHandshake.length);
        if (this.isSender) {
          this.ws.send(utf8ToBytes('go\n'));
          this.state = 'records';
          this.readyResolve();
        } else {
          this.state = 'go';
        }
        continue;
      }

      if (this.state === 'go') {
        const expectedGo = utf8ToBytes('go\n');
        if (this.buf.length < expectedGo.length) return;
        if (!startsWithBytes(this.buf, expectedGo)) {
          this.fail(new Error('Expected transit go signal from sender'));
          return;
        }
        this.buf = this.buf.subarray(expectedGo.length);
        this.state = 'records';
        this.readyResolve();
        continue;
      }

      if (this.state === 'records') {
        if (this.buf.length < 4) return;
        const view = new DataView(this.buf.buffer, this.buf.byteOffset, this.buf.byteLength);
        const recLen = view.getUint32(0, false);
        if (this.buf.length < 4 + recLen) return;
        const encrypted = this.buf.subarray(4, 4 + recLen);
        this.buf = this.buf.subarray(4 + recLen);

        try {
          const plaintext = this.decryptRecord(encrypted);
          const waiter = this.recordWaiters.shift();
          if (waiter) {
            waiter.resolve(plaintext);
          } else {
            this.recordQueue.push(plaintext);
          }
        } catch (err) {
          this.fail(err instanceof Error ? err : new Error('Failed to decrypt transit record'));
          return;
        }
      }
    }
  }

  private decryptRecord(encrypted: Uint8Array): Uint8Array {
    if (encrypted.length < NONCE_SIZE + 16) {
      throw new Error('Transit record too short');
    }
    const nonce = encrypted.subarray(0, NONCE_SIZE);
    const ciphertext = encrypted.subarray(NONCE_SIZE);
    const seq = decodeNonce(nonce);
    if (seq !== this.receiveNonce) {
      throw new Error(`Out-of-order transit record: got ${seq}, expected ${this.receiveNonce}`);
    }
    this.receiveNonce += 1n;
    return xsalsa20poly1305(this.receiveKey, nonce).decrypt(ciphertext);
  }

  sendRecord(record: Uint8Array): void {
    if (this.state !== 'records') {
      throw new Error('Transit connection is not ready');
    }
    const nonce = encodeNonce(this.sendNonce);
    this.sendNonce += 1n;
    const ciphertext = xsalsa20poly1305(this.sendKey, nonce).encrypt(record);
    const packet = new Uint8Array(4 + NONCE_SIZE + ciphertext.length);
    new DataView(packet.buffer).setUint32(0, NONCE_SIZE + ciphertext.length, false);
    packet.set(nonce, 4);
    packet.set(ciphertext, 4 + NONCE_SIZE);
    this.ws.send(packet);
  }

  receiveRecord(): Promise<Uint8Array> {
    if (this.recordQueue.length > 0) {
      return Promise.resolve(this.recordQueue.shift()!);
    }
    if (this.closedError) {
      return Promise.reject(this.closedError);
    }
    return new Promise<Uint8Array>((resolve, reject) => {
      this.recordWaiters.push({ resolve, reject });
    });
  }

  async sendBytes(
    bytes: Uint8Array,
    onProgress?: (sent: number, total: number) => void,
  ): Promise<string> {
    const hasher = sha256.create();
    const total = bytes.length;
    let offset = 0;
    while (offset < total) {
      const end = Math.min(offset + CHUNK_SIZE, total);
      const chunk = bytes.subarray(offset, end);
      hasher.update(chunk);
      this.sendRecord(chunk);
      offset = end;
      onProgress?.(offset, total);
      // Avoid saturating the browser WebSocket send buffer on large files.
      if (this.ws.bufferedAmount > 1024 * 1024) {
        await new Promise((r) => setTimeout(r, 15));
      }
    }
    const expectedHash = bytesToHex(hasher.digest());
    const ackRaw = await this.receiveRecord();
    let ack: { ack?: string; sha256?: string };
    try {
      ack = JSON.parse(bytesToUtf8(ackRaw)) as { ack?: string; sha256?: string };
    } catch {
      throw new Error('Invalid file ack from peer');
    }
    if (ack.ack !== 'ok') {
      throw new Error(`File transfer rejected by peer: ${bytesToUtf8(ackRaw)}`);
    }
    if (ack.sha256 && ack.sha256 !== expectedHash) {
      throw new Error('File SHA-256 mismatch reported by peer');
    }
    return expectedHash;
  }

  async receiveBytes(
    expectedSize: number,
    onProgress?: (received: number, total: number) => void,
  ): Promise<{ bytes: Uint8Array; sha256Hex: string }> {
    const out = new Uint8Array(expectedSize);
    const hasher = sha256.create();
    let received = 0;
    while (received < expectedSize) {
      const chunk = await this.receiveRecord();
      if (received + chunk.length > expectedSize) {
        throw new Error('Received more data than advertised file size');
      }
      out.set(chunk, received);
      hasher.update(chunk);
      received += chunk.length;
      onProgress?.(received, expectedSize);
    }
    const sha256Hex = bytesToHex(hasher.digest());
    this.sendRecord(utf8ToBytes(JSON.stringify({ ack: 'ok', sha256: sha256Hex })));
    return { bytes: out, sha256Hex };
  }

  close(): void {
    if (this.state === 'closed') return;
    this.state = 'closed';
    try {
      this.ws.close(1000);
    } catch {
      // Ignore
    }
  }
}
