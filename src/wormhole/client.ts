import {
  SPAKE2Symmetric,
  bytesToHex,
  bytesToUtf8,
  computeVerifier,
  decryptData,
  derivePhaseKey,
  encryptData,
  hexToBytes,
  randomBytes,
  utf8ToBytes,
} from './crypto.ts';
import {
  DEFAULT_TRANSIT_RELAY_URL,
  TransitConnection,
  buildRelayHints,
  deriveTransitKey,
  validateFileSize,
} from './transit.ts';
import { EVEN_WORDS, ODD_WORDS } from './wordlist.ts';

export const DEFAULT_MAILBOX_URL = 'wss://relay.magic-wormhole.io/v1';
export const DEFAULT_APP_ID = 'lothar.com/wormhole/text-or-file-xfer';
export { DEFAULT_TRANSIT_RELAY_URL };

export interface WormholeOptions {
  mailboxUrl?: string;
  transitRelayUrl?: string;
  appId?: string;
  onStatus?: (status: string) => void;
  onVerifier?: (verifierHex: string) => void;
  onProgress?: (transferred: number, total: number) => void;
}

export interface SendTextOptions extends WormholeOptions {
  onCode?: (code: string) => void;
  words?: number;
}

export interface SendFileInput {
  name: string;
  bytes: Uint8Array;
}

export type ReceiveResult =
  | {
      kind: 'text';
      text: string;
      verifierHex: string;
    }
  | {
      kind: 'file';
      filename: string;
      filesize: number;
      bytes: Uint8Array;
      sha256Hex: string;
      verifierHex: string;
    };

interface MailboxMessage {
  type: string;
  id?: string;
  error?: string;
  nameplate?: string;
  mailbox?: string;
  side?: string;
  phase?: string;
  body?: string;
  welcome?: { motd?: string; error?: string };
}

interface StashedPhaseMessage {
  side: string;
  phase: string;
  body: Uint8Array;
}

function generateWords(count: number): string[] {
  const bytes = randomBytes(count);
  const words: string[] = [];
  for (let i = 0; i < count; i++) {
    const list = i % 2 === 0 ? EVEN_WORDS : ODD_WORDS;
    words.push(list[bytes[i]]);
  }
  return words;
}

export function normalizeCode(raw: string): string {
  return raw.trim().toLowerCase().replace(/\s+/g, '-');
}

export function parseNameplate(code: string): string {
  const normalized = normalizeCode(code);
  const dashIdx = normalized.indexOf('-');
  if (dashIdx <= 0 || dashIdx === normalized.length - 1) {
    throw new Error('Invalid wormhole code format (expected e.g. 7-crossword-eclipse)');
  }
  const nameplate = normalized.slice(0, dashIdx);
  if (!/^\d+$/.test(nameplate)) {
    throw new Error('Invalid nameplate in code (must start with a number)');
  }
  return nameplate;
}

class MailboxSession {
  private ws: WebSocket;
  private readonly side: string;
  private readonly appId: string;
  private msgCounter = 0;
  private nameplate: string | null = null;
  private mailbox: string | null = null;
  private closed = false;
  private onMessageCb: ((msg: MailboxMessage) => void) | null = null;
  private onErrorCb: ((err: Error) => void) | null = null;
  private onCloseCb: (() => void) | null = null;
  private pendingAcks = new Map<string, () => void>();
  private welcomeResolve!: () => void;
  private welcomeReject!: (err: Error) => void;
  readonly ready: Promise<void>;

  constructor(url: string, appId: string) {
    this.appId = appId;
    this.side = bytesToHex(randomBytes(5));
    this.ready = new Promise<void>((resolve, reject) => {
      this.welcomeResolve = resolve;
      this.welcomeReject = reject;
    });

    this.ws = new WebSocket(url);

    this.ws.addEventListener('open', () => {
      this.sendRaw({ type: 'bind', appid: this.appId, side: this.side });
    });

    this.ws.addEventListener('message', (ev) => {
      let msg: MailboxMessage;
      try {
        msg = JSON.parse(String(ev.data)) as MailboxMessage;
      } catch {
        return;
      }
      this.handleRaw(msg);
    });

    this.ws.addEventListener('error', () => {
      const err = new Error(`WebSocket connection failed (${url})`);
      this.welcomeReject(err);
      this.onErrorCb?.(err);
    });

    this.ws.addEventListener('close', () => {
      if (!this.closed) {
        this.closed = true;
        this.welcomeReject(new Error('WebSocket closed before handshake completed'));
        this.onCloseCb?.();
      }
    });
  }

  getSide(): string {
    return this.side;
  }

  setHandlers(
    onMessage: (msg: MailboxMessage) => void,
    onError: (err: Error) => void,
    onClose: () => void,
  ): void {
    this.onMessageCb = onMessage;
    this.onErrorCb = onError;
    this.onCloseCb = onClose;
  }

  private handleRaw(msg: MailboxMessage): void {
    if (msg.type === 'welcome') {
      if (msg.welcome?.error) {
        this.welcomeReject(new Error(msg.welcome.error));
      } else {
        this.welcomeResolve();
      }
      return;
    }

    if (msg.type === 'ack') {
      if (msg.id) {
        const resolver = this.pendingAcks.get(msg.id);
        if (resolver) {
          this.pendingAcks.delete(msg.id);
          resolver();
        }
      }
      return;
    }

    if (msg.type === 'error') {
      this.onErrorCb?.(new Error(msg.error || 'Mailbox server error'));
      return;
    }

    if (msg.type === 'allocated' && msg.nameplate) {
      this.nameplate = msg.nameplate;
    } else if (msg.type === 'claimed' && msg.mailbox) {
      this.mailbox = msg.mailbox;
    }

    this.onMessageCb?.(msg);
  }

  private sendRaw(payload: Record<string, unknown>): string {
    const id = `m${++this.msgCounter}`;
    this.ws.send(JSON.stringify({ ...payload, id }));
    return id;
  }

  sendCommand(payload: Record<string, unknown>): void {
    if (this.ws.readyState === WebSocket.OPEN) {
      this.sendRaw(payload);
    }
  }

  sendAndWaitAck(payload: Record<string, unknown>): Promise<void> {
    return new Promise((resolve) => {
      if (this.ws.readyState !== WebSocket.OPEN) {
        resolve();
        return;
      }
      const id = this.sendRaw(payload);
      this.pendingAcks.set(id, resolve);
    });
  }

  addMessage(phase: string, body: Uint8Array): void {
    this.sendCommand({
      type: 'add',
      phase,
      body: bytesToHex(body),
    });
  }

  setNameplate(nameplate: string): void {
    this.nameplate = nameplate;
  }

  releaseNameplate(): void {
    if (this.nameplate) {
      this.sendCommand({ type: 'release', nameplate: this.nameplate });
      this.nameplate = null;
    }
  }

  close(mood: 'happy' | 'lonely' | 'errory' | 'scary' = 'lonely'): void {
    if (this.closed) return;
    this.closed = true;
    try {
      if (this.ws.readyState === WebSocket.OPEN) {
        if (this.nameplate) {
          this.sendRaw({ type: 'release', nameplate: this.nameplate });
          this.nameplate = null;
        }
        if (this.mailbox) {
          this.sendRaw({ type: 'close', mailbox: this.mailbox, mood });
          this.mailbox = null;
        }
      }
      this.ws.close(1000);
    } catch {
      // Ignore close errors
    }
  }
}

export interface ActiveWormhole<T> {
  promise: Promise<T>;
  cancel: () => void;
}

export function sendText(text: string, options: SendTextOptions = {}): ActiveWormhole<{ verifierHex: string }> {
  const mailboxUrl = options.mailboxUrl || DEFAULT_MAILBOX_URL;
  const appId = options.appId || DEFAULT_APP_ID;
  const wordCount = options.words ?? 2;

  let session: MailboxSession | null = null;
  let settled = false;
  let rejectFn!: (err: Error) => void;

  const promise = new Promise<{ verifierHex: string }>((resolve, reject) => {
    rejectFn = reject;
    const finish = (err?: Error, result?: { verifierHex: string }) => {
      if (settled) return;
      settled = true;
      if (err) {
        session?.close(err.message.includes('code') ? 'scary' : 'errory');
        reject(err);
      } else if (result) {
        session?.close('happy');
        resolve(result);
      }
    };

    try {
      options.onStatus?.('Connecting to mailbox...');
      session = new MailboxSession(mailboxUrl, appId);
    } catch (err) {
      finish(err instanceof Error ? err : new Error(String(err)));
      return;
    }

    let code = '';
    let pake: SPAKE2Symmetric | null = null;
    let sharedKey: Uint8Array | null = null;
    let verifierHex = '';
    let peerPakeReceived = false;
    let peerVerified = false;
    const stashed: StashedPhaseMessage[] = [];
    const seenMessages = new Set<string>();

    const handleDecrypted = (phase: string, plaintext: Uint8Array) => {
      let data: Record<string, unknown>;
      try {
        data = JSON.parse(bytesToUtf8(plaintext)) as Record<string, unknown>;
      } catch {
        finish(new Error('Received invalid JSON payload from peer'));
        return;
      }

      if (phase === 'version') {
        peerVerified = true;
        options.onStatus?.('Peer connected. Waiting for acknowledgment...');
        return;
      }

      if (phase === '0') {
        const answer = data.answer as Record<string, unknown> | undefined;
        if (answer?.message_ack === 'ok') {
          options.onStatus?.('Message received by peer.');
          finish(undefined, { verifierHex });
          return;
        }
        if (typeof data.error === 'string') {
          finish(new Error(`Peer error: ${data.error}`));
          return;
        }
        finish(new Error('Unexpected response from peer'));
      }
    };

    const processPhaseMessage = (side: string, phase: string, body: Uint8Array) => {
      if (!sharedKey) {
        stashed.push({ side, phase, body });
        return;
      }
      const phaseKey = derivePhaseKey(sharedKey, side, phase);
      let plaintext: Uint8Array;
      try {
        plaintext = decryptData(phaseKey, body);
      } catch {
        finish(new Error('Decryption failed: wrong wormhole code'));
        return;
      }
      handleDecrypted(phase, plaintext);
    };

    session.setHandlers(
      (msg) => {
        if (settled) return;

        if (msg.type === 'allocated' && msg.nameplate) {
          const words = generateWords(wordCount);
          code = `${msg.nameplate}-${words.join('-')}`;
          options.onCode?.(code);
          options.onStatus?.('Waiting for receiver...');
          session!.sendCommand({ type: 'claim', nameplate: msg.nameplate });
          return;
        }

        if (msg.type === 'claimed' && msg.mailbox) {
          session!.sendCommand({ type: 'open', mailbox: msg.mailbox });
          pake = new SPAKE2Symmetric(utf8ToBytes(code), utf8ToBytes(appId));
          const msg1 = pake.start();
          const pakeBody = utf8ToBytes(JSON.stringify({ pake_v1: bytesToHex(msg1) }));
          session!.addMessage('pake', pakeBody);
          return;
        }

        if (msg.type === 'message' && msg.side && msg.phase && msg.body) {
          if (msg.side === session!.getSide()) return;
          const dedupKey = `${msg.side}:${msg.phase}:${msg.body}`;
          if (seenMessages.has(dedupKey)) return;
          seenMessages.add(dedupKey);

          let rawBody: Uint8Array;
          try {
            rawBody = hexToBytes(msg.body);
          } catch {
            finish(new Error('Received malformed hex message'));
            return;
          }

          if (msg.phase === 'pake') {
            if (peerPakeReceived || !pake) return;
            peerPakeReceived = true;
            session!.releaseNameplate();

            let parsed: { pake_v1?: string };
            try {
              parsed = JSON.parse(bytesToUtf8(rawBody)) as { pake_v1?: string };
            } catch {
              finish(new Error('Invalid PAKE message from peer'));
              return;
            }
            if (!parsed.pake_v1) {
              finish(new Error('Missing pake_v1 in peer message'));
              return;
            }

            try {
              sharedKey = pake.finish(hexToBytes(parsed.pake_v1));
            } catch (err) {
              finish(err instanceof Error ? err : new Error('PAKE handshake failed'));
              return;
            }

            verifierHex = bytesToHex(computeVerifier(sharedKey));
            options.onVerifier?.(verifierHex);
            options.onStatus?.('Key established. Sending message...');

            // Send version message
            const verKey = derivePhaseKey(sharedKey, session!.getSide(), 'version');
            session!.addMessage('version', encryptData(verKey, utf8ToBytes(JSON.stringify({}))));

            // Send text offer on phase "0"
            const msgKey = derivePhaseKey(sharedKey, session!.getSide(), '0');
            const offer = JSON.stringify({ offer: { message: text } });
            session!.addMessage('0', encryptData(msgKey, utf8ToBytes(offer)));

            // Flush any stashed messages
            while (stashed.length > 0 && !settled) {
              const item = stashed.shift()!;
              processPhaseMessage(item.side, item.phase, item.body);
            }
            return;
          }

          processPhaseMessage(msg.side, msg.phase, rawBody);
        }
      },
      (err) => {
        if (!settled) {
          finish(err);
        }
      },
      () => {
        if (!settled) {
          finish(new Error(peerVerified ? 'Connection closed before acknowledgment' : 'Connection closed'));
        }
      },
    );

    session.ready
      .then(() => {
        if (settled) return;
        options.onStatus?.('Allocating code...');
        session!.sendCommand({ type: 'allocate' });
      })
      .catch((err) => {
        finish(err instanceof Error ? err : new Error(String(err)));
      });
  });

  return {
    promise,
    cancel: () => {
      if (settled) return;
      settled = true;
      session?.close('lonely');
      rejectFn(new Error('Cancelled'));
    },
  };
}

export function sendFile(
  file: SendFileInput,
  options: SendTextOptions = {},
): ActiveWormhole<{ verifierHex: string; sha256Hex: string }> {
  const mailboxUrl = options.mailboxUrl || DEFAULT_MAILBOX_URL;
  const transitRelayUrl = options.transitRelayUrl || DEFAULT_TRANSIT_RELAY_URL;
  const appId = options.appId || DEFAULT_APP_ID;
  const wordCount = options.words ?? 2;

  let session: MailboxSession | null = null;
  let transit: TransitConnection | null = null;
  let settled = false;
  let rejectFn!: (err: Error) => void;

  const promise = new Promise<{ verifierHex: string; sha256Hex: string }>((resolve, reject) => {
    rejectFn = reject;
    const finish = (err?: Error, result?: { verifierHex: string; sha256Hex: string }) => {
      if (settled) return;
      settled = true;
      transit?.close();
      if (err) {
        session?.close(err.message.includes('code') ? 'scary' : 'errory');
        reject(err);
      } else if (result) {
        session?.close('happy');
        resolve(result);
      }
    };

    try {
      validateFileSize(file.bytes.length);
    } catch (err) {
      finish(err instanceof Error ? err : new Error(String(err)));
      return;
    }

    try {
      options.onStatus?.('Connecting to mailbox...');
      session = new MailboxSession(mailboxUrl, appId);
    } catch (err) {
      finish(err instanceof Error ? err : new Error(String(err)));
      return;
    }

    let code = '';
    let pake: SPAKE2Symmetric | null = null;
    let sharedKey: Uint8Array | null = null;
    let verifierHex = '';
    let peerPakeReceived = false;
    let peerVerified = false;
    let transitStarted = false;
    let peerFileAcked = false;
    const stashed: StashedPhaseMessage[] = [];
    const seenMessages = new Set<string>();

    const startTransitSend = () => {
      if (transitStarted || !sharedKey || !peerFileAcked || settled) return;
      transitStarted = true;
      options.onStatus?.('Connecting to transit relay...');
      const transitKey = deriveTransitKey(sharedKey);
      const conn = new TransitConnection(transitRelayUrl, transitKey, true);
      transit = conn;
      void (async () => {
        try {
          await conn.ready;
          if (settled) return;
          options.onStatus?.(`Sending ${file.name}...`);
          const sha256Hex = await conn.sendBytes(file.bytes, options.onProgress);
          options.onStatus?.('File sent.');
          finish(undefined, { verifierHex, sha256Hex });
        } catch (err) {
          finish(err instanceof Error ? err : new Error(String(err)));
        }
      })();
    };

    const handleDecrypted = (phase: string, plaintext: Uint8Array) => {
      let data: Record<string, unknown>;
      try {
        data = JSON.parse(bytesToUtf8(plaintext)) as Record<string, unknown>;
      } catch {
        finish(new Error('Received invalid JSON payload from peer'));
        return;
      }

      if (phase === 'version') {
        peerVerified = true;
        options.onStatus?.('Peer connected. Waiting for acceptance...');
        return;
      }

      if (data.transit) {
        return;
      }

      const answer = data.answer as Record<string, unknown> | undefined;
      if (answer?.file_ack === 'ok') {
        peerFileAcked = true;
        startTransitSend();
        return;
      }
      if (typeof data.error === 'string') {
        finish(new Error(`Peer error: ${data.error}`));
        return;
      }
      if (answer) {
        finish(new Error('File transfer rejected by peer'));
      }
    };

    const processPhaseMessage = (side: string, phase: string, body: Uint8Array) => {
      if (!sharedKey) {
        stashed.push({ side, phase, body });
        return;
      }
      const phaseKey = derivePhaseKey(sharedKey, side, phase);
      let plaintext: Uint8Array;
      try {
        plaintext = decryptData(phaseKey, body);
      } catch {
        finish(new Error('Decryption failed: wrong wormhole code'));
        return;
      }
      handleDecrypted(phase, plaintext);
    };

    session.setHandlers(
      (msg) => {
        if (settled) return;

        if (msg.type === 'allocated' && msg.nameplate) {
          const words = generateWords(wordCount);
          code = `${msg.nameplate}-${words.join('-')}`;
          options.onCode?.(code);
          options.onStatus?.('Waiting for receiver...');
          session!.sendCommand({ type: 'claim', nameplate: msg.nameplate });
          return;
        }

        if (msg.type === 'claimed' && msg.mailbox) {
          session!.sendCommand({ type: 'open', mailbox: msg.mailbox });
          pake = new SPAKE2Symmetric(utf8ToBytes(code), utf8ToBytes(appId));
          const msg1 = pake.start();
          const pakeBody = utf8ToBytes(JSON.stringify({ pake_v1: bytesToHex(msg1) }));
          session!.addMessage('pake', pakeBody);
          return;
        }

        if (msg.type === 'message' && msg.side && msg.phase && msg.body) {
          if (msg.side === session!.getSide()) return;
          const dedupKey = `${msg.side}:${msg.phase}:${msg.body}`;
          if (seenMessages.has(dedupKey)) return;
          seenMessages.add(dedupKey);

          let rawBody: Uint8Array;
          try {
            rawBody = hexToBytes(msg.body);
          } catch {
            finish(new Error('Received malformed hex message'));
            return;
          }

          if (msg.phase === 'pake') {
            if (peerPakeReceived || !pake) return;
            peerPakeReceived = true;
            session!.releaseNameplate();

            let parsed: { pake_v1?: string };
            try {
              parsed = JSON.parse(bytesToUtf8(rawBody)) as { pake_v1?: string };
            } catch {
              finish(new Error('Invalid PAKE message from peer'));
              return;
            }
            if (!parsed.pake_v1) {
              finish(new Error('Missing pake_v1 in peer message'));
              return;
            }

            try {
              sharedKey = pake.finish(hexToBytes(parsed.pake_v1));
            } catch (err) {
              finish(err instanceof Error ? err : new Error('PAKE handshake failed'));
              return;
            }

            verifierHex = bytesToHex(computeVerifier(sharedKey));
            options.onVerifier?.(verifierHex);
            options.onStatus?.('Key established. Sending file offer...');

            const verKey = derivePhaseKey(sharedKey, session!.getSide(), 'version');
            session!.addMessage('version', encryptData(verKey, utf8ToBytes(JSON.stringify({}))));

            // Phase 0: transit abilities & hints
            const transitMsg = JSON.stringify({
              transit: {
                'abilities-v1': [{ type: 'relay-v1' }],
                'hints-v1': buildRelayHints(transitRelayUrl),
              },
            });
            const p0Key = derivePhaseKey(sharedKey, session!.getSide(), '0');
            session!.addMessage('0', encryptData(p0Key, utf8ToBytes(transitMsg)));

            // Phase 1: file offer
            const offerMsg = JSON.stringify({
              offer: {
                file: {
                  filename: file.name,
                  filesize: file.bytes.length,
                },
              },
            });
            const p1Key = derivePhaseKey(sharedKey, session!.getSide(), '1');
            session!.addMessage('1', encryptData(p1Key, utf8ToBytes(offerMsg)));

            while (stashed.length > 0 && !settled) {
              const item = stashed.shift()!;
              processPhaseMessage(item.side, item.phase, item.body);
            }
            return;
          }

          processPhaseMessage(msg.side, msg.phase, rawBody);
        }
      },
      (err) => {
        if (!settled) {
          finish(err);
        }
      },
      () => {
        if (!settled) {
          finish(new Error(peerVerified ? 'Connection closed before transfer completed' : 'Connection closed'));
        }
      },
    );

    session.ready
      .then(() => {
        if (settled) return;
        options.onStatus?.('Allocating code...');
        session!.sendCommand({ type: 'allocate' });
      })
      .catch((err) => {
        finish(err instanceof Error ? err : new Error(String(err)));
      });
  });

  return {
    promise,
    cancel: () => {
      if (settled) return;
      settled = true;
      transit?.close();
      session?.close('lonely');
      rejectFn(new Error('Cancelled'));
    },
  };
}

export function receiveMessage(rawCode: string, options: WormholeOptions = {}): ActiveWormhole<ReceiveResult> {
  const mailboxUrl = options.mailboxUrl || DEFAULT_MAILBOX_URL;
  const transitRelayUrl = options.transitRelayUrl || DEFAULT_TRANSIT_RELAY_URL;
  const appId = options.appId || DEFAULT_APP_ID;

  let session: MailboxSession | null = null;
  let transit: TransitConnection | null = null;
  let settled = false;
  let rejectFn!: (err: Error) => void;

  const promise = new Promise<ReceiveResult>((resolve, reject) => {
    rejectFn = reject;
    let code: string;
    let nameplate: string;
    try {
      code = normalizeCode(rawCode);
      nameplate = parseNameplate(code);
    } catch (err) {
      settled = true;
      reject(err instanceof Error ? err : new Error(String(err)));
      return;
    }

    const finish = (err?: Error, result?: ReceiveResult) => {
      if (settled) return;
      settled = true;
      transit?.close();
      if (err) {
        session?.close(err.message.includes('code') ? 'scary' : 'errory');
        reject(err);
      } else if (result) {
        resolve(result);
      }
    };

    try {
      options.onStatus?.('Connecting to mailbox...');
      session = new MailboxSession(mailboxUrl, appId);
    } catch (err) {
      finish(err instanceof Error ? err : new Error(String(err)));
      return;
    }

    let pake: SPAKE2Symmetric | null = null;
    let sharedKey: Uint8Array | null = null;
    let verifierHex = '';
    let peerPakeReceived = false;
    let fileReceiveStarted = false;
    let nextSendPhase = 0;
    const stashed: StashedPhaseMessage[] = [];
    const seenMessages = new Set<string>();

    const sendEncrypted = (payload: Record<string, unknown>) => {
      const phase = String(nextSendPhase++);
      const key = derivePhaseKey(sharedKey!, session!.getSide(), phase);
      const body = encryptData(key, utf8ToBytes(JSON.stringify(payload)));
      return session!.sendAndWaitAck({
        type: 'add',
        phase,
        body: bytesToHex(body),
      });
    };

    const handleDecrypted = async (phase: string, plaintext: Uint8Array) => {
      let data: Record<string, unknown>;
      try {
        data = JSON.parse(bytesToUtf8(plaintext)) as Record<string, unknown>;
      } catch {
        finish(new Error('Received invalid JSON payload from peer'));
        return;
      }

      if (phase === 'version') {
        options.onStatus?.('Key verified. Waiting for offer...');
        return;
      }

      if (data.transit) {
        return;
      }

      const offer = data.offer as Record<string, unknown> | undefined;
      if (typeof offer?.message === 'string') {
        const text = offer.message;
        options.onStatus?.('Sending acknowledgment...');
        await sendEncrypted({ answer: { message_ack: 'ok' } });
        session!.close('happy');
        finish(undefined, { kind: 'text', text, verifierHex });
        return;
      }

      const fileOffer = offer?.file as { filename?: string; filesize?: number } | undefined;
      if (fileOffer && typeof fileOffer.filename === 'string' && typeof fileOffer.filesize === 'number') {
        if (fileReceiveStarted) return;
        try {
          validateFileSize(fileOffer.filesize);
        } catch (err) {
          finish(err instanceof Error ? err : new Error(String(err)));
          return;
        }
        fileReceiveStarted = true;
        const { filename, filesize } = fileOffer;
        options.onStatus?.(`Accepting ${filename} (${filesize} bytes)...`);
        await sendEncrypted({
          transit: {
            'abilities-v1': [{ type: 'relay-v1' }],
            'hints-v1': buildRelayHints(transitRelayUrl),
          },
        });
        await sendEncrypted({ answer: { file_ack: 'ok' } });

        const transitKey = deriveTransitKey(sharedKey!);
        const conn = new TransitConnection(transitRelayUrl, transitKey, false);
        transit = conn;
        try {
          options.onStatus?.('Connecting to transit relay...');
          await conn.ready;
          if (settled) return;
          options.onStatus?.(`Receiving ${filename}...`);
          const { bytes, sha256Hex } = await conn.receiveBytes(filesize, options.onProgress);
          session!.close('happy');
          finish(undefined, {
            kind: 'file',
            filename,
            filesize,
            bytes,
            sha256Hex,
            verifierHex,
          });
        } catch (err) {
          finish(err instanceof Error ? err : new Error(String(err)));
        }
        return;
      }

      if (offer?.directory) {
        finish(new Error('Directory offers are not supported in this client.'));
        return;
      }

      if (typeof data.error === 'string') {
        finish(new Error(`Peer error: ${data.error}`));
        return;
      }

      if (offer) {
        finish(new Error('Unsupported offer payload from peer'));
      }
    };

    const processPhaseMessage = (side: string, phase: string, body: Uint8Array) => {
      if (!sharedKey) {
        stashed.push({ side, phase, body });
        return;
      }
      const phaseKey = derivePhaseKey(sharedKey, side, phase);
      let plaintext: Uint8Array;
      try {
        plaintext = decryptData(phaseKey, body);
      } catch {
        finish(new Error('Decryption failed: wrong wormhole code'));
        return;
      }
      void handleDecrypted(phase, plaintext);
    };

    session.setHandlers(
      (msg) => {
        if (settled) return;

        if (msg.type === 'claimed' && msg.mailbox) {
          options.onStatus?.('Exchanging keys...');
          session!.sendCommand({ type: 'open', mailbox: msg.mailbox });
          pake = new SPAKE2Symmetric(utf8ToBytes(code), utf8ToBytes(appId));
          const msg1 = pake.start();
          const pakeBody = utf8ToBytes(JSON.stringify({ pake_v1: bytesToHex(msg1) }));
          session!.addMessage('pake', pakeBody);
          return;
        }

        if (msg.type === 'message' && msg.side && msg.phase && msg.body) {
          if (msg.side === session!.getSide()) return;
          const dedupKey = `${msg.side}:${msg.phase}:${msg.body}`;
          if (seenMessages.has(dedupKey)) return;
          seenMessages.add(dedupKey);

          let rawBody: Uint8Array;
          try {
            rawBody = hexToBytes(msg.body);
          } catch {
            finish(new Error('Received malformed hex message'));
            return;
          }

          if (msg.phase === 'pake') {
            if (peerPakeReceived || !pake) return;
            peerPakeReceived = true;
            session!.releaseNameplate();

            let parsed: { pake_v1?: string };
            try {
              parsed = JSON.parse(bytesToUtf8(rawBody)) as { pake_v1?: string };
            } catch {
              finish(new Error('Invalid PAKE message from peer'));
              return;
            }
            if (!parsed.pake_v1) {
              finish(new Error('Missing pake_v1 in peer message'));
              return;
            }

            try {
              sharedKey = pake.finish(hexToBytes(parsed.pake_v1));
            } catch (err) {
              finish(err instanceof Error ? err : new Error('PAKE handshake failed'));
              return;
            }

            verifierHex = bytesToHex(computeVerifier(sharedKey));
            options.onVerifier?.(verifierHex);

            const verKey = derivePhaseKey(sharedKey, session!.getSide(), 'version');
            session!.addMessage('version', encryptData(verKey, utf8ToBytes(JSON.stringify({}))));

            while (stashed.length > 0 && !settled) {
              const item = stashed.shift()!;
              processPhaseMessage(item.side, item.phase, item.body);
            }
            return;
          }

          processPhaseMessage(msg.side, msg.phase, rawBody);
        }
      },
      (err) => {
        if (!settled) {
          finish(err);
        }
      },
      () => {
        if (!settled) {
          finish(new Error('Connection closed'));
        }
      },
    );

    session.ready
      .then(() => {
        if (settled) return;
        options.onStatus?.(`Claiming nameplate ${nameplate}...`);
        session!.setNameplate(nameplate);
        session!.sendCommand({ type: 'claim', nameplate });
      })
      .catch((err) => {
        finish(err instanceof Error ? err : new Error(String(err)));
      });
  });

  return {
    promise,
    cancel: () => {
      if (settled) return;
      settled = true;
      transit?.close();
      session?.close('lonely');
      rejectFn(new Error('Cancelled'));
    },
  };
}
