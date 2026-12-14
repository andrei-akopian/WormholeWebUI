import {
  DEFAULT_APP_ID,
  DEFAULT_MAILBOX_URL,
  DEFAULT_TRANSIT_RELAY_URL,
} from './wormhole/client.ts';

export interface RelayConfig {
  mailboxUrl: string;
  transitRelayUrl: string;
  appId: string;
  words: number;
}

const STORAGE_KEY = 'wormhole-web-ui:config:v1';

function parseWordCount(raw: string | undefined | null, fallback: number): number {
  if (!raw) return fallback;
  const n = Number.parseInt(raw, 10);
  if (!Number.isFinite(n) || n < 2 || n > 8) return fallback;
  return n;
}

/**
 * Host defaults, configurable at build time via Vite env vars (see .env.example).
 */
export const HOST_DEFAULTS: RelayConfig = {
  mailboxUrl: import.meta.env.VITE_MAILBOX_URL?.trim() || DEFAULT_MAILBOX_URL,
  transitRelayUrl: import.meta.env.VITE_TRANSIT_RELAY_URL?.trim() || DEFAULT_TRANSIT_RELAY_URL,
  appId: import.meta.env.VITE_APP_ID?.trim() || DEFAULT_APP_ID,
  words: parseWordCount(import.meta.env.VITE_WORD_COUNT, 2),
};

export function loadConfig(): RelayConfig {
  let stored: Partial<RelayConfig> = {};
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    if (raw) {
      stored = JSON.parse(raw) as Partial<RelayConfig>;
    }
  } catch {
    // Ignore storage errors (private mode, disabled storage, etc.)
  }

  const params = new URLSearchParams(window.location.search);
  const qMailbox = params.get('mailbox')?.trim();
  const qTransit = params.get('transit')?.trim();
  const qAppId = params.get('appid')?.trim();
  const qWords = params.get('words')?.trim();

  return {
    mailboxUrl: qMailbox || stored.mailboxUrl?.trim() || HOST_DEFAULTS.mailboxUrl,
    transitRelayUrl: qTransit || stored.transitRelayUrl?.trim() || HOST_DEFAULTS.transitRelayUrl,
    appId: qAppId || stored.appId?.trim() || HOST_DEFAULTS.appId,
    words: qWords
      ? parseWordCount(qWords, HOST_DEFAULTS.words)
      : typeof stored.words === 'number' && stored.words >= 2 && stored.words <= 8
        ? stored.words
        : HOST_DEFAULTS.words,
  };
}

export function saveConfig(config: RelayConfig): void {
  try {
    localStorage.setItem(STORAGE_KEY, JSON.stringify(config));
  } catch {
    // Ignore storage errors
  }
}

export function resetConfig(): RelayConfig {
  try {
    localStorage.removeItem(STORAGE_KEY);
  } catch {
    // Ignore storage errors
  }
  return { ...HOST_DEFAULTS };
}
