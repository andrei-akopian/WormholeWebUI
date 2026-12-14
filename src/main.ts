import './style.css';
import {
  HOST_DEFAULTS,
  type RelayConfig,
  loadConfig,
  resetConfig,
  saveConfig,
} from './config.ts';
import {
  type ActiveWormhole,
  type ReceiveResult,
  receiveMessage,
  sendFile,
} from './wormhole/client.ts';
import { validateFileSize } from './wormhole/transit.ts';

function $<T extends HTMLElement>(id: string): T {
  const el = document.getElementById(id);
  if (!el) throw new Error(`Missing element #${id}`);
  return el as T;
}

const dropZone = $<HTMLDivElement>('drop-zone');
const fileInput = $<HTMLInputElement>('file-input');
const selectedFileRow = $<HTMLDivElement>('selected-file-row');
const selectedFileInfo = $<HTMLSpanElement>('selected-file-info');
const clearFileBtn = $<HTMLButtonElement>('clear-file-btn');

const sendActions = $<HTMLDivElement>('send-actions');
const sendBtn = $<HTMLButtonElement>('send-btn');
const sendCancelBtn = $<HTMLButtonElement>('send-cancel-btn');
const sendCodeRow = $<HTMLDivElement>('send-code-row');
const sendCodeEl = $<HTMLElement>('send-code');
const sendCopyBtn = $<HTMLButtonElement>('send-copy-btn');
const sendStatus = $<HTMLParagraphElement>('send-status');

const receiveCodeInput = $<HTMLInputElement>('receive-code');
const receiveActions = $<HTMLDivElement>('receive-actions');
const receiveBtn = $<HTMLButtonElement>('receive-btn');
const receiveCancelBtn = $<HTMLButtonElement>('receive-cancel-btn');
const receiveResultBox = $<HTMLDivElement>('receive-result-box');
const receiveOutput = $<HTMLTextAreaElement>('receive-output');
const receiveCopyBtn = $<HTMLButtonElement>('receive-copy-btn');
const receiveFileBox = $<HTMLDivElement>('receive-file-box');
const receiveFileInfo = $<HTMLSpanElement>('receive-file-info');
const receiveDownloadLink = $<HTMLAnchorElement>('receive-download-link');
const receiveStatus = $<HTMLParagraphElement>('receive-status');

const mailboxUrlInput = $<HTMLInputElement>('mailbox-url');
const transitUrlInput = $<HTMLInputElement>('transit-url');
const appIdInput = $<HTMLInputElement>('app-id');
const wordCountInput = $<HTMLInputElement>('word-count');
const resetSettingsBtn = $<HTMLButtonElement>('reset-settings-btn');

function applyConfigToInputs(cfg: RelayConfig): void {
  mailboxUrlInput.value = cfg.mailboxUrl;
  transitUrlInput.value = cfg.transitRelayUrl;
  appIdInput.value = cfg.appId;
  wordCountInput.value = String(cfg.words);
}

function readConfigFromInputs(): RelayConfig {
  const parsedWords = Number.parseInt(wordCountInput.value, 10);
  const words =
    Number.isFinite(parsedWords) && parsedWords >= 2 && parsedWords <= 8
      ? parsedWords
      : HOST_DEFAULTS.words;

  return {
    mailboxUrl: mailboxUrlInput.value.trim() || HOST_DEFAULTS.mailboxUrl,
    transitRelayUrl: transitUrlInput.value.trim() || HOST_DEFAULTS.transitRelayUrl,
    appId: appIdInput.value.trim() || HOST_DEFAULTS.appId,
    words,
  };
}

applyConfigToInputs(loadConfig());

for (const input of [mailboxUrlInput, transitUrlInput, appIdInput, wordCountInput]) {
  input.addEventListener('change', () => {
    const cfg = readConfigFromInputs();
    applyConfigToInputs(cfg);
    saveConfig(cfg);
  });
}

resetSettingsBtn.addEventListener('click', () => {
  applyConfigToInputs(resetConfig());
});

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

function setStatus(el: HTMLParagraphElement, text: string, isError = false): void {
  el.textContent = text;
  el.classList.toggle('error', isError);
}

// --- Send flow ---

let selectedFile: File | null = null;
let sending = false;
let activeSend: ActiveWormhole<{ verifierHex: string; sha256Hex: string }> | null = null;

function updateSendUI(): void {
  dropZone.classList.toggle('disabled', sending);
  clearFileBtn.disabled = sending;

  if (selectedFile) {
    selectedFileInfo.textContent = `${selectedFile.name} (${formatBytes(selectedFile.size)})`;
    selectedFileRow.hidden = false;
  } else {
    selectedFileInfo.textContent = '';
    selectedFileRow.hidden = true;
  }

  if (sending) {
    sendActions.hidden = false;
    sendBtn.hidden = true;
    sendCancelBtn.hidden = false;
  } else if (selectedFile) {
    sendActions.hidden = false;
    sendBtn.hidden = false;
    sendCancelBtn.hidden = true;
  } else {
    sendActions.hidden = true;
    sendBtn.hidden = true;
    sendCancelBtn.hidden = true;
  }
}

function setSelectedFile(file: File | null): void {
  selectedFile = file;
  if (!file) {
    fileInput.value = '';
    sendCodeRow.hidden = true;
    sendCodeEl.textContent = '';
  }
  setStatus(sendStatus, '');
  updateSendUI();
}

dropZone.addEventListener('click', () => {
  if (!sending) fileInput.click();
});

dropZone.addEventListener('keydown', (ev) => {
  if (!sending && (ev.key === 'Enter' || ev.key === ' ')) {
    ev.preventDefault();
    fileInput.click();
  }
});

fileInput.addEventListener('change', () => {
  const file = fileInput.files?.[0] ?? null;
  if (file) setSelectedFile(file);
});

dropZone.addEventListener('dragover', (ev) => {
  ev.preventDefault();
  if (!sending) dropZone.classList.add('drag-over');
});

dropZone.addEventListener('dragleave', () => {
  dropZone.classList.remove('drag-over');
});

dropZone.addEventListener('drop', (ev) => {
  ev.preventDefault();
  dropZone.classList.remove('drag-over');
  if (sending) return;
  const file = ev.dataTransfer?.files?.[0] ?? null;
  if (file) setSelectedFile(file);
});

clearFileBtn.addEventListener('click', () => {
  if (!sending) setSelectedFile(null);
});

sendBtn.addEventListener('click', async () => {
  if (!selectedFile || sending) return;
  const fileToSend = selectedFile;
  try {
    validateFileSize(fileToSend.size);
  } catch (err) {
    setStatus(sendStatus, err instanceof Error ? err.message : 'Invalid file size.', true);
    return;
  }

  sending = true;
  sendCodeRow.hidden = true;
  sendCodeEl.textContent = '';
  setStatus(sendStatus, 'Reading file...');
  updateSendUI();

  let bytes: Uint8Array;
  try {
    bytes = new Uint8Array(await fileToSend.arrayBuffer());
  } catch (err) {
    sending = false;
    setStatus(sendStatus, err instanceof Error ? err.message : 'Failed to read file.', true);
    updateSendUI();
    return;
  }

  const { mailboxUrl, transitRelayUrl, appId, words } = readConfigFromInputs();
  activeSend = sendFile(
    { name: fileToSend.name, bytes },
    {
      mailboxUrl,
      transitRelayUrl,
      appId,
      words,
      onCode: (code) => {
        sendCodeEl.textContent = code;
        sendCodeRow.hidden = false;
      },
      onStatus: (status) => {
        setStatus(sendStatus, status);
      },
      onProgress: (sent, total) => {
        const pct = total === 0 ? 100 : Math.floor((sent / total) * 100);
        setStatus(sendStatus, `Sending ${fileToSend.name}: ${pct}% (${formatBytes(sent)} / ${formatBytes(total)})`);
      },
    },
  );

  try {
    await activeSend.promise;
    setStatus(sendStatus, 'Sent.');
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    setStatus(sendStatus, msg, msg !== 'Cancelled');
  } finally {
    activeSend = null;
    sending = false;
    updateSendUI();
  }
});

sendCancelBtn.addEventListener('click', () => {
  activeSend?.cancel();
});

sendCopyBtn.addEventListener('click', async () => {
  if (!sendCodeEl.textContent) return;
  await navigator.clipboard.writeText(sendCodeEl.textContent);
  sendCopyBtn.textContent = 'Copied';
  setTimeout(() => {
    sendCopyBtn.textContent = 'Copy';
  }, 1500);
});

// --- Receive flow ---

let receiving = false;
let activeReceive: ActiveWormhole<ReceiveResult> | null = null;
let lastDownloadUrl: string | null = null;

function updateReceiveUI(): void {
  const hasCode = receiveCodeInput.value.trim().length > 0;
  receiveCodeInput.disabled = receiving;

  if (receiving) {
    receiveActions.hidden = false;
    receiveBtn.hidden = true;
    receiveCancelBtn.hidden = false;
  } else if (hasCode) {
    receiveActions.hidden = false;
    receiveBtn.hidden = false;
    receiveCancelBtn.hidden = true;
  } else {
    receiveActions.hidden = true;
    receiveBtn.hidden = true;
    receiveCancelBtn.hidden = true;
  }
}

async function startReceive(): Promise<void> {
  const code = receiveCodeInput.value.trim();
  if (!code || receiving) return;

  if (lastDownloadUrl) {
    URL.revokeObjectURL(lastDownloadUrl);
    lastDownloadUrl = null;
  }

  receiving = true;
  receiveResultBox.hidden = true;
  receiveFileBox.hidden = true;
  receiveOutput.value = '';
  setStatus(receiveStatus, 'Connecting...');
  updateReceiveUI();

  const { mailboxUrl, transitRelayUrl, appId } = readConfigFromInputs();
  activeReceive = receiveMessage(code, {
    mailboxUrl,
    transitRelayUrl,
    appId,
    onStatus: (status) => {
      setStatus(receiveStatus, status);
    },
    onProgress: (received, total) => {
      const pct = total === 0 ? 100 : Math.floor((received / total) * 100);
      setStatus(receiveStatus, `Receiving: ${pct}% (${formatBytes(received)} / ${formatBytes(total)})`);
    },
  });

  try {
    const result = await activeReceive.promise;
    if (result.kind === 'text') {
      receiveOutput.value = result.text;
      receiveResultBox.hidden = false;
      setStatus(receiveStatus, 'Received.');
    } else {
      const blob = new Blob([result.bytes.slice()]);
      lastDownloadUrl = URL.createObjectURL(blob);
      receiveFileInfo.textContent = `${result.filename} (${formatBytes(result.filesize)})`;
      receiveDownloadLink.href = lastDownloadUrl;
      receiveDownloadLink.download = result.filename;
      receiveFileBox.hidden = false;
      setStatus(receiveStatus, 'Received.');
    }
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    setStatus(receiveStatus, msg, msg !== 'Cancelled');
  } finally {
    activeReceive = null;
    receiving = false;
    updateReceiveUI();
  }
}

receiveCodeInput.addEventListener('input', () => {
  updateReceiveUI();
});

receiveBtn.addEventListener('click', () => {
  void startReceive();
});

receiveCodeInput.addEventListener('keydown', (ev) => {
  if (ev.key !== 'Enter' || ev.isComposing) return;
  ev.preventDefault();
  void startReceive();
});

receiveCancelBtn.addEventListener('click', () => {
  activeReceive?.cancel();
});

receiveCopyBtn.addEventListener('click', async () => {
  if (!receiveOutput.value) return;
  await navigator.clipboard.writeText(receiveOutput.value);
  receiveCopyBtn.textContent = 'Copied';
  setTimeout(() => {
    receiveCopyBtn.textContent = 'Copy';
  }, 1500);
});

updateSendUI();
updateReceiveUI();
receiveCodeInput.focus();
