import './style.css';
import {
  DEFAULT_APP_ID,
  DEFAULT_MAILBOX_URL,
  DEFAULT_TRANSIT_RELAY_URL,
  type ActiveWormhole,
  type ReceiveResult,
  receiveMessage,
  sendFile,
  sendText,
} from './wormhole/client.ts';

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

const sendInput = $<HTMLTextAreaElement>('send-input');
const sendBtn = $<HTMLButtonElement>('send-btn');
const sendCancelBtn = $<HTMLButtonElement>('send-cancel-btn');
const sendCodeRow = $<HTMLDivElement>('send-code-row');
const sendCodeEl = $<HTMLElement>('send-code');
const sendCopyBtn = $<HTMLButtonElement>('send-copy-btn');
const sendStatus = $<HTMLParagraphElement>('send-status');

const receiveCodeInput = $<HTMLInputElement>('receive-code');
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

mailboxUrlInput.value = DEFAULT_MAILBOX_URL;
transitUrlInput.value = DEFAULT_TRANSIT_RELAY_URL;
appIdInput.value = DEFAULT_APP_ID;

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

function getRelayConfig() {
  return {
    mailboxUrl: mailboxUrlInput.value.trim() || DEFAULT_MAILBOX_URL,
    transitRelayUrl: transitUrlInput.value.trim() || DEFAULT_TRANSIT_RELAY_URL,
    appId: appIdInput.value.trim() || DEFAULT_APP_ID,
  };
}

let selectedFile: File | null = null;
let sending = false;
let lastDownloadUrl: string | null = null;

function setSelectedFile(file: File | null): void {
  selectedFile = file;
  if (file) {
    selectedFileInfo.textContent = `${file.name} (${formatBytes(file.size)})`;
    selectedFileRow.hidden = false;
    sendInput.hidden = true;
    setStatus(sendStatus, '');
  } else {
    selectedFileInfo.textContent = '';
    selectedFileRow.hidden = true;
    sendInput.hidden = false;
    fileInput.value = '';
  }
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

let activeSend: ActiveWormhole<{ verifierHex: string }> | null = null;

sendBtn.addEventListener('click', async () => {
  const fileToSend = selectedFile;
  const text = sendInput.value;
  if (!fileToSend && !text) {
    setStatus(sendStatus, 'Drop a file or enter a message.', true);
    return;
  }

  sending = true;
  sendBtn.disabled = true;
  sendInput.disabled = true;
  clearFileBtn.disabled = true;
  dropZone.classList.add('disabled');
  sendCancelBtn.hidden = false;
  sendCodeRow.hidden = true;
  sendCodeEl.textContent = '';
  setStatus(sendStatus, 'Connecting...');

  const { mailboxUrl, transitRelayUrl, appId } = getRelayConfig();

  if (fileToSend) {
    let bytes: Uint8Array;
    try {
      bytes = new Uint8Array(await fileToSend.arrayBuffer());
    } catch (err) {
      sending = false;
      sendBtn.disabled = false;
      sendInput.disabled = false;
      clearFileBtn.disabled = false;
      dropZone.classList.remove('disabled');
      sendCancelBtn.hidden = true;
      setStatus(sendStatus, err instanceof Error ? err.message : 'Failed to read file.', true);
      return;
    }

    activeSend = sendFile(
      { name: fileToSend.name, bytes },
      {
        mailboxUrl,
        transitRelayUrl,
        appId,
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
  } else {
    activeSend = sendText(text, {
      mailboxUrl,
      transitRelayUrl,
      appId,
      onCode: (code) => {
        sendCodeEl.textContent = code;
        sendCodeRow.hidden = false;
      },
      onStatus: (status) => {
        setStatus(sendStatus, status);
      },
    });
  }

  try {
    await activeSend.promise;
    setStatus(sendStatus, 'Sent.');
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    setStatus(sendStatus, msg, msg !== 'Cancelled');
  } finally {
    activeSend = null;
    sending = false;
    sendBtn.disabled = false;
    sendInput.disabled = false;
    clearFileBtn.disabled = false;
    dropZone.classList.remove('disabled');
    sendCancelBtn.hidden = true;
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

let activeReceive: ActiveWormhole<ReceiveResult> | null = null;

async function startReceive(): Promise<void> {
  const code = receiveCodeInput.value.trim();
  if (!code) {
    setStatus(receiveStatus, 'Enter a wormhole code.', true);
    return;
  }

  if (lastDownloadUrl) {
    URL.revokeObjectURL(lastDownloadUrl);
    lastDownloadUrl = null;
  }

  receiveBtn.disabled = true;
  receiveCodeInput.disabled = true;
  receiveCancelBtn.hidden = false;
  receiveResultBox.hidden = true;
  receiveFileBox.hidden = true;
  receiveOutput.value = '';
  setStatus(receiveStatus, 'Connecting...');

  const { mailboxUrl, transitRelayUrl, appId } = getRelayConfig();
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
    receiveBtn.disabled = false;
    receiveCodeInput.disabled = false;
    receiveCancelBtn.hidden = true;
  }
}

receiveBtn.addEventListener('click', () => {
  void startReceive();
});

receiveCodeInput.addEventListener('keydown', (ev) => {
  if (ev.key === 'Enter') {
    void startReceive();
  }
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
