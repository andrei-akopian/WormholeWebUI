/// <reference types="vite/client" />

interface ImportMetaEnv {
  readonly VITE_MAILBOX_URL?: string;
  readonly VITE_TRANSIT_RELAY_URL?: string;
  readonly VITE_APP_ID?: string;
  readonly VITE_WORD_COUNT?: string;
}

interface ImportMeta {
  readonly env: ImportMetaEnv;
}
