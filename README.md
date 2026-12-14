# Magic Wormhole Web UI

Browser client for transferring files over the Magic Wormhole protocol using the official rendezvous server (`wss://relay.magic-wormhole.io/v1`).

## Usage

```sh
npm install
npm run dev
```

Production build:

```sh
npm run build
npm run preview
```

Run the local safety tests:

```sh
npm test
```

Transfers are limited to 512 MiB per file to keep browser memory use bounded.

## Configuration

### Host defaults (build-time)
Copy [.env.example](.env.example) to `.env.production` (or set Vite env vars in CI) to configure defaults:

- `VITE_MAILBOX_URL` (default: `wss://relay.magic-wormhole.io/v1`)
- `VITE_TRANSIT_RELAY_URL` (default: `wss://relay.mw.leastauthority.com/v1`)
- `VITE_APP_ID` (default: `lothar.com/wormhole/text-or-file-xfer`)
- `VITE_WORD_COUNT` (default: `2`, range `2`–`8`)

### End-user overrides
Users can override host defaults via:
1. The **Settings** panel (persisted in `localStorage`, with a **Reset to defaults** button).
2. URL query parameters: `?mailbox=...&transit=...&appid=...&words=2`.

## Relay & Browser Notes

- **Mailbox WebSocket URL:** `wss://relay.magic-wormhole.io/v1` (TLS on port 443). The plain `ws://relay.magic-wormhole.io:4000/v1` endpoint does not serve TLS and will be blocked as mixed content on `https://` pages.
- **CORS / Origin:** `wss://relay.magic-wormhole.io/v1` accepted WebSocket connections with cross-origin `Origin` headers without rejection.
- **File transfers (Transit Relay):** The official transit relay (`transit.magic-wormhole.io:4001`) is TCP-only and has no WebSocket endpoint on port 4002. This client defaults to Least Authority's WebSocket-enabled transit relay (`wss://relay.mw.leastauthority.com/v1`), which bridges WebSocket and TCP (`relay.mw.leastauthority.com:4001`).
  - To send/receive files with the `wormhole` CLI:
    ```sh
    wormhole --relay-url wss://relay.magic-wormhole.io/v1 --transit-helper tcp:relay.mw.leastauthority.com:4001 send <file>
    wormhole --relay-url wss://relay.magic-wormhole.io/v1 --transit-helper tcp:relay.mw.leastauthority.com:4001 receive <code>
    ```
