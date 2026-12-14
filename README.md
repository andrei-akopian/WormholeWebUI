# Magic Wormhole Web UI

Browser client for sending and receiving text and files over the Magic Wormhole protocol using the official rendezvous server (`wss://relay.magic-wormhole.io/v1`).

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

## Relay & Browser Notes

- **Mailbox WebSocket URL:** `wss://relay.magic-wormhole.io/v1` (TLS on port 443). The plain `ws://relay.magic-wormhole.io:4000/v1` endpoint does not serve TLS and will be blocked as mixed content on `https://` pages.
- **CORS / Origin:** `wss://relay.magic-wormhole.io/v1` accepted WebSocket connections with cross-origin `Origin` headers (`http://localhost:5173`, `https://example.com`) without rejection.
- **File transfers (Transit Relay):** The official transit relay (`transit.magic-wormhole.io:4001`) is TCP-only and has no WebSocket endpoint on port 4002. This client defaults to Least Authority's WebSocket-enabled transit relay (`wss://relay.mw.leastauthority.com/v1`), which bridges WebSocket and TCP (`relay.mw.leastauthority.com:4001`).
  - To send/receive files with the `wormhole` CLI:
    ```sh
    wormhole --relay-url wss://relay.magic-wormhole.io/v1 --transit-helper tcp:relay.mw.leastauthority.com:4001 send <file>
    wormhole --relay-url wss://relay.magic-wormhole.io/v1 --transit-helper tcp:relay.mw.leastauthority.com:4001 receive <code>
    ```
  - You can override the mailbox URL, transit relay URL, and App ID under **Relay** in the UI.
