# WebTransport in Cloudflare Workers

An experiment: terminate WebTransport over HTTP/3 entirely inside a Cloudflare Worker, using the
inbound UDP beta (`connect()` handler, announced 2026-12-16). QUIC, TLS 1.3 and HTTP/3 run in Rust
compiled to WebAssembly (quinn-proto, rustls with ring, web-transport-proto). A thin TypeScript
adapter feeds it datagrams and exposes WebTransport sessions, streams and datagrams to the app.

**Result in one paragraph.** Chrome 154 opens `new WebTransport()` to the Worker and echoes
datagrams and bidirectional streams. Locally (workerd via `cf dev`), it passes 8 of 8 test cases,
with sessions ready in about 28 ms. In production, the same QUIC engine passes 8 of 8 on Cloudflare's
edge. Chrome's UDP packets reach it through a small local relay that carries them over a WebSocket,
because the public UDP path (Spectrum with a Worker origin) needs a Pro or Business zone. See
[RESULTS.md](RESULTS.md) for measurements, limits and what is still untested.

This is a spike, not a library. The adapter (`src/transport.ts`) and the WASM server are
reusable, but there are no unit tests for the HTTP/3 capsule, close and reset paths beyond the
browser runs.

## Layout

| Path | What |
|---|---|
| `wasm/src/server.rs` | Sans-I/O QUIC + HTTP/3 + WebTransport server for one datagram flow |
| `wasm/src/selftest.rs` | In-memory QUIC+TLS handshake (quinn client ↔ server), used by a native test and `/selftest` |
| `wasm/src/lib.rs` | wasm-bindgen surface |
| `src/transport.ts` | Adapter: datagram channel ↔ WASM, timers, backpressure, sessions, streams, datagrams |
| `src/udp.ts` | Datagram channels: inbound UDP socket, or a WebSocket carrying one UDP payload per message |
| `src/index.ts` | Example app: echo over datagrams and bidi streams, `/cert-hash`, `/selftest`, `/relay`, test page |
| `src/page.ts` | Browser test page (`window.wtTests`) |
| `diag/src/index.ts` | Diagnostic UDP echo (separate Worker, `--mode diag`) |
| `scripts/` | WASM build, certificate generation, UDP probe, UDP-to-WebSocket relay, Chrome (Playwright) runner |

## Requirements

- Bun 1.4+, Node 24, Chrome stable (Playwright `channel: "chrome"`)
- Rust 1.95 with `rustup target add wasm32-unknown-unknown`
- clang with the wasm32 target (ring compiles C and assembly for wasm32)
- `cargo install wasm-bindgen-cli --version 0.2.130 --locked` (must match `wasm/Cargo.lock`)
- openssl 3

## Build

```bash
bun install
bun run build:wasm            # cargo build --target wasm32-unknown-unknown + wasm-bindgen into pkg/
bun run cert                  # ECDSA P-256, valid 10 days; writes certs/ and .dev.vars (both gitignored)
bun run typecheck
bun run test:rust             # native handshake tests (quinn client <-> server, wrong SNI fails)
```

Chrome accepts the self-signed certificate through `serverCertificateHashes`, which requires
ECDSA, a validity of at most 14 days, and an end-entity certificate (`CA:FALSE`). Certificate
verification stays on.

## Local run

To try the relay locally, also add `RELAY_TOKEN=<random>` to `.dev.vars`.

```bash
bun run dev                   # cf dev: HTTP on :5492, UDP 4433 (echo) and 4434 (drops the ServerHello datagram)
bun run test:chrome           # session, datagrams, 256 KiB stream, multiplex, isolation, close/reopen, server close, loss
bun scripts/chrome-test.ts --only readySamples,rtt,throughput
bun scripts/chrome-test.ts --only longRun,idle --seconds 180
```

Manual check: open `http://localhost:5492/` in Chrome and press "Run all". The page fetches the
certificate hash from `/cert-hash`.

UDP path diagnostics (separate Worker):

```bash
bun run dev:diag              # HTTP :5491 (/log, /reset), UDP :9000
bun run probe:udp -- --rounds 10 --timer-ms 5000
```

`cf dev` opens UDP listeners only when `vite.config.ts` registers `@cloudflare/vite-plugin`.

## Deploy

```bash
export CLOUDFLARE_ACCOUNT_ID=<account id>      # needed when your login has several accounts
bun scripts/gen-cert.ts --host <hostname> --out certs/deploy --dev-vars certs/deploy/secrets.env
echo "RELAY_TOKEN=$(openssl rand -hex 32)" >> certs/deploy/secrets.env
bun run deploy                # cf deploy; uploads TLS_CERT_PEM, TLS_KEY_PEM and RELAY_TOKEN as secrets
curl https://<worker>.<subdomain>.workers.dev/selftest   # QUIC+TLS handshake inside the deployed runtime
```

### Production test without Spectrum: the relay

`scripts/relay.ts` listens on UDP `127.0.0.1:4433` (and `4434` for the loss test). For each client
address it opens one WebSocket to the Worker's `/relay` route and forwards every UDP payload as
one binary message, in both directions. It also serves the test page on `127.0.0.1:5492`, so
Chrome loads it from localhost. The Worker runs the same `serveWebTransport()` over that
WebSocket.

```bash
RELAY_TOKEN=<same value> node scripts/relay.ts --worker https://<worker>.<subdomain>.workers.dev
bun scripts/chrome-test.ts --page http://127.0.0.1:5492/ --url https://127.0.0.1:4433/echo --loss https://127.0.0.1:4434/echo
```

The relay tests the Worker side in production: CPU, timers and long invocations. It does not
test Cloudflare's UDP ingress. The hop to the edge is TCP, so that path has no UDP loss, no MTU
limit and no UDP billing.

### Public UDP via Spectrum (needs a Pro or Business zone)

```bash
# Worker tag
npx cf workers scripts search --name wt-spike
# one UDP app on a dedicated hostname; API token with Zone Settings Write on the zone
curl -X POST "https://api.cloudflare.com/client/v4/zones/<zone_id>/spectrum/apps" \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  --data '{"dns":{"type":"CNAME","name":"<hostname>"},"protocol":"udp/4433","traffic_type":"worker","origin_worker_id":"<worker tag>"}'
# check the UDP path first (diag Worker as origin), then Chrome
bun scripts/udp-probe.ts <hostname> 4433
bun scripts/chrome-test.ts --page https://<worker>.<subdomain>.workers.dev/ --url https://<hostname>:4433/echo
```

On a Free zone, the Spectrum API answers `403 10007 Forbidden` (see RESULTS.md).

### Cleanup

```bash
curl -X DELETE "https://api.cloudflare.com/client/v4/zones/<zone_id>/spectrum/apps/<app_id>" -H "Authorization: Bearer $TOKEN"
npx cf workers delete wt-spike
```

## License

MIT, see [LICENSE](LICENSE).
