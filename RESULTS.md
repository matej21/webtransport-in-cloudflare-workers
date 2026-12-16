# Results: WebTransport over HTTP/3 inside a Cloudflare Worker

**TLDR.**

- **Local.** Chrome 154 runs `new WebTransport()` against a Rust/WASM QUIC + HTTP/3 server
  inside a Worker's `connect()` handler, in local workerd. All 8 test cases pass: session,
  datagrams, a 256 KiB bidi stream, multiplexing, isolation, close and reopen, server close, and
  a lost ServerHello.
- **Production.** The same engine was deployed to Cloudflare. Chrome reached it through a local
  UDP-to-WebSocket relay, and all 8 cases pass there too. A connection stayed up for 3 minutes
  under load and for 3 minutes idle.
- **Bug found in production.** The production run exposed a timer spin in the adapter that cost
  2–3 s of CPU per short connection. After the fix, a short connection costs 59–229 ms of CPU.
- **Not tested.** Cloudflare's public UDP path (Spectrum with a Worker origin) was not tested. It
  needs a Pro or Business zone; on a Free zone the Spectrum API answers `403 10007`.

All measurements are from 2026-12-16. Raw JSON and logs are not included; this file summarizes them.

## Versions

| Component | Version |
|---|---|
| Chrome | 154.0.8037.97 (stable, Playwright 1.66.0 `channel: "chrome"`, headless) |
| Local runtime | workerd 1.20261210.1 via `cf` 1.1.0 → `@cloudflare/vite-plugin` 2.1.0 → miniflare 5.20261210.0, Vite 8.4.4 |
| Production | Cloudflare Workers, compatibility date 2026-12-16, Workers Paid plan |
| Rust | rustc 1.95.0, target `wasm32-unknown-unknown`, clang 20.1.8 (for ring) |
| Crates | quinn-proto 0.11.19 (`rustls-ring`), rustls 0.23.49, ring 0.17.14, web-transport-proto 0.7.0, rustls-pki-types 1.16.0, web-time 1.1.0, getrandom 0.2.17 + 0.4.4, wasm-bindgen 0.2.130 |
| Patches | none. Versions are pinned in `wasm/Cargo.toml` (`=`) and `wasm/Cargo.lock`, JS in `bun.lock` |

## Result table

| Check | Local workerd | Production via relay | Public UDP (Spectrum) |
|---|---|---|---|
| UDP path, 64–1400 B, both directions | 140/140 intact both ways | n/a: the relay hop is TCP | **not run**: needs a Pro zone |
| Timer write without inbound packet | 2/2 (at 5002 and 10002 ms) | timers drive QUIC loss recovery and close | not run |
| WASM build + load | builds, loads | loads; Worker upload 1771 KiB (631 KiB gzip), startup 6–14 ms | not run |
| QUIC + TLS 1.3 handshake, ALPN h3 | ready p50 27.6 ms | ready p50 642 ms, incl. ≈300 ms WebSocket setup | not run |
| Datagram echo (100 numbered) | 100/100, 0 duplicates, 0 reordered | 100/100 | not run |
| Bidi stream 256 KiB with FIN | byte-identical | byte-identical | not run |
| Multiplexing (2 streams + datagrams) | yes | yes | not run |
| Isolation (2 clients) | yes | yes | not run |
| Close + new connection | yes, close codes in both directions | yes | not run |
| Lost first handshake datagram | recovered, ready in 336 ms | recovered, ready in 1136 ms | not run |
| 3 min active, 3 min idle | 181.6 s active; 60 s idle | 181.7 s active, 1750/1750 datagrams; 180 s idle | not run |
| CPU per connection | no local telemetry | 59–229 ms per test connection (after the timer fix) | not run |

## 1. UDP path (diagnostic Worker, `diag/`)

The probe was `bun scripts/udp-probe.ts 127.0.0.1 9000 --rounds 10 --timer-ms 5000` against
`cf dev --mode diag`. The Worker checks each payload's pattern and reports back over the same
flow (a stats command), so any loss can be assigned to a direction.

| Size (B) | Flow A sent / Worker ok / echo ok | Flow B sent / Worker ok / echo ok | Echo RTT p50 |
|---|---|---|---|
| 64 | 10 / 10 / 10 | 10 / 10 / 10 | 0.85–1.10 ms |
| 1199 | 10 / 10 / 10 | 10 / 10 / 10 | 0.88–1.03 ms |
| 1200 | 10 / 10 / 10 | 10 / 10 / 10 | 0.86–0.92 ms |
| 1232 | 10 / 10 / 10 | 10 / 10 / 10 | 0.85–0.96 ms |
| 1250 | 10 / 10 / 10 | 10 / 10 / 10 | 0.96–0.97 ms |
| 1350 | 10 / 10 / 10 | 10 / 10 / 10 | 0.88–1.40 ms |
| 1400 | 10 / 10 / 10 | 10 / 10 / 10 | 0.93–2.24 ms |

- **Flows.** Two source ports give two flows, that is two `connect()` invocations, and each sees
  only its own packets. All packets of one flow stay in one invocation.
- **Timers.** Timer writes work: the Worker replied 5002 ms and 10002 ms after the last inbound
  packet.
- **Idle timeout.** The local flow idle timeout is **30.0 s after the last inbound packet**
  (30.001 s and 30.002 s on two flows). Outbound writes do not extend it: a flow with timer
  replies at +5 s and +10 s still ended 30.0 s after its last inbound packet.
- **No MTU signal.** Local loopback has no MTU limit or fragmentation, so these sizes say nothing
  about Spectrum.
- **Runtime deviation.** The docs say each chunk is a `Uint8Array`. Local workerd 1.20261210.1
  yields a `Datagram` object with `.data: Uint8Array`, and its writable accepts only
  `new Datagram(bytes)` (otherwise `TypeError: This socket's writable stream only accepts
  Datagram instances`). `src/udp.ts` handles both shapes and writes back the shape it received.
- **Chrome's first datagram is 1250 B of UDP payload.** All 6 captured by the diag Worker were
  1250 B, and every WebTransport flow had `firstInboundBytes` 1250. Chrome 154's ClientHello,
  which carries a post-quantum key share, spans two 1250 B Initial datagrams. 1250 B fits a
  1500 B MTU unfragmented, but it is above the 1,200 B the Spectrum docs recommend. Whether
  Spectrum passes it is untested.

## 2. WASM build

- **Target support.** quinn-proto 0.11.19 supports `wasm32-unknown-unknown` upstream. On that
  target it switches to `web-time` (`performance.now()`), `getrandom` with `wasm_js`
  (`crypto.getRandomValues`), ring's `wasm32_unknown_unknown_js` feature and rustls-pki-types'
  `web` feature. No patches were needed.
- **Crypto backend.** rustls with ring; ring compiles its C and assembly for wasm32 with clang.
  aws-lc-rs does not build for this target. `rustls::crypto::ring::default_provider()` has been
  deprecated since rustls 0.23.48 only because it lacks post-quantum key exchange, so X25519 is
  negotiated. The build keeps this one deprecation warning.
- **Imports.** The module imports `crypto.getRandomValues`, `performance.now` and the
  wasm-bindgen glue. It uses no sockets, threads or WASI.
- **Size.** 1,761,043 B including the quinn client used by the self-test (`opt-level = "s"`,
  LTO); about 630 KB gzip as uploaded. Production startup time is 6–14 ms, per the deploy output.
- **Certificates.** The certificate and key are PEM strings from Worker secrets, parsed with
  rustls-pki-types. They must be end-entity (`CA:FALSE`): webpki rejects openssl's default
  `CA:TRUE` self-signed certificate (`CaUsedAsEndEntity`). Chrome accepts the certificate
  through `serverCertificateHashes`.
- **HTTP/3 coverage.**
  - web-transport-proto supplies SETTINGS, the extended CONNECT request and response (QPACK
    static table and Huffman), capsules and varints. It has no connection logic.
  - Stream typing, the control stream, binding streams and datagrams to sessions, and flow
    control glue are in `wasm/src/server.rs` (about 950 lines).
  - There is no QPACK dynamic table; the server advertises capacity 0.

## 3. QUIC, HTTP/3 and WebTransport

Server log of one Chrome flow (loss-test port):

```
quic: Initial accepted (1250 B datagram)
test: dropped outgoing datagram #2 (1200 B)
tls: ClientHello processed
quic+tls handshake complete alpn=h3 sni=
h3: control stream opened, SETTINGS sent
h3: peer SETTINGS 0x1=65536 0x6=16384 0x7=100 0x33=1 0xffd277=1 0x2b603742=1
h3: CONNECT https://127.0.0.1:4434/echo
h3: CONNECT accepted on stream 0, 200 sent
wt: session 0 closed code=0 reason=
quic: last session closed, closing connection after flush
quic: connection drained
```

- **Spec revision.** Chrome 154 sends `SETTINGS_ENABLE_WEBTRANSPORT` (0x2b603742, draft-02
  era), `H3_DATAGRAM` (0x33) and the deprecated 0xffd277, but not `WT_MAX_SESSIONS`
  (0xc671706a). The server sends all of them (web-transport-proto `enable_webtransport`), and
  its 200 response carries `sec-webtransport-http3-draft: draft02`.
- **Framing.**
  - QUIC datagrams carry the quarter stream ID of the CONNECT stream. WebTransport bidi streams
    use the 0x41 signal and the session ID.
  - Session close capsules travel inside HTTP/3 DATA frames on the CONNECT stream, in both
    directions. A reset or overflowing CONNECT stream ends the session.
- **Deliberate limits.**
  - One QUIC connection per datagram flow; a second one is refused.
  - Connection migration is off, and a 5-tuple change is a new flow anyway.
  - MTU discovery is off, and packets are capped at 1200 B of UDP payload.
  - No 0-RTT and no Durable Objects.
  - The echo app opens no server-initiated streams, although the adapter has `openBidi`.
- **Adapter** (`src/transport.ts`):
  - **Reads.** One outstanding read that survives iterations won by a timer or an app write, so
    no reads are left hanging.
  - **Writes and timers.** After each event the adapter drains every outgoing datagram, then
    re-arms one `setTimeout` at quinn's next deadline.
  - **Backpressure.** The Rust side accepts at most 256 KiB pending per stream. The JS write
    queue pauses reading a stream above 512 KiB and resumes below 128 KiB, so QUIC flow control
    pushes back on the peer. The JS write queue is capped at 4 MiB per stream.
  - **Channels.** The adapter takes a `DatagramChannel` (`src/udp.ts`): the inbound UDP socket,
    or a WebSocket carrying one UDP payload per binary message.
- **Closing idle connections.** Chrome leaves the QUIC connection idle after
  `WebTransport.close()`; left alone, the flow would end only at the 30 s idle timeout. So when
  the last session closes, the adapter closes the connection with H3_NO_ERROR. It first waits up
  to 2 s for the close capsule and all stream data to be acknowledged.

## 4. Chrome tests (local)

`bun run test:chrome` ran Chrome 154 headless, with the certificate pinned by
`serverCertificateHashes` (ECDSA P-256, valid 10 days) and without `--ignore-certificate-errors`.
All 8 passed, and every Worker flow ended in "connection drained".

| Test | Criterion | Result |
|---|---|---|
| Session | `ready` within 10 s, Worker logs CONNECT | ready in 29–39 ms; Worker logs `h3: CONNECT … 200 sent` |
| Datagrams | 1 identical round trip, then a series of 100 | 1/1 identical. 100 × 64 B: 100 received, 0 lost, 0 duplicates, 0 reordered, 0 corrupt; RTT p50 0.4 ms, p95 3.1 ms |
| Bidi stream | ≥ 256 KiB of PRNG data, concurrent read/write, full content + FIN | 262,144 B echoed byte-identical, FIN received |
| Multiplexing | 2 concurrent streams + datagrams in one session | 64 KiB and 96 KiB streams identical; 50/50 datagrams, 0 corrupt |
| Isolation | 2 clients with different payloads each get their own back | 20/20 datagrams each (100 B vs 300 B, different tags, 0 corrupt); 32 KiB and 48 KiB streams identical |
| Close | clean close, resources freed, new connection works | client close `{closeCode: 7, reason: "bye"}` arrives at the Worker, then the flow drains; the second connection is ready, 5/5 datagrams |
| Server close | a server-initiated close reaches Chrome after stream data | 32 KiB stream echoed, then `closed` resolves with `{closeCode: 42, reason: "server bye"}` |
| Packet loss | drop the first outgoing handshake datagram | recovered, ready in 336 ms |

**Loss test.** The first outgoing datagram is a 40 B ACK-only Initial; dropping it proves
nothing. So the test drops the first datagram of at least 1000 B, which carries the ServerHello.

- With quinn's RFC 9002 default initial RTT (333 ms), the server resent it only after about 1 s.
- Meanwhile Chrome sent a 1250 B Initial probe every few milliseconds, and the server ACKed each
  one: 196–316 datagrams each way, ready after 1018–1056 ms.
- With `initial_rtt` set to 100 ms, three runs were ready after 335, 349 and 364 ms, with 19–39
  datagrams each way.

## 5. Production through a WebSocket relay

The public UDP path needs Spectrum, which needs a Pro zone (section 7). To still run the QUIC
engine on Cloudflare's edge, a local relay (`scripts/relay.ts`) stands in for Spectrum:

```
Chrome --UDP--> 127.0.0.1:4433 relay --WebSocket (TLS/TCP)--> Worker /relay --> serveWebTransport()
```

- **One WebSocket per flow.** The relay opens one WebSocket per client address. Each UDP payload
  becomes one binary message, in both directions. Like the local runtime, the relay closes a
  flow 30 s after its last inbound packet.
- **Same engine.** The Worker runs the same adapter and WASM module as in the `connect()`
  handler, over a WebSocket channel instead of the UDP socket. `/relay` requires a bearer token
  (a Worker secret).
- **Network baseline.** On the relay machine's link to the nearest colo, a plain HTTPS request
  to the Worker on an open connection took 49–170 ms (6 samples).

**What this covers.**

- The WASM QUIC/TLS/HTTP/3 stack in production workerd.
- Timers and loss recovery.
- CPU per connection, from Workers Logs `$workers.cpuTimeMs`.
- An invocation lasting several minutes, with traffic or idle.

**What it does not cover.**

- **Cloudflare's UDP ingress (Spectrum).** That means its MTU and fragmentation behaviour
  (Chrome's 1250 B Initial), UDP billing, the production flow idle timeout, real UDP loss and
  reordering, and NAT rebinding.
- **`connect()` invocation limits.** The relay runs in a `fetch` invocation that holds a
  WebSocket, not in a `connect()` invocation, so CPU and wall-clock limits there may differ.
- **Latency.** The TCP hop adds head-of-line blocking, so the latency figures describe this
  relay, not WebTransport on Cloudflare.

### Results (Chrome 154, after the timer fix)

| Test | Result |
|---|---|
| Suite (8 cases) | 8/8 pass: session ready 623 ms; 100/100 datagrams; 256 KiB stream byte-identical with FIN; multiplex; isolation; close + reopen; server close `{42, "server bye"}`; loss test recovered, ready 1136 ms |
| Time to `ready`, 20 sequential sessions | p50 642 ms, p95 1316 ms, min 428 ms. The relay's WebSocket setup to the edge took 151–864 ms (p50 ≈ 300 ms) of that |
| Datagram RTT, 500 × 64 B | p50 81.7 ms, p95 205.5 ms, 0 lost, 0 reordered |
| Datagram RTT, 500 × 1000 B | p50 55.0 ms, p95 129.8 ms, 0 lost, 0 reordered |
| Stream echo throughput | 1.35 Mbit/s (256 KiB), 2.27 (1 MiB), 2.66 (4 MiB), all byte-identical |
| 3 minutes active | 181.7 s, 1750/1750 datagrams (1 per 100 ms), 35/35 stream echoes of 64 KiB, no close; RTT p50 per 30 s window 38–94 ms. 2.97 s CPU over 185 s wall |
| 3 minutes idle | session still open after 180 s with no app traffic, then 5/5 datagrams. 65 ms CPU over 184 s wall |

Datagram RTT matches the network round trip of this link, so the Worker adds little to it.
Throughput was not investigated further. It is limited by the relay path (QUIC congestion
control over about 80 ms RTT, carried in TCP) or by the Worker; this run does not separate the two.

### CPU time and the timer spin it exposed

Before the fix, Workers Logs showed **2.2–3.1 s of CPU** for a flow with one short session
(6–10 s wall, 6–10 datagrams in, 11–16 out). A 190 s long-run flow used 6.1 s, and a 188 s idle flow
2.5 s. A QUIC handshake alone costs tens of milliseconds (the `/selftest` route runs both sides
of one in 20–110 ms of CPU), so the adapter was burning CPU.

- **Cause.** quinn's deadlines are fractional milliseconds. When a deadline was less than 1 ms
  away, the adapter armed a `setTimeout` of 0 ms. It woke up, found `deadline <= Date.now()`
  still false, and re-armed the timer. That loop repeats until the clock moves. Workers' clock
  only advances on I/O, so in production it can run for a long time.
- **Fix.** The adapter now keeps a monotonic flow clock. A fired timer advances that clock to
  its own deadline before calling `handle_timeout`, and the timer delay is rounded up.
- **After the fix.** The 10 flows of a full suite run used **59–229 ms** of CPU each (median
  96 ms, 2.8–5.8 s wall each). The 3-minute long run used 2.97 s of CPU (6.1 s before), and the 3-minute idle flow 65 ms
  (2.5 s before).
- **How it was confirmed.** The before and after numbers come from the same test suite against
  the same deployment path. The mechanism (a frozen clock, rather than only sub-millisecond
  rounding) is inferred from the code, not traced in the runtime.

The local runtime showed none of this, because no CPU telemetry is available locally. Measure
CPU in production before trusting a sans-I/O stack's timer loop on Workers.

**Another runtime detail.** With compatibility date 2026-12-16, binary WebSocket messages arrive
as `Blob` unless `binaryType = "arraybuffer"` is set on the server socket. This silently dropped
every relayed packet until it was set.

## 6. Practical limits

Measured locally (Chrome 154 ↔ workerd 1.20261210.1 on the same host, loopback):

| Metric | Value | Samples |
|---|---|---|
| Time to `ready` | p50 27.6 ms, p95 55.6 ms, min 22.3 ms | 20 sequential sessions |
| Datagram RTT, 64 B | p50 0.6 ms, p95 0.8 ms, 0 lost | 500 |
| Datagram RTT, 1000 B | p50 0.6 ms, p95 0.8 ms, 0 lost | 500 |
| Chrome `maxDatagramSize` | 1024 B | reported by Chrome |
| Stream echo throughput | 35–79 Mbit/s for 256 KiB to 4 MiB, each direction | 1 run per size and build |
| Active connection | 181.6 s, 1800/1800 datagrams, 36/36 stream echoes of 64 KiB | 1 run |
| Idle 60 s | session still open, then 5/5 datagrams; the Worker saw Chrome's keep-alive PINGs | 1 run |

Local throughput is bound by one isolate doing AES-GCM and QUIC in WASM; it is not a network
figure.

**Documented limits** (Cloudflare docs, 2026-12-16):

- One `connect()` per flow (client IP and port).
- Spectrum drops fragmented UDP; keep payloads "under 1,200 bytes".
- No outbound UDP sockets, and the UDP socket cannot be passed over RPC.
- Pro and Business zones get one UDP and one TCP Worker-origin app per zone, on one port.
- Enterprise needs the Spectrum add-on including UDP.

**Observed limits:**

- **Local idle timeout.** The flow ends 30.0 s after the last inbound packet; outbound packets
  do not refresh it.
- **Chrome.** Its Initial is 1250 B, and it caps WebTransport datagrams at 1024 B.
- **CPU.** About 60–230 ms per short connection (handshake, a few round trips, close). That is
  above the Workers Free plan's 10 ms per invocation, so this needs Workers Paid.
- **Wall time.** `fetch` invocations that held a WebSocket ran for 184–190 s and ended with
  outcome `ok`. None was evicted.

**Unknown:**

- Spectrum's production idle timeout per UDP flow, and whether it passes Chrome's 1250 B Initial.
- Real UDP RTT and loss through the edge.
- How CPU is billed and limited for a `connect()` invocation that lasts minutes.
- Chrome's QUIC connection migration or NAT rebinding. A rebind starts a new flow, and
  therefore a new invocation without the QUIC state.

## 7. Public UDP path: blocked on the zone plan

- **Account.** It is on Workers Paid, and all its zones are on the Free plan. No plan was
  changed for this experiment.
- **Blocker.** Creating the app returns `403 {"code":10007,"message":"Forbidden."}`. The request
  was `POST /zones/<zone>/spectrum/apps` with
  `{"dns":{"type":"CNAME","name":"<hostname>"},"protocol":"udp/4433","traffic_type":"worker","origin_worker_id":"<worker tag>"}`.
  `GET …/spectrum/apps` is forbidden in the same way.
- **Ruling out token permissions.**
  - The API reference accepts "Zone Settings Read" or "Zone Settings Write" for
    `GET …/spectrum/apps`. No user-token permission group is named Spectrum.
  - A token with Zone Read, Zone Settings Read, Zone Settings Write and Zone Write on the zone
    verified fine and could read zone settings. `GET …/spectrum/apps` still returned `10007`.
  - For comparison, an endpoint the token was not allowed to call returned
    `403 {"code":10000,"message":"Authentication error"}`.
  - So the `10007` comes from the Spectrum service, consistent with the Free plan. This is an
    inference; no Pro zone was available to confirm it.
- **What the docs list.** Pro and Business zones get one UDP Worker app per zone; Enterprise
  needs the Spectrum add-on.
- **No workaround.** Neither `connect()` over HTTP nor service bindings reach a Worker's UDP
  handler, so without Spectrum the only option is a relay like the one in section 5.
- **To unblock.** Use a Pro (or Business) zone, then follow the Spectrum steps in `README.md`:
  first the UDP probe with the diag Worker as origin, then Chrome against
  `https://<hostname>:4433/echo`.

## 8. Review

An independent AI reviewer did two rounds.

- **Round 1** found five blocking bugs, all fixed:
  - capsules not wrapped in DATA frames;
  - the connection closed immediately, discarding the close capsule and data;
  - a CONNECT stream reset did not end the session;
  - a stall after a partial write;
  - bidi stream directions conflated in TypeScript.
- **Round 2** found one blocking bug, introduced by a round 1 fix, and fixed it: a stream paused
  for a full write queue never resumed reading after STOP_SENDING or `reset()`.
- **Non-blocking findings** from both rounds were fixed. The exceptions are the public
  `/selftest` route, which is kept as the only production handshake check, and missing unit
  tests for the capsule, close and reset paths.

The timer fix in section 5 came after both rounds and has not been reviewed.

## 9. Tooling notes

- `cf dev` opens UDP `connect` triggers only when `vite.config.ts` registers
  `@cloudflare/vite-plugin`. Without it, `cf dev` runs plain Vite (HTTP 404, no UDP listener)
  and `cf build` fails with `Cannot resolve entry module index.html`.
- `wrangler dev` (4.174.0) also opens UDP triggers and gave the same results.
- Vite hot reload of the Worker kept serving the old module in one case; restart `cf dev` after
  changing the adapter.

## Conclusion

**What works from Chrome.**

- **Local.** In local workerd, all 8 test cases pass against a QUIC + TLS 1.3 + HTTP/3 +
  WebTransport server that runs entirely inside a Worker as Rust/WASM. The cases are session,
  100/100 datagrams, a 256 KiB stream with FIN, multiplexing, isolation, close in both
  directions, and recovery after a lost ServerHello.
- **Production.** The same engine passes the same 8 cases on Cloudflare's edge when packets
  arrive through a WebSocket relay. It held a 3-minute connection under load and survived
  3 minutes idle.
- **The app code.** The TypeScript app sees only sessions, streams and datagrams.

**The first unfinished step.** The public UDP path: a Spectrum app with the Worker as origin.
The Spectrum API refuses on a Free zone (`403 10007`).

**What would unblock it.** One Pro or Business zone and one UDP Spectrum app pointing at the
Worker. Then measure four things:

- whether Spectrum passes Chrome's 1250 B Initial;
- the production flow idle timeout;
- real RTT;
- the CPU and wall-clock behaviour of a long `connect()` invocation.

**Library versus platform limits.**

- **Libraries.** None needed a patch. Their limits are small:
  - rustls' ring provider lacks post-quantum key exchange, so the connection uses X25519;
  - web-transport-proto has no connection logic, so about 950 lines of glue were needed;
  - quinn's default initial RTT (333 ms) slowed loss recovery to about 1 s, so it is set to 100 ms.
- **Platform.**
  - Spectrum with a Worker origin needs a paid zone.
  - Local workerd yields `Datagram` objects instead of the documented `Uint8Array`.
  - Flows end 30 s after the last inbound packet (measured locally).
  - The Workers clock and millisecond timers need care in a sans-I/O timer loop: a naive loop
    burned seconds of CPU per connection.
  - A handshake costs well above the Free plan's 10 ms CPU limit.

## Sources

- https://developers.cloudflare.com/changelog/post/2026-12-16-inbound-udp/
- https://developers.cloudflare.com/workers/runtime-apis/handlers/connect/
- https://developers.cloudflare.com/spectrum/how-to/route-traffic-to-a-worker/
- https://developers.cloudflare.com/spectrum/reference/error-codes/
- https://www.rfc-editor.org/rfc/rfc9000.html#section-14.1, https://www.rfc-editor.org/rfc/rfc9002.html#section-6.2.2
- https://datatracker.ietf.org/doc/draft-ietf-webtrans-http3/, https://w3c.github.io/webtransport/
- https://docs.rs/quinn-proto/0.11.19, https://github.com/rustls/rustls, https://github.com/moq-dev/web-transport
