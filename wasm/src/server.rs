//! Sans-I/O WebTransport-over-HTTP/3 server for a single UDP flow.
//!
//! The caller feeds UDP payloads, timer expiries and application writes in, and drains outgoing
//! UDP payloads and application events out. No sockets, threads or clocks are touched here: time
//! is passed in as milliseconds on the caller's clock.

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use bytes::{Buf, BufMut, Bytes, BytesMut};
use quinn_proto::crypto::rustls::{HandshakeData, QuicServerConfig};
use quinn_proto::{
    Chunk, ConnectionHandle, DatagramEvent, Dir, Endpoint, EndpointConfig,
    ReadError, SendDatagramError, ServerConfig, StreamEvent, StreamId, TransportConfig, VarInt,
    WriteError,
};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use web_time::{Duration, Instant};
use web_transport_proto::{Capsule, CapsuleError, ConnectRequest, ConnectResponse, Settings};

/// Pending outgoing bytes per stream before `stream_write` reports backpressure.
const STREAM_SEND_LIMIT: usize = 256 * 1024;
/// Upper bound for buffered, not yet parsed bytes on an H3 control or CONNECT stream.
const MAX_HEADER_BUFFER: usize = 64 * 1024;
/// Cap for queued log events.
const MAX_QUEUED_EVENTS: usize = 4096;

/// H3_STREAM_CREATION_ERROR / H3_EXCESSIVE_LOAD (RFC 9114 §8.1).
const H3_STREAM_CREATION_ERROR: u32 = 0x103;
const H3_EXCESSIVE_LOAD: u32 = 0x107;
const H3_GENERAL_PROTOCOL_ERROR: u32 = 0x101;
/// Grace period for flushing a closing session before the connection is closed anyway.
const CLOSE_FLUSH_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Debug, Clone)]
pub enum Event {
    Log(String),
    Connected { alpn: String, server_name: String },
    PeerSettings(String),
    SessionRequest { session: u64, url: String, origin: String },
    SessionClosed { session: u64, code: u32, reason: String },
    Datagram { session: u64, data: Bytes },
    StreamOpened { session: u64, stream: u64, bidi: bool },
    StreamData { stream: u64, data: Bytes, fin: bool },
    StreamReset { stream: u64, code: u64 },
    StreamStopped { stream: u64, code: u64 },
    StreamWritable { stream: u64 },
    Closed { reason: String },
}

#[derive(Debug)]
pub struct Error(pub String);

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Error {}

fn err(msg: impl Into<String>) -> Error {
    Error(msg.into())
}

pub struct Options {
    pub idle_timeout_ms: u64,
    pub max_udp_payload: u16,
}

enum InKind {
    /// Type prefix not read yet.
    Unknown,
    Control,
    Ignored,
    /// Bidi stream carrying the extended CONNECT; `requested` once the request was decoded.
    Connect { requested: bool },
    WtBi,
    WtUni,
}

struct InStream {
    kind: InKind,
    bidi: bool,
    buf: BytesMut,
    /// Capsule bytes collected from DATA frames on a CONNECT stream.
    capsules: BytesMut,
    fin: bool,
}

impl InStream {
    fn new(kind: InKind, bidi: bool) -> Self {
        Self { kind, bidi, buf: BytesMut::new(), capsules: BytesMut::new(), fin: false }
    }
}

#[derive(Default)]
struct OutStream {
    pending: VecDeque<Bytes>,
    pending_len: usize,
    finish_requested: bool,
    finished: bool,
    app_blocked: bool,
}

#[derive(PartialEq)]
enum SessionState {
    Requested,
    Open,
    Closed,
}

pub struct Server {
    endpoint: Endpoint,
    server_config: Arc<ServerConfig>,
    conn: Option<(ConnectionHandle, quinn_proto::Connection)>,
    remote: SocketAddr,
    base: Instant,
    base_ms: f64,
    outgoing: VecDeque<Vec<u8>>,
    events: VecDeque<Event>,
    dropped_events: u64,
    in_streams: HashMap<StreamId, InStream>,
    out_streams: HashMap<StreamId, OutStream>,
    sessions: HashMap<u64, SessionState>,
    paused: HashSet<StreamId>,
    pending_close: Option<(Instant, u32, String)>,
    control_opened: bool,
    max_udp_payload: usize,
}

impl Server {
    pub fn new(
        cert_pem: &str,
        key_pem: &str,
        remote: Option<&str>,
        now_ms: f64,
        opts: Options,
    ) -> Result<Self, Error> {
        let certs = CertificateDer::pem_slice_iter(cert_pem.as_bytes())
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| err(format!("certificate PEM: {e}")))?;
        if certs.is_empty() {
            return Err(err("certificate PEM: no certificate"));
        }
        let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes())
            .map_err(|e| err(format!("private key PEM: {e}")))?;

        // ring is the rustls provider that builds for wasm32-unknown-unknown; it is deprecated in
        // rustls 0.23.48+ only because it lacks post-quantum key exchange (X25519 is used instead).
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut tls = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| err(format!("rustls versions: {e}")))?
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .map_err(|e| err(format!("rustls certificate: {e}")))?;
        tls.alpn_protocols = vec![b"h3".to_vec()];
        let quic_tls =
            QuicServerConfig::try_from(tls).map_err(|e| err(format!("quic tls: {e}")))?;

        let mut transport = TransportConfig::default();
        transport
            .max_idle_timeout(Some(
                VarInt::from_u64(opts.idle_timeout_ms)
                    .map_err(|_| err("idle timeout"))?
                    .into(),
            ))
            .initial_mtu(opts.max_udp_payload)
            .min_mtu(opts.max_udp_payload)
            // Spectrum drops fragmented UDP; never probe above the configured payload size.
            .mtu_discovery_config(None)
            .datagram_receive_buffer_size(Some(1024 * 1024))
            .datagram_send_buffer_size(1024 * 1024)
            .max_concurrent_bidi_streams(VarInt::from_u32(100))
            .max_concurrent_uni_streams(VarInt::from_u32(100))
            // RFC 9002's 333 ms default makes the server wait ~1 s to resend a lost ServerHello
            // while Chrome probes every few ms; 100 ms is closer to RTTs via a Cloudflare edge.
            .initial_rtt(Duration::from_millis(100));
        let mut server_config = ServerConfig::with_crypto(Arc::new(quic_tls));
        server_config.transport_config(Arc::new(transport));
        server_config.migration(false);
        let server_config = Arc::new(server_config);

        let endpoint = Endpoint::new(
            Arc::new(EndpointConfig::default()),
            Some(server_config.clone()),
            false,
            None,
        );
        let remote = remote
            .and_then(|r| r.parse::<SocketAddr>().ok())
            .unwrap_or(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 4433));

        Ok(Self {
            endpoint,
            server_config,
            conn: None,
            remote,
            base: Instant::now(),
            base_ms: now_ms,
            outgoing: VecDeque::new(),
            events: VecDeque::new(),
            dropped_events: 0,
            in_streams: HashMap::new(),
            out_streams: HashMap::new(),
            sessions: HashMap::new(),
            paused: HashSet::new(),
            pending_close: None,
            control_opened: false,
            max_udp_payload: opts.max_udp_payload as usize,
        })
    }

    fn instant(&self, now_ms: f64) -> Instant {
        let delta = (now_ms - self.base_ms).max(0.0);
        self.base + Duration::from_secs_f64(delta / 1000.0)
    }

    fn ms(&self, t: Instant) -> f64 {
        self.base_ms + t.saturating_duration_since(self.base).as_secs_f64() * 1000.0
    }

    fn emit(&mut self, ev: Event) {
        // Only diagnostics may be dropped; data and close events are bounded by flow control.
        if matches!(ev, Event::Log(_)) && self.events.len() >= MAX_QUEUED_EVENTS {
            self.dropped_events += 1;
            return;
        }
        self.events.push_back(ev);
    }

    fn log(&mut self, msg: impl Into<String>) {
        self.emit(Event::Log(msg.into()));
    }

    pub fn poll_event(&mut self) -> Option<Event> {
        self.events.pop_front()
    }

    pub fn has_connection(&self) -> bool {
        self.conn.is_some()
    }

    pub fn handle_datagram(&mut self, now_ms: f64, data: &[u8]) {
        let now = self.instant(now_ms);
        let mut buf = Vec::new();
        let event = self.endpoint.handle(
            now,
            self.remote,
            None,
            None,
            BytesMut::from(data),
            &mut buf,
        );
        match event {
            Some(DatagramEvent::NewConnection(incoming)) => {
                if self.conn.is_some() {
                    // One QUIC connection per UDP flow in this MVP.
                    let t = self.endpoint.refuse(incoming, &mut buf);
                    self.outgoing.push_back(buf[..t.size].to_vec());
                    self.log("refused a second QUIC connection on the same UDP flow");
                } else {
                    let server_config = self.server_config.clone();
                    match self.endpoint.accept(incoming, now, &mut buf, Some(server_config)) {
                        Ok((ch, conn)) => {
                            self.conn = Some((ch, conn));
                            self.log(format!("quic: Initial accepted ({} B datagram)", data.len()));
                        }
                        Err(e) => {
                            if let Some(t) = e.response {
                                self.outgoing.push_back(buf[..t.size].to_vec());
                            }
                            self.log(format!("quic: accept failed: {}", e.cause));
                        }
                    }
                }
            }
            Some(DatagramEvent::ConnectionEvent(ch, ev)) => {
                if let Some((own, conn)) = self.conn.as_mut() {
                    if *own == ch {
                        conn.handle_event(ev);
                    }
                }
            }
            Some(DatagramEvent::Response(t)) => {
                self.outgoing.push_back(buf[..t.size].to_vec());
            }
            None => {}
        }
        self.process();
        self.maybe_close(now_ms);
    }

    pub fn handle_timeout(&mut self, now_ms: f64) {
        let now = self.instant(now_ms);
        if let Some((_, conn)) = self.conn.as_mut() {
            conn.handle_timeout(now);
        }
        self.process();
        self.maybe_close(now_ms);
    }

    /// Absolute deadline on the caller's clock, if a timer is armed.
    pub fn poll_timeout(&mut self) -> Option<f64> {
        let conn = self.conn.as_mut()?.1.poll_timeout();
        let close = self.pending_close.as_ref().map(|(d, ..)| *d);
        let t = match (conn, close) {
            (Some(a), Some(b)) => a.min(b),
            (a, b) => a.or(b)?,
        };
        Some(self.ms(t))
    }

    /// Next UDP payload to send, one datagram at a time.
    pub fn poll_transmit(&mut self, now_ms: f64) -> Option<Vec<u8>> {
        if let Some(d) = self.outgoing.pop_front() {
            return Some(d);
        }
        let now = self.instant(now_ms);
        let mut buf = Vec::with_capacity(self.max_udp_payload);
        let t = self.conn.as_mut()?.1.poll_transmit(now, 1, &mut buf)?;
        let out = buf[..t.size].to_vec();
        self.process();
        Some(out)
    }

    fn process(&mut self) {
        loop {
            let Some((ch, conn)) = self.conn.as_mut() else { return };
            let ch = *ch;
            let mut progressed = false;
            while let Some(ev) = conn.poll_endpoint_events() {
                progressed = true;
                if let Some(back) = self.endpoint.handle_event(ch, ev) {
                    conn.handle_event(back);
                }
            }
            let mut app = Vec::new();
            while let Some(ev) = conn.poll() {
                app.push(ev);
            }
            if !app.is_empty() {
                progressed = true;
            }
            for ev in app {
                self.on_conn_event(ev);
            }
            let drained = self.conn.as_ref().is_some_and(|(_, c)| c.is_drained());
            if drained {
                self.conn = None;
                self.log("quic: connection drained");
                return;
            }
            if !progressed {
                return;
            }
        }
    }

    fn on_conn_event(&mut self, ev: quinn_proto::Event) {
        use quinn_proto::Event as E;
        match ev {
            E::HandshakeDataReady => self.log("tls: ClientHello processed"),
            E::Connected => {
                let (alpn, server_name) = self
                    .conn
                    .as_ref()
                    .and_then(|(_, c)| c.crypto_session().handshake_data())
                    .and_then(|d| d.downcast::<HandshakeData>().ok())
                    .map(|d| {
                        (
                            d.protocol.map(|p| String::from_utf8_lossy(&p).into_owned()).unwrap_or_default(),
                            d.server_name.unwrap_or_default(),
                        )
                    })
                    .unwrap_or_default();
                self.emit(Event::Connected { alpn, server_name });
                self.open_control_stream();
                self.accept_streams();
            }
            E::ConnectionLost { reason } => {
                self.emit(Event::Closed { reason: reason.to_string() });
            }
            E::Stream(StreamEvent::Opened { .. }) => self.accept_streams(),
            E::Stream(StreamEvent::Readable { id }) => self.read_stream(id),
            E::Stream(StreamEvent::Writable { id }) => self.flush_stream(id),
            E::Stream(StreamEvent::Finished { id }) => {
                self.out_streams.remove(&id);
            }
            E::Stream(StreamEvent::Stopped { id, error_code }) => {
                self.out_streams.remove(&id);
                // RFC 9000 §3.5: answer STOP_SENDING with RESET_STREAM; quinn does not do it itself.
                if let Some(conn) = self.conn_mut() {
                    let _ = conn.send_stream(id).reset(error_code);
                }
                self.emit(Event::StreamStopped { stream: id.into(), code: wt_code(error_code.into_inner()) });
            }
            E::Stream(StreamEvent::Available { .. }) => {}
            E::DatagramReceived => self.recv_datagrams(),
            E::DatagramsUnblocked => {}
        }
    }

    fn conn_mut(&mut self) -> Option<&mut quinn_proto::Connection> {
        self.conn.as_mut().map(|(_, c)| c)
    }

    fn open_control_stream(&mut self) {
        if self.control_opened {
            return;
        }
        let Some(conn) = self.conn_mut() else { return };
        let Some(id) = conn.streams().open(Dir::Uni) else {
            self.log("h3: cannot open control stream");
            return;
        };
        self.control_opened = true;
        let mut settings = Settings::default();
        settings.enable_webtransport(1);
        let mut buf = BytesMut::new();
        settings.encode(&mut buf);
        self.queue_write(id, buf.freeze());
        self.log("h3: control stream opened, SETTINGS sent");
    }

    fn accept_streams(&mut self) {
        for dir in [Dir::Bi, Dir::Uni] {
            loop {
                let Some(conn) = self.conn_mut() else { return };
                let Some(id) = conn.streams().accept(dir) else { break };
                self.in_streams.insert(
                    id,
                    InStream::new(InKind::Unknown, dir == Dir::Bi),
                );
                self.read_stream(id);
            }
        }
    }

    /// Stops pulling data off a WebTransport stream so QUIC flow control pushes back on the peer.
    pub fn stream_pause(&mut self, stream: u64, paused: bool) -> Result<(), Error> {
        let id = stream_id(stream)?;
        if paused {
            self.paused.insert(id);
        } else if self.paused.remove(&id) {
            self.read_stream(id);
        }
        Ok(())
    }

    fn read_stream(&mut self, id: StreamId) {
        if self.paused.contains(&id) {
            return;
        }
        let Some(conn) = self.conn.as_mut().map(|(_, c)| c) else { return };
        let mut data = Vec::<Bytes>::new();
        let mut fin = false;
        let mut reset = None;
        {
            let mut recv = conn.recv_stream(id);
            let mut chunks = match recv.read(true) {
                Ok(c) => c,
                Err(_) => return,
            };
            loop {
                match chunks.next(usize::MAX) {
                    Ok(Some(Chunk { bytes, .. })) => data.push(bytes),
                    Ok(None) => {
                        fin = true;
                        break;
                    }
                    Err(ReadError::Blocked) => break,
                    Err(ReadError::Reset(code)) => {
                        reset = Some(code.into_inner());
                        break;
                    }
                }
            }
            let _ = chunks.finalize();
        }
        if let Some(code) = reset {
            let removed = self.in_streams.remove(&id);
            if removed.is_some_and(|s| matches!(s.kind, InKind::Connect { .. })) {
                // A reset CONNECT stream terminates the session.
                self.close_session_state(id.into(), 0, format!("CONNECT stream reset (0x{code:x})"));
                self.finish_stream_internal(id);
            } else {
                self.emit(Event::StreamReset { stream: id.into(), code: wt_code(code) });
            }
            return;
        }
        for d in data {
            self.on_stream_bytes(id, d, false);
        }
        if fin {
            self.on_stream_bytes(id, Bytes::new(), true);
        }
    }

    fn on_stream_bytes(&mut self, id: StreamId, data: Bytes, fin: bool) {
        let Some(st) = self.in_streams.get_mut(&id) else { return };
        if fin {
            st.fin = true;
        }
        match st.kind {
            InKind::WtBi | InKind::WtUni => {
                if !data.is_empty() || fin {
                    self.emit(Event::StreamData { stream: id.into(), data, fin });
                }
                if fin {
                    self.in_streams.remove(&id);
                }
                return;
            }
            InKind::Ignored => {
                if fin {
                    self.in_streams.remove(&id);
                }
                return;
            }
            _ => {}
        }
        st.buf.extend_from_slice(&data);
        if st.buf.len() + st.capsules.len() > MAX_HEADER_BUFFER {
            let was_session = matches!(st.kind, InKind::Connect { requested: true });
            st.kind = InKind::Ignored;
            st.buf.clear();
            st.capsules.clear();
            self.log(format!("h3: stream {id} exceeded header buffer, ignoring"));
            if let Some(conn) = self.conn_mut() {
                let _ = conn.recv_stream(id).stop(VarInt::from_u32(H3_EXCESSIVE_LOAD));
            }
            if was_session {
                self.close_session_state(id.into(), 0, "CONNECT stream overflow".to_string());
                self.finish_stream_internal(id);
            }
            return;
        }
        self.parse_stream(id);
    }

    fn parse_stream(&mut self, id: StreamId) {
        loop {
            let Some(st) = self.in_streams.get_mut(&id) else { return };
            match st.kind {
                InKind::Unknown => {
                    let mut cur = &st.buf[..];
                    let Some(typ) = read_varint(&mut cur) else { return };
                    if st.bidi {
                        if typ == 0x41 {
                            let Some(session) = read_varint(&mut cur) else { return };
                            let consumed = st.buf.len() - cur.len();
                            st.buf.advance(consumed);
                            st.kind = InKind::WtBi;
                            let rest = st.buf.split().freeze();
                            let fin = st.fin;
                            self.open_wt_stream(id, session, true, rest, fin);
                            return;
                        }
                        st.kind = InKind::Connect { requested: false };
                        continue;
                    }
                    let consumed = st.buf.len() - cur.len();
                    match typ {
                        0x00 => {
                            st.buf.advance(consumed);
                            st.kind = InKind::Control;
                        }
                        0x02 | 0x03 => {
                            st.buf.clear();
                            st.kind = InKind::Ignored;
                        }
                        0x54 => {
                            let Some(session) = read_varint(&mut cur) else { return };
                            let consumed = st.buf.len() - cur.len();
                            st.buf.advance(consumed);
                            st.kind = InKind::WtUni;
                            let rest = st.buf.split().freeze();
                            let fin = st.fin;
                            self.open_wt_stream(id, session, false, rest, fin);
                            return;
                        }
                        _ => {
                            st.buf.clear();
                            st.kind = InKind::Ignored;
                            if let Some(conn) = self.conn_mut() {
                                let _ = conn.recv_stream(id).stop(VarInt::from_u32(H3_STREAM_CREATION_ERROR));
                            }
                            return;
                        }
                    }
                }
                InKind::Control => {
                    let Some((typ, hdr, len)) = peek_frame(&st.buf) else { return };
                    let payload = st.buf.split_to(hdr + len).freeze().slice(hdr..);
                    if typ == 0x04 {
                        let text = describe_settings(&payload);
                        self.emit(Event::PeerSettings(text));
                    }
                }
                InKind::Connect { requested: false } => {
                    let Some((typ, hdr, len)) = peek_frame(&st.buf) else { return };
                    let frame = st.buf.split_to(hdr + len).freeze();
                    if typ != 0x01 {
                        continue; // GREASE or unknown frames before HEADERS are skipped.
                    }
                    st.kind = InKind::Connect { requested: true };
                    match ConnectRequest::decode(&mut frame.clone()) {
                        Ok(req) => {
                            let session: u64 = id.into();
                            let origin = req
                                .headers
                                .get("origin")
                                .and_then(|v| v.to_str().ok())
                                .unwrap_or_default()
                                .to_string();
                            self.sessions.insert(session, SessionState::Requested);
                            self.emit(Event::SessionRequest { session, url: req.url.to_string(), origin });
                        }
                        Err(e) => {
                            self.log(format!("h3: bad CONNECT on stream {id}: {e}"));
                            self.respond(id, 400, true);
                        }
                    }
                }
                InKind::Connect { requested: true } => {
                    let session: u64 = id.into();
                    // Capsules travel inside HTTP/3 DATA frames (RFC 9297 §3.2); other frames are skipped.
                    while let Some((typ, hdr, len)) = peek_frame(&st.buf) {
                        let frame = st.buf.split_to(hdr + len);
                        if typ == 0x00 {
                            st.capsules.extend_from_slice(&frame[hdr..]);
                        }
                    }
                    let mut close = None;
                    let mut bad = None;
                    while !st.capsules.is_empty() {
                        let mut cur = &st.capsules[..];
                        match Capsule::decode(&mut cur) {
                            Ok(cap) => {
                                let consumed = st.capsules.len() - cur.len();
                                st.capsules.advance(consumed);
                                if let Capsule::CloseWebTransportSession { code, reason } = cap {
                                    close = Some((code, reason));
                                }
                            }
                            Err(CapsuleError::UnexpectedEnd | CapsuleError::VarInt(_))
                                if !capsule_complete(&st.capsules) =>
                            {
                                break;
                            }
                            Err(e) => {
                                st.capsules.clear();
                                bad = Some(e.to_string());
                                break;
                            }
                        }
                    }
                    let fin = st.fin;
                    if let Some(e) = bad {
                        self.log(format!("h3: capsule error on session {session}: {e}"));
                        if let Some(st) = self.in_streams.get_mut(&id) {
                            st.kind = InKind::Ignored;
                        }
                        if let Some(conn) = self.conn_mut() {
                            let _ = conn.recv_stream(id).stop(VarInt::from_u32(H3_GENERAL_PROTOCOL_ERROR));
                        }
                        self.close_session_state(session, 0, "malformed capsule".to_string());
                        self.finish_stream_internal(id);
                        return;
                    }
                    if let Some((code, reason)) = close {
                        self.close_session_state(session, code, reason);
                        self.finish_stream_internal(id);
                    }
                    if fin {
                        self.in_streams.remove(&id);
                        self.close_session_state(session, 0, String::new());
                        self.finish_stream_internal(id);
                    }
                    return;
                }
                _ => return,
            }
        }
    }

    fn open_wt_stream(&mut self, id: StreamId, session: u64, bidi: bool, rest: Bytes, fin: bool) {
        if self.sessions.get(&session) != Some(&SessionState::Open) {
            self.log(format!("wt: stream {id} for unknown or closed session {session}"));
            if let Some(conn) = self.conn_mut() {
                let _ = conn.recv_stream(id).stop(VarInt::from_u32(H3_STREAM_CREATION_ERROR));
                if bidi {
                    let _ = conn.send_stream(id).reset(VarInt::from_u32(H3_STREAM_CREATION_ERROR));
                }
            }
            self.in_streams.remove(&id);
            return;
        }
        self.emit(Event::StreamOpened { session, stream: id.into(), bidi });
        if !rest.is_empty() || fin {
            self.emit(Event::StreamData { stream: id.into(), data: rest, fin });
        }
        if fin {
            self.in_streams.remove(&id);
        }
    }

    fn close_session_state(&mut self, session: u64, code: u32, reason: String) {
        if let Some(state) = self.sessions.get_mut(&session) {
            if *state != SessionState::Closed {
                *state = SessionState::Closed;
                self.emit(Event::SessionClosed { session, code, reason });
            }
        }
    }

    fn respond(&mut self, id: StreamId, status: u16, finish: bool) {
        let Ok(code) = web_transport_proto::http::StatusCode::from_u16(status) else { return };
        let mut buf = BytesMut::new();
        if let Err(e) = ConnectResponse::new(code).encode(&mut buf) {
            self.log(format!("h3: response encode failed: {e}"));
            return;
        }
        self.queue_write(id, buf.freeze());
        if finish {
            self.finish_stream_internal(id);
        }
    }

    pub fn accept_session(&mut self, session: u64) -> Result<(), Error> {
        match self.sessions.get_mut(&session) {
            Some(state @ SessionState::Requested) => *state = SessionState::Open,
            _ => return Err(err(format!("no pending session {session}"))),
        }
        self.pending_close = None;
        let id = stream_id(session)?;
        self.respond(id, 200, false);
        self.log(format!("h3: CONNECT accepted on stream {session}, 200 sent"));
        Ok(())
    }

    pub fn reject_session(&mut self, session: u64, status: u16) -> Result<(), Error> {
        match self.sessions.get_mut(&session) {
            Some(state @ SessionState::Requested) => *state = SessionState::Closed,
            _ => return Err(err(format!("no pending session {session}"))),
        }
        let id = stream_id(session)?;
        self.respond(id, status, true);
        Ok(())
    }

    pub fn close_session(&mut self, session: u64, code: u32, reason: &str) -> Result<(), Error> {
        if self.sessions.get(&session) != Some(&SessionState::Open) {
            return Err(err(format!("session {session} is not open")));
        }
        let id = stream_id(session)?;
        let mut capsule = BytesMut::new();
        Capsule::CloseWebTransportSession { code, reason: reason.to_string() }.encode(&mut capsule);
        let mut buf = BytesMut::with_capacity(capsule.len() + 9);
        write_varint(&mut buf, 0x00); // DATA frame
        write_varint(&mut buf, capsule.len() as u64);
        buf.extend_from_slice(&capsule);
        self.queue_write(id, buf.freeze());
        self.finish_stream_internal(id);
        self.close_session_state(session, code, reason.to_string());
        Ok(())
    }

    fn recv_datagrams(&mut self) {
        loop {
            let Some(conn) = self.conn_mut() else { return };
            let Some(mut d) = conn.datagrams().recv() else { return };
            let mut cur = &d[..];
            let Some(quarter) = read_varint(&mut cur) else { continue };
            let consumed = d.len() - cur.len();
            let session = quarter * 4;
            if self.sessions.get(&session) != Some(&SessionState::Open) {
                continue;
            }
            d.advance(consumed);
            self.emit(Event::Datagram { session, data: d });
        }
    }

    pub fn send_datagram(&mut self, session: u64, data: &[u8]) -> Result<(), Error> {
        if self.sessions.get(&session) != Some(&SessionState::Open) {
            return Err(err(format!("session {session} is not open")));
        }
        let conn = self.conn_mut().ok_or_else(|| err("no connection"))?;
        let mut buf = BytesMut::with_capacity(data.len() + 8);
        write_varint(&mut buf, session / 4);
        buf.extend_from_slice(data);
        let max = conn.datagrams().max_size();
        conn.datagrams().send(buf.freeze(), true).map_err(|e| match e {
            SendDatagramError::TooLarge => err(format!(
                "datagram too large: {} B payload, max QUIC datagram {:?} B",
                data.len(),
                max
            )),
            other => err(format!("datagram: {other}")),
        })
    }

    pub fn max_datagram_payload(&mut self) -> Option<usize> {
        self.conn_mut()?.datagrams().max_size().map(|m| m.saturating_sub(8))
    }

    /// Queues up to the per-stream limit and returns how many bytes were accepted.
    /// When fewer than `data.len()`, a `StreamWritable` event follows once there is room.
    pub fn stream_write(&mut self, stream: u64, data: &[u8]) -> Result<usize, Error> {
        let id = stream_id(stream)?;
        let out = self.out_streams.entry(id).or_default();
        if out.finish_requested {
            return Err(err(format!("stream {stream} already finished")));
        }
        let room = STREAM_SEND_LIMIT.saturating_sub(out.pending_len);
        let n = room.min(data.len());
        if n < data.len() {
            out.app_blocked = true;
        }
        if n > 0 {
            out.pending.push_back(Bytes::copy_from_slice(&data[..n]));
            out.pending_len += n;
        }
        self.flush_stream(id);
        Ok(n)
    }

    pub fn stream_finish(&mut self, stream: u64) -> Result<(), Error> {
        let id = stream_id(stream)?;
        self.finish_stream_internal(id);
        Ok(())
    }

    pub fn stream_reset(&mut self, stream: u64, code: u32) -> Result<(), Error> {
        let id = stream_id(stream)?;
        self.out_streams.remove(&id);
        let h3 = web_transport_proto::error_to_http3(code);
        if let Some(conn) = self.conn_mut() {
            let _ = conn.send_stream(id).reset(VarInt::from_u64(h3).map_err(|_| err("code"))?);
        }
        Ok(())
    }

    /// Opens a server-initiated bidirectional WebTransport stream.
    pub fn open_bi(&mut self, session: u64) -> Result<u64, Error> {
        if self.sessions.get(&session) != Some(&SessionState::Open) {
            return Err(err(format!("session {session} is not open")));
        }
        let conn = self.conn_mut().ok_or_else(|| err("no connection"))?;
        let id = conn.streams().open(Dir::Bi).ok_or_else(|| err("stream limit reached"))?;
        let mut buf = BytesMut::new();
        write_varint(&mut buf, 0x41);
        write_varint(&mut buf, session);
        self.queue_write(id, buf.freeze());
        self.in_streams.insert(
            id,
            InStream::new(InKind::WtBi, true),
        );
        Ok(id.into())
    }

    /// Closes the connection once every stream has delivered its queued data and FIN (or after
    /// a grace period), so a closing session's capsule and final stream bytes reach the peer.
    /// Bytes still queued on the JS side are not waited for; WebTransport does not promise
    /// delivery after a session closes.
    pub fn close_when_flushed(&mut self, now_ms: f64, code: u32, reason: &str) {
        let deadline = self.instant(now_ms) + CLOSE_FLUSH_TIMEOUT;
        self.pending_close = Some((deadline, code, reason.to_string()));
        self.maybe_close(now_ms);
    }

    fn maybe_close(&mut self, now_ms: f64) {
        let Some((deadline, ..)) = self.pending_close else { return };
        let flushed = self.out_streams.values().all(|o| o.pending.is_empty() && !o.finish_requested);
        if flushed || self.instant(now_ms) >= deadline {
            if let Some((_, code, reason)) = self.pending_close.take() {
                self.close(now_ms, code, &reason);
            }
        }
    }

    pub fn close(&mut self, now_ms: f64, code: u32, reason: &str) {
        let now = self.instant(now_ms);
        if let Some(conn) = self.conn_mut() {
            conn.close(now, VarInt::from_u32(code), Bytes::copy_from_slice(reason.as_bytes()));
        }
        self.process();
    }

    pub fn stats(&self) -> String {
        match self.conn.as_ref() {
            None => format!("no connection; dropped_events={}", self.dropped_events),
            Some((_, c)) => {
                let s = c.stats();
                format!(
                    "rtt_ms={:.2} udp_tx={}/{}B udp_rx={}/{}B lost_packets={} cwnd={} mtu={} dropped_events={}",
                    c.rtt().as_secs_f64() * 1000.0,
                    s.udp_tx.datagrams,
                    s.udp_tx.bytes,
                    s.udp_rx.datagrams,
                    s.udp_rx.bytes,
                    s.path.lost_packets,
                    s.path.cwnd,
                    c.current_mtu(),
                    self.dropped_events
                )
            }
        }
    }

    fn queue_write(&mut self, id: StreamId, data: Bytes) {
        let out = self.out_streams.entry(id).or_default();
        out.pending_len += data.len();
        out.pending.push_back(data);
        self.flush_stream(id);
    }

    fn finish_stream_internal(&mut self, id: StreamId) {
        self.out_streams.entry(id).or_default().finish_requested = true;
        self.flush_stream(id);
    }

    fn flush_stream(&mut self, id: StreamId) {
        let Some((_, conn)) = self.conn.as_mut() else { return };
        let Some(out) = self.out_streams.get_mut(&id) else { return };
        let mut stopped = None;
        while let Some(front) = out.pending.front_mut() {
            match conn.send_stream(id).write(front) {
                Ok(n) => {
                    out.pending_len -= n;
                    if n == front.len() {
                        out.pending.pop_front();
                    } else {
                        // quinn only schedules a Writable event after a write returns Blocked.
                        front.advance(n);
                    }
                }
                Err(WriteError::Blocked) => break,
                Err(WriteError::Stopped(code)) => {
                    stopped = Some(wt_code(code.into_inner()));
                    out.pending.clear();
                    out.pending_len = 0;
                    break;
                }
                Err(WriteError::ClosedStream) => {
                    out.pending.clear();
                    out.pending_len = 0;
                    break;
                }
            }
        }
        if out.pending.is_empty() && out.finish_requested && !out.finished {
            out.finished = true;
            // Err means the stream is already finished, stopped or reset: nothing is left to send.
            if conn.send_stream(id).finish().is_err() {
                out.finish_requested = false;
            }
        }
        let notify = out.app_blocked && out.pending_len < STREAM_SEND_LIMIT / 2;
        if notify {
            out.app_blocked = false;
        }
        if let Some(code) = stopped {
            self.emit(Event::StreamStopped { stream: id.into(), code });
        }
        if notify {
            self.emit(Event::StreamWritable { stream: id.into() });
        }
    }
}

/// Maps an HTTP/3 stream error code back to the WebTransport application code when in range.
fn wt_code(h3: u64) -> u64 {
    web_transport_proto::error_from_http3(h3).map(u64::from).unwrap_or(h3)
}

fn stream_id(v: u64) -> Result<StreamId, Error> {
    VarInt::from_u64(v).map(StreamId::from).map_err(|_| err(format!("bad stream id {v}")))
}

fn read_varint(cur: &mut &[u8]) -> Option<u64> {
    let first = *cur.first()?;
    let len = 1usize << (first >> 6);
    if cur.len() < len {
        return None;
    }
    let mut v = (first & 0x3f) as u64;
    for b in &cur[1..len] {
        v = (v << 8) | *b as u64;
    }
    *cur = &cur[len..];
    Some(v)
}

fn write_varint(buf: &mut BytesMut, v: u64) {
    if v < 1 << 6 {
        buf.put_u8(v as u8);
    } else if v < 1 << 14 {
        buf.put_u16(0x4000 | v as u16);
    } else if v < 1 << 30 {
        buf.put_u32(0x8000_0000 | v as u32);
    } else {
        buf.put_u64(0xc000_0000_0000_0000 | v);
    }
}

/// Returns (frame type, header length, payload length) once the whole frame is buffered.
fn peek_frame(buf: &[u8]) -> Option<(u64, usize, usize)> {
    let mut cur = buf;
    let typ = read_varint(&mut cur)?;
    let len = usize::try_from(read_varint(&mut cur)?).ok()?;
    let hdr = buf.len() - cur.len();
    if cur.len() < len {
        return None;
    }
    Some((typ, hdr, len))
}

/// True when the buffer holds a whole capsule by its declared length, even if decoding it failed.
fn capsule_complete(buf: &[u8]) -> bool {
    let mut cur = buf;
    let (Some(_typ), Some(len)) = (read_varint(&mut cur), read_varint(&mut cur)) else { return false };
    usize::try_from(len).is_ok_and(|len| cur.len() >= len)
}

fn describe_settings(payload: &[u8]) -> String {
    let mut cur = payload;
    let mut parts = Vec::new();
    while !cur.is_empty() {
        let (Some(id), Some(v)) = (read_varint(&mut cur), read_varint(&mut cur)) else { break };
        let grease = id >= 0x21 && (id - 0x21) % 0x1f == 0;
        if !grease {
            parts.push(format!("0x{id:x}={v}"));
        }
    }
    parts.join(" ")
}
