//! wasm-bindgen surface of the sans-I/O WebTransport server (see `server.rs`).

pub mod selftest;
pub mod server;

use wasm_bindgen::prelude::*;

#[wasm_bindgen]
extern "C" {
    #[wasm_bindgen(js_namespace = console, js_name = error)]
    fn console_error(s: &str);
}

#[wasm_bindgen(start)]
pub fn start() {
    std::panic::set_hook(Box::new(|info| console_error(&format!("wtquic panic: {info}"))));
}

/// One application event. `kind` selects which fields are meaningful.
#[wasm_bindgen(getter_with_clone)]
pub struct WtEvent {
    pub kind: String,
    pub session: u64,
    pub stream: u64,
    pub data: Vec<u8>,
    pub fin: bool,
    pub bidi: bool,
    pub code: u64,
    pub text: String,
}

impl WtEvent {
    fn new(kind: &str) -> Self {
        Self {
            kind: kind.to_string(),
            session: 0,
            stream: 0,
            data: Vec::new(),
            fin: false,
            bidi: false,
            code: 0,
            text: String::new(),
        }
    }
}

impl From<server::Event> for WtEvent {
    fn from(ev: server::Event) -> Self {
        use server::Event as E;
        match ev {
            E::Log(text) => WtEvent { text, ..WtEvent::new("log") },
            E::Connected { alpn, server_name } => {
                WtEvent { text: format!("alpn={alpn} sni={server_name}"), ..WtEvent::new("connected") }
            }
            E::PeerSettings(text) => WtEvent { text, ..WtEvent::new("peer-settings") },
            E::SessionRequest { session, url, origin } => {
                WtEvent { session, text: format!("{url} origin={origin}"), ..WtEvent::new("session-request") }
            }
            E::SessionClosed { session, code, reason } => {
                WtEvent { session, code: code.into(), text: reason, ..WtEvent::new("session-closed") }
            }
            E::Datagram { session, data } => {
                WtEvent { session, data: data.to_vec(), ..WtEvent::new("datagram") }
            }
            E::StreamOpened { session, stream, bidi } => {
                WtEvent { session, stream, bidi, ..WtEvent::new("stream-opened") }
            }
            E::StreamData { stream, data, fin } => {
                WtEvent { stream, data: data.to_vec(), fin, ..WtEvent::new("stream-data") }
            }
            E::StreamReset { stream, code } => WtEvent { stream, code, ..WtEvent::new("stream-reset") },
            E::StreamStopped { stream, code } => WtEvent { stream, code, ..WtEvent::new("stream-stopped") },
            E::StreamWritable { stream } => WtEvent { stream, ..WtEvent::new("stream-writable") },
            E::Closed { reason } => WtEvent { text: reason, ..WtEvent::new("closed") },
        }
    }
}

fn js_err(e: server::Error) -> JsError {
    JsError::new(&e.0)
}

#[wasm_bindgen]
pub struct WtServer {
    inner: server::Server,
}

#[wasm_bindgen]
impl WtServer {
    #[wasm_bindgen(constructor)]
    pub fn new(
        cert_pem: &str,
        key_pem: &str,
        remote: Option<String>,
        now_ms: f64,
        idle_timeout_ms: u32,
        max_udp_payload: u16,
    ) -> Result<WtServer, JsError> {
        let opts = server::Options { idle_timeout_ms: idle_timeout_ms.into(), max_udp_payload };
        let inner = server::Server::new(cert_pem, key_pem, remote.as_deref(), now_ms, opts).map_err(js_err)?;
        Ok(WtServer { inner })
    }

    pub fn handle_datagram(&mut self, now_ms: f64, data: &[u8]) {
        self.inner.handle_datagram(now_ms, data);
    }

    pub fn handle_timeout(&mut self, now_ms: f64) {
        self.inner.handle_timeout(now_ms);
    }

    pub fn poll_timeout(&mut self) -> Option<f64> {
        self.inner.poll_timeout()
    }

    pub fn poll_transmit(&mut self, now_ms: f64) -> Option<Vec<u8>> {
        self.inner.poll_transmit(now_ms)
    }

    pub fn poll_event(&mut self) -> Option<WtEvent> {
        self.inner.poll_event().map(WtEvent::from)
    }

    pub fn has_connection(&self) -> bool {
        self.inner.has_connection()
    }

    pub fn accept_session(&mut self, session: u64) -> Result<(), JsError> {
        self.inner.accept_session(session).map_err(js_err)
    }

    pub fn reject_session(&mut self, session: u64, status: u16) -> Result<(), JsError> {
        self.inner.reject_session(session, status).map_err(js_err)
    }

    pub fn close_session(&mut self, session: u64, code: u32, reason: &str) -> Result<(), JsError> {
        self.inner.close_session(session, code, reason).map_err(js_err)
    }

    pub fn send_datagram(&mut self, session: u64, data: &[u8]) -> Result<(), JsError> {
        self.inner.send_datagram(session, data).map_err(js_err)
    }

    pub fn max_datagram_payload(&mut self) -> Option<u32> {
        self.inner.max_datagram_payload().map(|n| n as u32)
    }

    pub fn stream_write(&mut self, stream: u64, data: &[u8]) -> Result<u32, JsError> {
        self.inner.stream_write(stream, data).map(|n| n as u32).map_err(js_err)
    }

    pub fn stream_pause(&mut self, stream: u64, paused: bool) -> Result<(), JsError> {
        self.inner.stream_pause(stream, paused).map_err(js_err)
    }

    pub fn stream_finish(&mut self, stream: u64) -> Result<(), JsError> {
        self.inner.stream_finish(stream).map_err(js_err)
    }

    pub fn stream_reset(&mut self, stream: u64, code: u32) -> Result<(), JsError> {
        self.inner.stream_reset(stream, code).map_err(js_err)
    }

    pub fn open_bi(&mut self, session: u64) -> Result<u64, JsError> {
        self.inner.open_bi(session).map_err(js_err)
    }

    pub fn close_when_flushed(&mut self, now_ms: f64, code: u32, reason: &str) {
        self.inner.close_when_flushed(now_ms, code, reason);
    }

    pub fn close(&mut self, now_ms: f64, code: u32, reason: &str) {
        self.inner.close(now_ms, code, reason);
    }

    pub fn stats(&self) -> String {
        self.inner.stats()
    }
}

/// In-memory QUIC + TLS 1.3 handshake against this server; returns a one-line summary.
#[wasm_bindgen]
pub fn selftest_handshake(cert_pem: &str, key_pem: &str, server_name: &str, now_ms: f64) -> Result<String, JsError> {
    let r = selftest::handshake(cert_pem, key_pem, server_name, now_ms).map_err(js_err)?;
    Ok(format!(
        "client_connected={} server_alpn={} rounds={} c2s={} s2c={}",
        r.client_connected,
        r.server_alpn.unwrap_or_default(),
        r.rounds,
        r.client_to_server_datagrams,
        r.server_to_client_datagrams
    ))
}
