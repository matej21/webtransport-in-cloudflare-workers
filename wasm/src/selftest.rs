//! In-memory QUIC + TLS 1.3 handshake between a quinn-proto client and `Server`, with no network.
//! It checks the crypto provider, entropy, clock and certificate loading in whatever runtime
//! hosts the module (used by the deployed worker, where the UDP path needs Spectrum).

use std::net::SocketAddr;
use std::sync::Arc;

use bytes::BytesMut;
use quinn_proto::crypto::rustls::QuicClientConfig;
use quinn_proto::{ClientConfig, DatagramEvent, Endpoint, EndpointConfig};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::CertificateDer;
use web_time::Instant;

use crate::server::{Error, Event, Options, Server};

pub struct Report {
    pub rounds: u32,
    pub client_to_server_datagrams: u32,
    pub server_to_client_datagrams: u32,
    pub client_connected: bool,
    pub server_alpn: Option<String>,
}

pub fn handshake(cert_pem: &str, key_pem: &str, server_name: &str, now_ms: f64) -> Result<Report, Error> {
    let fail = |m: String| Error(m);
    let mut server = Server::new(
        cert_pem,
        key_pem,
        Some("192.0.2.1:50000"),
        now_ms,
        Options { idle_timeout_ms: 30_000, max_udp_payload: 1200 },
    )?;

    let mut roots = rustls::RootCertStore::empty();
    for cert in CertificateDer::pem_slice_iter(cert_pem.as_bytes()) {
        roots
            .add(cert.map_err(|e| fail(format!("certificate PEM: {e}")))?)
            .map_err(|e| fail(format!("root store: {e}")))?;
    }
    // Same provider as the server; see the note in server.rs.
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| fail(format!("rustls versions: {e}")))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let quic_tls = QuicClientConfig::try_from(tls).map_err(|e| fail(format!("quic tls: {e}")))?;

    let mut client = Endpoint::new(Arc::new(EndpointConfig::default()), None, false, None);
    let server_addr: SocketAddr = "198.51.100.1:4433".parse().map_err(|_| fail("addr".into()))?;
    let now = Instant::now();
    let (ch, mut conn) = client
        .connect(now, ClientConfig::new(Arc::new(quic_tls)), server_addr, server_name)
        .map_err(|e| fail(format!("client connect: {e}")))?;

    let mut report = Report {
        rounds: 0,
        client_to_server_datagrams: 0,
        server_to_client_datagrams: 0,
        client_connected: false,
        server_alpn: None,
    };
    let mut buf = Vec::new();
    while report.rounds < 32 && !(report.client_connected && report.server_alpn.is_some()) {
        report.rounds += 1;
        while let Some(t) = conn.poll_transmit(now, 1, &mut buf) {
            report.client_to_server_datagrams += 1;
            server.handle_datagram(now_ms, &buf[..t.size]);
            buf.clear();
        }
        while let Some(d) = server.poll_transmit(now_ms) {
            report.server_to_client_datagrams += 1;
            if let Some(DatagramEvent::ConnectionEvent(_, ev)) =
                client.handle(now, server_addr, None, None, BytesMut::from(&d[..]), &mut buf)
            {
                conn.handle_event(ev);
            }
            buf.clear();
        }
        while let Some(ev) = conn.poll_endpoint_events() {
            if let Some(back) = client.handle_event(ch, ev) {
                conn.handle_event(back);
            }
        }
        while let Some(ev) = conn.poll() {
            match ev {
                quinn_proto::Event::Connected => report.client_connected = true,
                quinn_proto::Event::ConnectionLost { reason } => {
                    return Err(fail(format!("client lost connection: {reason}")));
                }
                _ => {}
            }
        }
        while let Some(ev) = server.poll_event() {
            if let Event::Connected { alpn, .. } = ev {
                report.server_alpn = Some(alpn);
            }
        }
    }
    if !report.client_connected || report.server_alpn.is_none() {
        return Err(fail(format!(
            "handshake incomplete after {} rounds (client connected: {}, server alpn: {:?})",
            report.rounds, report.client_connected, report.server_alpn
        )));
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    #[test]
    fn handshake_completes_with_h3_alpn() {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let cert = rcgen::CertificateParams::new(vec!["wt.test".to_string()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let r = super::handshake(&cert.pem(), &key.serialize_pem(), "wt.test", 0.0).unwrap();
        assert!(r.client_connected);
        assert_eq!(r.server_alpn.as_deref(), Some("h3"));
    }

    #[test]
    fn wrong_server_name_fails() {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let cert = rcgen::CertificateParams::new(vec!["wt.test".to_string()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        assert!(super::handshake(&cert.pem(), &key.serialize_pem(), "other.test", 0.0).is_err());
    }
}
