//! QUIC transport for the tunnel (RFC 9000 over UDP, same port number as the HTTP listener).
//!
//! The HT1 handshake and the frames are the same as on the WebSocket path, so `tunnel::run` serves both.
//! QUIC carries them on one bidirectional stream as 4-byte length-prefixed messages.
//!
//! Roaming: a QUIC connection is identified by connection IDs, not by the address. When the phone moves
//! to another network, its next packet arrives from a new address and quinn continues the same
//! connection (path migration), so the session and the shell survive without a new handshake.
//!
//! TLS: the certificate is self-signed and the phone does not check it. HT1 already authenticates the
//! host with its pinned static key (and the device with its own), so TLS only encrypts the transport.

use crate::state::AppState;
use crate::tunnel;
use anyhow::{Context, Result};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc;

/// ALPN for the Conn tunnel. A client that doesn't offer it is refused by QUIC itself.
pub const ALPN: &[u8] = b"conn/1";
const MAX_MSG: usize = 16 * 1024 * 1024;

fn server_config() -> Result<quinn::ServerConfig> {
    let ck = rcgen::generate_simple_self_signed(vec!["conn.invalid".into()]).context("certificate")?;
    let cert = rustls::pki_types::CertificateDer::from(ck.cert.der().to_vec());
    let key = rustls::pki_types::PrivatePkcs8KeyDer::from(ck.signing_key.serialize_der());
    let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(vec![cert], key.into())?;
    tls.alpn_protocols = vec![ALPN.to_vec()];
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls)?;
    let mut cfg = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    let mut transport = quinn::TransportConfig::default();
    transport.max_idle_timeout(Some(Duration::from_secs(30).try_into()?));
    transport.keep_alive_interval(Some(Duration::from_secs(5)));
    cfg.transport_config(Arc::new(transport));
    Ok(cfg)
}

/// Accept tunnels on UDP `addr` until the process exits.
pub async fn serve(state: AppState, addr: SocketAddr) -> Result<()> {
    let endpoint = quinn::Endpoint::server(server_config()?, addr).with_context(|| format!("binding QUIC {addr}"))?;
    tracing::info!("QUIC tunnel listening on {addr} (udp)");
    while let Some(incoming) = endpoint.accept().await {
        let st = state.clone();
        tokio::spawn(async move {
            match incoming.await {
                Ok(conn) => serve_conn(st, conn).await,
                Err(e) => tracing::debug!("quic handshake failed: {e}"),
            }
        });
    }
    Ok(())
}

async fn serve_conn(state: AppState, conn: quinn::Connection) {
    let Ok((send, recv)) = conn.accept_bi().await else { return };
    let peer = Some(conn.remote_address().ip());
    let code = serve_stream(state, send, recv, peer).await;
    // The tunnel's close code travels as the QUIC application error code (4403 = refused, 1000 = normal).
    conn.close(quinn::VarInt::from_u32(u32::from(code)), b"");
}

/// Bridge one QUIC stream to `tunnel::run`. Returns the close code.
async fn serve_stream(state: AppState, mut send: quinn::SendStream, mut recv: quinn::RecvStream, peer: Option<std::net::IpAddr>) -> u16 {
    let (in_tx, in_rx) = mpsc::channel::<Vec<u8>>(256);
    let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(256);
    let reader = tokio::spawn(async move {
        loop {
            let mut len = [0u8; 4];
            if recv.read_exact(&mut len).await.is_err() {
                break;
            }
            let n = u32::from_be_bytes(len) as usize;
            if n > MAX_MSG {
                break;
            }
            let mut buf = vec![0u8; n];
            if recv.read_exact(&mut buf).await.is_err() || in_tx.send(buf).await.is_err() {
                break;
            }
        }
    });
    let writer = tokio::spawn(async move {
        while let Some(b) = out_rx.recv().await {
            let len = (b.len() as u32).to_be_bytes();
            if send.write_all(&len).await.is_err() || send.write_all(&b).await.is_err() {
                break;
            }
        }
        let _ = send.finish();
        send
    });
    let code = tunnel::run(state, in_rx, out_tx, "quic", peer).await;
    reader.abort();
    if let Ok(send) = writer.await {
        // Give the peer a moment to read what we sent before the connection closes.
        let _ = tokio::time::timeout(Duration::from_secs(2), send.stopped()).await;
    }
    code
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ht1;

    /// Client: a real HT1 handshake over QUIC to a running daemon, then a request, a change of local
    /// address (the network switch), and a second request on the same connection.
    ///
    /// Run against an isolated daemon with a paired device:
    ///   CONN_QUIC_TEST_DIR=<dir with host.json and device.key> CONN_QUIC_TEST_ADDR=127.0.0.1:7498 \
    ///     cargo test quic_roams -- --ignored --nocapture
    #[tokio::test]
    #[ignore]
    async fn quic_roams_across_a_local_address_change() {
        use x25519_dalek::StaticSecret;

        let dir = std::path::PathBuf::from(std::env::var("CONN_QUIC_TEST_DIR").expect("CONN_QUIC_TEST_DIR"));
        let addr: SocketAddr = std::env::var("CONN_QUIC_TEST_ADDR").expect("CONN_QUIC_TEST_ADDR").parse().unwrap();
        let host: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(dir.join("host.json")).unwrap()).unwrap();
        let host_pub: [u8; 32] = unhex32(host["hostPub"].as_str().unwrap());
        let device_hex = std::fs::read_to_string(dir.join("device.key")).unwrap();
        let device = StaticSecret::from(unhex32(device_hex.trim()));

        // Client TLS: accept the host's self-signed certificate (HT1 authenticates the host).
        let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(insecure::NoVerify))
            .with_no_client_auth();
        tls.alpn_protocols = vec![ALPN.to_vec()];
        let qcrypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap();
        let client_cfg = quinn::ClientConfig::new(Arc::new(qcrypto));

        let mut ep = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        ep.set_default_client_config(client_cfg);
        let conn = ep.connect(addr, "conn.invalid").unwrap().await.expect("quic connect");
        let (mut send, mut recv) = conn.open_bi().await.unwrap();

        let (init, msg1) = ht1::initiate(device, host_pub, crate::config::now_ms());
        send_msg(&mut send, &msg1).await;
        let msg2 = read_msg(&mut recv).await;
        let (mut tx, mut rx, welcome) = init.finish(&msg2).expect("handshake");
        println!("welcome: {}", String::from_utf8_lossy(&welcome));

        let before = request(&mut send, &mut recv, &mut tx, &mut rx, 1, "/v1/state").await;
        assert_eq!(before, 200, "request before the address change");
        let local_before = ep.local_addr().unwrap();

        // The network switch: the same endpoint moves to a new UDP socket (new local port).
        let sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let local_after = sock.local_addr().unwrap();
        ep.rebind(sock).unwrap();

        let after = request(&mut send, &mut recv, &mut tx, &mut rx, 2, "/v1/state").await;
        assert_eq!(after, 200, "request after the address change must succeed on the same connection");
        println!("roamed: {local_before} -> {local_after}, connection {} kept", conn.stable_id());
        conn.close(0u32.into(), b"");
    }

    fn unhex32(s: &str) -> [u8; 32] {
        let v: Vec<u8> = (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect();
        v.try_into().expect("32 bytes")
    }

    async fn send_msg(send: &mut quinn::SendStream, m: &[u8]) {
        send.write_all(&(m.len() as u32).to_be_bytes()).await.unwrap();
        send.write_all(m).await.unwrap();
    }

    async fn read_msg(recv: &mut quinn::RecvStream) -> Vec<u8> {
        let mut len = [0u8; 4];
        recv.read_exact(&mut len).await.unwrap();
        let mut buf = vec![0u8; u32::from_be_bytes(len) as usize];
        recv.read_exact(&mut buf).await.unwrap();
        buf
    }

    async fn request(
        send: &mut quinn::SendStream,
        recv: &mut quinn::RecvStream,
        tx: &mut ht1::Half,
        rx: &mut ht1::Half,
        id: u64,
        path: &str,
    ) -> u64 {
        let frame = rmp_serde::to_vec_named(&serde_json::json!({ "t": "req", "id": id, "m": "GET", "p": path })).unwrap();
        send_msg(send, &tx.seal(&frame)).await;
        loop {
            let m = rx.open(&read_msg(recv).await).expect("frame opens");
            let v: serde_json::Value = rmp_serde::from_slice(&m).unwrap();
            if v["t"] == "res" && v["id"] == id {
                return v["s"].as_u64().unwrap();
            }
        }
    }

    mod insecure {
        use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
        use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
        use rustls::{DigitallySignedStruct, SignatureScheme};

        #[derive(Debug)]
        pub struct NoVerify;

        impl ServerCertVerifier for NoVerify {
            fn verify_server_cert(&self, _: &CertificateDer, _: &[CertificateDer], _: &ServerName, _: &[u8], _: UnixTime) -> Result<ServerCertVerified, rustls::Error> {
                Ok(ServerCertVerified::assertion())
            }
            fn verify_tls12_signature(&self, _: &[u8], _: &CertificateDer, _: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
                Ok(HandshakeSignatureValid::assertion())
            }
            fn verify_tls13_signature(&self, _: &[u8], _: &CertificateDer, _: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
                Ok(HandshakeSignatureValid::assertion())
            }
            fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
                rustls::crypto::ring::default_provider().signature_verification_algorithms.supported_schemes()
            }
        }
    }
}
