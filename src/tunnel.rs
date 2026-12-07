//! `CONNECT` tunnels.

use crate::upstream::BoxedIo;
use hyper::upgrade::Upgraded;
use hyper_util::rt::TokioIo;
use tls_parser::{TlsCipherSuiteID, TlsExtension, TlsExtensionType, TlsMessage, TlsMessageHandshake, TlsVersion};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[derive(Debug)]
#[allow(dead_code)]
pub struct OwnedClientHello {
    pub version: TlsVersion,
    pub sni: Option<String>,
    pub alpn: Vec<Vec<u8>>,
    pub cipher_suites: Vec<TlsCipherSuiteID>,
    pub extensions: Vec<u16>,
}

/// Extracts the interesting fields of a TLS ClientHello record.
pub fn extract_tls_info(data: &[u8]) -> Option<OwnedClientHello> {
    let (_, record_header) = tls_parser::parse_tls_record_header(data).ok()?;
    if record_header.record_type != tls_parser::TlsRecordType::Handshake {
        return None;
    }

    let (_, msgs) = tls_parser::parse_tls_plaintext(data).ok()?;
    let msg = msgs.msg.first()?;

    let TlsMessage::Handshake(TlsMessageHandshake::ClientHello(hello)) = msg else {
        return None;
    };
    let mut owned = OwnedClientHello {
        version: hello.version,
        sni: None,
        alpn: Vec::new(),
        cipher_suites: hello.ciphers.to_vec(),
        extensions: Vec::new(),
    };

    if let Some(ext_data) = hello.ext {
        if let Ok((_, exts)) = tls_parser::parse_tls_extensions(ext_data) {
            for ext in exts {
                owned.extensions.push(TlsExtensionType::from(&ext).0);
                match ext {
                    TlsExtension::SNI(sni) => {
                        if let Some(name) = sni.first() {
                            owned.sni = String::from_utf8(name.1.to_vec()).ok();
                        }
                    }
                    TlsExtension::ALPN(alpn) => owned.alpn = alpn.iter().map(|p| p.to_vec()).collect(),
                    _ => {}
                }
            }
        }
    }
    Some(owned)
}

/// Pipes bytes between the client and the upstream stream until both sides are closed.
pub async fn tunnel(upgraded: Upgraded, mut upstream: BoxedIo, target: &str) -> std::io::Result<()> {
    let mut client = TokioIo::new(upgraded);

    // Peek at the first client packet to log the TLS server name.
    let mut first = vec![0u8; 16 * 1024];
    let n = client.read(&mut first).await?;
    if n > 0 && first[0] == 0x16 {
        if let Some(hello) = extract_tls_info(&first[..n]) {
            if hello.sni.as_deref().is_some_and(|sni| !target.starts_with(sni)) {
                tracing::warn!("CONNECT {target}: TLS server name {:?} differs from the tunnel target", hello.sni);
            }
            tracing::debug!("CONNECT {target}: {hello:?}");
        }
    }
    upstream.write_all(&first[..n]).await?;

    let (from_client, from_server) = tokio::io::copy_bidirectional(&mut client, &mut upstream).await?;
    tracing::debug!("tunnel {target} closed: {} bytes sent, {from_server} bytes received", from_client + n as u64);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    fn client_hello(server: &str, alpn: &[&[u8]]) -> Vec<u8> {
        let mut config =
            crate::upstream::client_config_builder().with_root_certificates(rustls::RootCertStore::empty()).with_no_client_auth();
        config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
        let name = rustls::pki_types::ServerName::try_from(server.to_string()).unwrap();
        let mut connection = rustls::ClientConnection::new(Arc::new(config), name).unwrap();
        let mut bytes = Vec::new();
        connection.write_tls(&mut bytes).unwrap();
        bytes
    }

    #[test]
    fn client_hello_fields() {
        let hello = extract_tls_info(&client_hello("www.example.com", &[b"h2", b"http/1.1"])).unwrap();
        assert_eq!(hello.sni.as_deref(), Some("www.example.com"));
        assert_eq!(hello.alpn, vec![b"h2".to_vec(), b"http/1.1".to_vec()]);
        assert!(!hello.cipher_suites.is_empty());
        assert!(hello.extensions.contains(&0)); // server_name

        // no SNI for IP addresses
        let hello = extract_tls_info(&client_hello("10.0.0.1", &[])).unwrap();
        assert_eq!(hello.sni, None);
        assert!(hello.alpn.is_empty());

        assert!(extract_tls_info(b"GET / HTTP/1.1\r\n\r\n").is_none());
        assert!(extract_tls_info(&[0x16, 3, 1]).is_none());
        // an alert record is not a handshake
        assert!(extract_tls_info(&[0x15, 3, 3, 0, 2, 2, 40]).is_none());
    }
}
