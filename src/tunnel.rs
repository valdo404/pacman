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
