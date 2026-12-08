use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::ServerConfig;
use std::error::Error;

/// Reads the certificates of a PEM file (at least one).
pub fn load_certs(path: &str) -> Result<Vec<CertificateDer<'static>>, Box<dyn Error + Send + Sync>> {
    let certs = CertificateDer::pem_file_iter(path)
        .map_err(|e| format!("{path}: {e}"))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("{path}: {e}"))?;
    if certs.is_empty() {
        return Err(format!("{path}: no certificate found").into());
    }
    Ok(certs)
}

/// TLS configuration of the HTTPS listener (clients talk TLS to pacman itself).
pub fn create_tls_config(cert_path: &str, key_path: &str) -> Result<ServerConfig, Box<dyn Error + Send + Sync>> {
    let certs = load_certs(cert_path)?;
    let key = PrivateKeyDer::from_pem_file(key_path).map_err(|e| format!("{key_path}: {e}"))?;
    let mut config = ServerConfig::builder_with_provider(crate::upstream::crypto_provider())
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(certs, key)?;
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(config)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loads_pem_files_and_reports_errors() {
        let dir = std::env::temp_dir().join(format!("pacman-config-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let (cert_path, key_path, empty) = (dir.join("cert.pem"), dir.join("key.pem"), dir.join("empty.pem"));
        std::fs::write(&cert_path, cert.cert.pem()).unwrap();
        std::fs::write(&key_path, cert.signing_key.serialize_pem()).unwrap();
        std::fs::write(&empty, "").unwrap();
        let (c, k, e) = (cert_path.to_str().unwrap(), key_path.to_str().unwrap(), empty.to_str().unwrap());

        let config = create_tls_config(c, k).unwrap();
        assert_eq!(config.alpn_protocols, vec![b"http/1.1".to_vec()]);
        assert!(create_tls_config("/nonexistent.pem", k).unwrap_err().to_string().contains("/nonexistent.pem"));
        assert!(create_tls_config(e, k).unwrap_err().to_string().contains("no certificate"));
        assert!(create_tls_config(c, e).is_err());
        // a certificate is not a key
        assert!(create_tls_config(c, c).is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }
}
