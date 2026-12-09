//! HTTP clients for outbound requests.

/// A reqwest client builder on rustls with the host's root certificates.
///
/// reqwest uses native-tls whenever any crate in the build enables its default
/// features (`ssi-status` does), so rustls is selected here explicitly. rustls
/// checks every path with rustls-webpki, which rejects the distrusted emSign
/// intermediates (RUSTSEC-2026-0382) even when the host still trusts their root.
/// The roots are the host's (`SSL_CERT_FILE`/`SSL_CERT_DIR` first), so private
/// CAs keep working.
#[cfg(not(target_arch = "wasm32"))]
pub fn client_builder() -> reqwest::ClientBuilder {
    let native = rustls_native_certs::load_native_certs();
    for err in &native.errors {
        log::warn!("loading host root certificates: {err}");
    }
    // Built-in webpki roots are off: another crate in the build may enable them.
    native
        .certs
        .iter()
        .filter_map(|der| reqwest::Certificate::from_der(der).ok())
        .fold(
            reqwest::Client::builder()
                .use_rustls_tls()
                .tls_built_in_root_certs(false),
            reqwest::ClientBuilder::add_root_certificate,
        )
}

/// In the browser, the platform's fetch does TLS.
#[cfg(target_arch = "wasm32")]
pub fn client_builder() -> reqwest::ClientBuilder {
    reqwest::Client::builder()
}

/// A client from [`client_builder`] with no other settings.
pub fn client() -> reqwest::Result<reqwest::Client> {
    client_builder().build()
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use std::sync::Arc;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::client;

    /// A local TLS server whose leaf a fresh test CA signs; returns its URL and the CA.
    /// Without `san` the leaf names `localhost` only in its CN, which OpenSSL
    /// accepts and rustls rejects. Each CA gets its own name: OpenSSL picks the
    /// issuer by name, and a shared one fails on the signature instead.
    async fn tls_server(san: bool) -> (String, String) {
        use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair};

        let ca_key = KeyPair::generate().unwrap();
        let mut ca_params = CertificateParams::new(Vec::new()).unwrap();
        ca_params
            .distinguished_name
            .push(DnType::CommonName, format!("integrity test CA san={san}"));
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca = ca_params.self_signed(&ca_key).unwrap();

        let leaf_key = KeyPair::generate().unwrap();
        let names = if san {
            vec!["localhost".to_owned()]
        } else {
            Vec::new()
        };
        let mut leaf_params = CertificateParams::new(names).unwrap();
        leaf_params
            .distinguished_name
            .push(DnType::CommonName, "localhost");
        let leaf = leaf_params.signed_by(&leaf_key, &ca, &ca_key).unwrap();

        let config = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![leaf.der().clone()],
            rustls::pki_types::PrivateKeyDer::Pkcs8(leaf_key.serialize_der().into()),
        )
        .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let Ok(mut tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    let mut buf = [0u8; 4096];
                    let _ = tls.read(&mut buf).await;
                    let _ = tls
                        .write_all(
                            b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok",
                        )
                        .await;
                    let _ = tls.shutdown().await;
                });
            }
        });
        (format!("https://localhost:{port}/"), ca.pem())
    }

    #[tokio::test]
    async fn client_is_rustls_on_the_host_store() {
        let (url, ca_pem) = tls_server(true).await;
        let (cn_only_url, cn_only_ca_pem) = tls_server(false).await;
        let dir = std::env::temp_dir().join(format!("integrity-http-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let ca_file = dir.join("ca.pem");
        std::fs::write(&ca_file, ca_pem + &cn_only_ca_pem).unwrap();

        // Process-wide; removed before the asserts so later tests see the real store.
        std::env::set_var("SSL_CERT_FILE", &ca_file);
        let host_trusts_ca = client().unwrap().get(&url).send().await;
        let cn_only = client().unwrap().get(&cn_only_url).send().await;
        std::env::remove_var("SSL_CERT_FILE");
        let host_lacks_ca = client().unwrap().get(&url).send().await;
        std::fs::remove_dir_all(&dir).ok();

        assert_eq!(host_trusts_ca.unwrap().status(), 200);
        assert!(cn_only.unwrap_err().is_connect(), "not rustls");
        assert!(host_lacks_ca.unwrap_err().is_connect());
    }
}
