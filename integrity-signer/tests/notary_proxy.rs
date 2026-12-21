//! A proxy from the environment is skipped for a notary on loopback, and used
//! for any other. Its own test binary, because it sets `HTTP_PROXY` for the
//! whole process.
#![cfg(feature = "signer-vcomp-notary")]

use integrity_signer::{vcomp_notary::NotaryConnection, Signer, VCompNotarySigner};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    sync::mpsc,
};

/// Answer every request with a stub signature, and report its request line.
async fn listen(listener: TcpListener, seen: mpsc::UnboundedSender<String>) {
    loop {
        let Ok((mut socket, _)) = listener.accept().await else {
            return;
        };
        let seen = seen.clone();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 16384];
            let n = socket.read(&mut buf).await.unwrap_or(0);
            let request = String::from_utf8_lossy(&buf[..n]);
            let _ = seen.send(request.lines().next().unwrap_or_default().to_string());
            let body = br#"{"signature":"00"}"#;
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = socket.write_all(head.as_bytes()).await;
            let _ = socket.write_all(body).await;
        });
    }
}

fn signer(url: String) -> VCompNotarySigner {
    VCompNotarySigner {
        version: "1".to_owned(),
        url,
        // A minimal document: sign() never reads it.
        did_doc: did_key::Document {
            context: String::new(),
            id: "did:key:test".to_string(),
            key_agreement: None,
            authentication: None,
            assertion_method: None,
            capability_delegation: None,
            capability_invocation: None,
            verification_method: vec![],
        },
        operated_by: None,
        executed_on: None,
        credentials: None,
        did_blobs: None,
        extra_headers: None,
        connection: NotaryConnection::default(),
    }
}

#[tokio::test]
async fn the_environment_proxy_is_skipped_only_for_a_loopback_notary() {
    let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let notary = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (proxy_port, notary_port) = (
        proxy.local_addr().unwrap().port(),
        notary.local_addr().unwrap().port(),
    );
    let (proxy_tx, mut via_proxy) = mpsc::unbounded_channel();
    let (notary_tx, mut at_notary) = mpsc::unbounded_channel();
    tokio::spawn(listen(proxy, proxy_tx));
    tokio::spawn(listen(notary, notary_tx));
    for var in [
        "NO_PROXY",
        "no_proxy",
        "http_proxy",
        "ALL_PROXY",
        "all_proxy",
    ] {
        std::env::remove_var(var);
    }
    std::env::set_var("HTTP_PROXY", format!("http://127.0.0.1:{proxy_port}"));

    // The stub's 1-byte signature fails signing on length, which is irrelevant:
    // the request has already been sent.
    for host in ["127.0.0.1", "localhost"] {
        let _ = signer(format!("http://{host}:{notary_port}"))
            .sign(b"payload")
            .await;
        assert!(
            at_notary.try_recv().is_ok(),
            "{host}: the notary was not reached directly"
        );
        assert!(
            via_proxy.try_recv().is_err(),
            "{host}: the request went through the proxy"
        );
    }

    // `.invalid` never resolves, so only the proxy can carry this request.
    let _ = signer(format!("http://notary.invalid:{notary_port}"))
        .sign(b"payload")
        .await;
    let line = via_proxy
        .try_recv()
        .expect("a remote notary skipped the proxy");
    assert!(line.contains("http://notary.invalid:"), "{line}");
}
