use std::{
    collections::HashMap,
    fs,
    path::PathBuf,
    sync::{
        atomic::{AtomicU8, Ordering},
        Arc, OnceLock,
    },
    time::Duration,
};

use anyhow::{anyhow, Context, Result};
use async_trait::async_trait;
use base64::engine::{general_purpose::STANDARD as BASE64, Engine};
use did_key::{DIDCore, Document, Generate, P256KeyPair};
use log::debug;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::signer::{
    p256_jwk::{fix_p256_jwk_from_encoded_point, p256_encoded_point_from_public_key},
    Signer,
};

/// Signer implementation for verified computing notary services.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VCompNotarySigner {
    /// Protocol version
    pub version: String,
    /// URL of the notary service endpoint
    pub url: String,
    /// DID document from the notary service
    pub did_doc: Document,
    /// DID of the entity operating the notary
    pub operated_by: Option<String>,
    /// DID of the execution environment
    pub executed_on: Option<String>,
    /// DID registration statements from the notary
    pub credentials: Option<Arc<HashMap<String, serde_json::Value>>>,
    /// Binary blobs associated with DID registration
    pub did_blobs: Option<Arc<HashMap<String, Vec<u8>>>>,
    /// Extra headers generated per request, so a caller can vary them per call.
    /// A plain `fn` pointer keeps `Clone`/`Debug` derives; serde skips it.
    #[serde(default, skip)]
    pub extra_headers: ExtraHeaders,
    /// How requests reach the notary. Shared by clones, so a signer and its
    /// copies keep using one connection.
    #[serde(default, skip)]
    pub connection: NotaryConnection,
}

/// Whether `url`'s host is this machine: a loopback address, or `localhost`
/// or a name under it (RFC 6761).
fn is_loopback(url: &str) -> bool {
    let Some(host) = reqwest::Url::parse(url)
        .ok()
        .and_then(|url| url.host_str().map(str::to_ascii_lowercase))
    else {
        return false;
    };
    let host = host.trim_start_matches('[').trim_end_matches(']');
    match host.parse::<std::net::IpAddr>() {
        Ok(ip) => ip.to_canonical().is_loopback(),
        Err(_) => host == "localhost" || host.ends_with(".localhost"),
    }
}

/// Response header a notary sends when a caller it attributed on a connection
/// stays attributed for the rest of that connection.
pub const CONNECTION_ATTRIBUTION_HEADER: &str = "x-connection-attribution";

const MODE_UNKNOWN: u8 = 0;
const MODE_REUSE: u8 = 1;
const MODE_PER_REQUEST: u8 = 2;

/// Below the notary's default idle limit (120s), so the client never reuses a
/// connection the notary is about to close.
const KEEP_ALIVE_IDLE: Duration = Duration::from_secs(90);

/// Total deadline per request, including the response body. Bounds the exchange
/// the gate holds, so a notary that accepts a request but never finishes the
/// response cannot lock out every other signing call; the request errors, the
/// gate drops, and callers recover.
const NOTARY_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// The connection(s) a [`VCompNotarySigner`] sends its requests over.
///
/// A notary that announces [`CONNECTION_ATTRIBUTION_HEADER`] attributes the
/// caller once per connection, so every request goes over one kept-alive
/// connection. Any other notary attributes each request on its own, so against
/// those this keeps one connection per request, closed after its response.
#[derive(Clone, Debug, Default)]
pub struct NotaryConnection {
    clients: Arc<OnceLock<Clients>>,
    mode: Arc<AtomicU8>,
    /// Serializes one complete exchange at a time over the shared kept-alive
    /// socket, so a concurrent call cannot race a second connection open and a
    /// retry keeps the connection the notary attributed.
    gate: Arc<tokio::sync::Mutex<()>>,
}

#[derive(Debug)]
struct Clients {
    /// Keeps one idle connection to the notary.
    keep: reqwest::Client,
    /// Never reuses a connection.
    per_request: reqwest::Client,
}

impl NotaryConnection {
    /// `url` is the notary's: a connection only ever reaches one notary.
    fn clients(&self, url: &str) -> Result<&Clients> {
        if let Some(clients) = self.clients.get() {
            return Ok(clients);
        }
        // A notary on this machine is reached directly. A proxy from the
        // environment (`HTTP_PROXY`, `ALL_PROXY`) can't reach the caller's
        // loopback, and reqwest only skips it for hosts `NO_PROXY` names.
        // Any other notary goes through the proxy as configured.
        let direct = is_loopback(url);
        let builder = || {
            let builder = reqwest::Client::builder();
            if direct {
                builder.no_proxy()
            } else {
                builder
            }
        };
        // Redirects must not silently replay the same extra headers elsewhere.
        let keep = builder()
            .pool_max_idle_per_host(1)
            .pool_idle_timeout(KEEP_ALIVE_IDLE)
            .timeout(NOTARY_REQUEST_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .build()?;
        let per_request = builder()
            .pool_max_idle_per_host(0)
            .timeout(NOTARY_REQUEST_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .build()?;
        // A concurrent first use may have won; either pair is equivalent.
        let _ = self.clients.set(Clients { keep, per_request });
        Ok(self.clients.get().expect("set above"))
    }

    /// Whether the notary has announced per-connection attribution.
    pub fn reuses_connection(&self) -> bool {
        self.mode.load(Ordering::Relaxed) == MODE_REUSE
    }

    /// Kept-alive client until the first response says the notary attributes
    /// per request; either kind attributes a connection's first request alike.
    fn request(&self, method: reqwest::Method, url: &str) -> Result<reqwest::RequestBuilder> {
        let clients = self.clients(url)?;
        Ok(if self.mode.load(Ordering::Relaxed) == MODE_PER_REQUEST {
            clients
                .per_request
                .request(method, url)
                .header(reqwest::header::CONNECTION, "close")
        } else {
            clients.keep.request(method, url)
        })
    }

    /// Settle the notary's mode from its first *successful* response. An error
    /// (an attribution proxy's headerless 403, or a 502 before the notary
    /// answers) must not pin per-request mode: leaving the mode unknown keeps
    /// requests on the kept-alive socket, so a later announcing success can
    /// still settle on reuse.
    fn observe(&self, response: &reqwest::Response) {
        if !response.status().is_success() {
            return;
        }
        let announced = response
            .headers()
            .get(CONNECTION_ATTRIBUTION_HEADER)
            .is_some_and(|value| value == "per-connection");
        let mode = if announced {
            MODE_REUSE
        } else {
            MODE_PER_REQUEST
        };
        let _ =
            self.mode
                .compare_exchange(MODE_UNKNOWN, mode, Ordering::Relaxed, Ordering::Relaxed);
    }

    /// Sends one complete exchange - request, retries, and body - and returns
    /// the fully-read response, so the connection is free the moment it returns.
    /// Rebuilds the request per retry so the extra-headers generator runs again.
    /// A 403 is retried: it gives the notary longer to observe the socket.
    async fn send(
        &self,
        method: reqwest::Method,
        url: &str,
        extra_headers: ExtraHeaders,
        build: impl Fn(reqwest::RequestBuilder) -> reqwest::RequestBuilder,
    ) -> Result<NotaryResponse> {
        // Hold the shared socket for the whole exchange so a concurrent call
        // cannot open a second connection and a retry stays on the attributed
        // one. Per-request mode uses independent, closed connections, so it
        // needs no gate.
        let _gate = if self.mode.load(Ordering::Relaxed) == MODE_PER_REQUEST {
            None
        } else {
            Some(self.gate.lock().await)
        };
        for retry in 0..=MAX_FORBIDDEN_RETRIES {
            let request = build(with_extra_headers(
                self.request(method.clone(), url)?,
                extra_headers,
            ));
            let response = request.send().await?;
            self.observe(&response);
            let status = response.status();
            if status == reqwest::StatusCode::FORBIDDEN && retry < MAX_FORBIDDEN_RETRIES {
                // Read the refusal fully, so the connection can carry the retry.
                let _ = response.bytes().await;
                retry_delay(retry).await;
                continue;
            }
            // Consume the body before the gate drops: the exchange is not
            // complete, nor the socket free, until the body is read.
            let bytes = response.bytes().await?.to_vec();
            return Ok(NotaryResponse { status, bytes });
        }
        unreachable!("bounded retry loop always returns on its final attempt")
    }
}

/// A fully-read notary response. Keeping the status and body together lets
/// [`NotaryConnection::send`] consume the body before it frees the connection.
struct NotaryResponse {
    status: reqwest::StatusCode,
    bytes: Vec<u8>,
}

impl NotaryResponse {
    /// The body parsed as JSON.
    fn json(&self) -> Result<Value> {
        serde_json::from_slice(&self.bytes).with_context(|| {
            format!(
                "notary response is not JSON: {}",
                String::from_utf8_lossy(&self.bytes)
            )
        })
    }

    /// `self` when the status is a success, else a [`NotaryHttpError`].
    fn error_for_status(self) -> Result<Self> {
        if self.status.is_success() {
            Ok(self)
        } else {
            Err(NotaryHttpError {
                status: self.status,
                body: String::from_utf8_lossy(&self.bytes).into_owned(),
            }
            .into())
        }
    }
}

/// Per-request extra headers for [`VCompNotarySigner`]. `None` adds nothing.
pub type ExtraHeaders = Option<fn() -> Vec<(String, String)>>;

/// Retry a refused attribution at most three times after the initial attempt.
const MAX_FORBIDDEN_RETRIES: usize = 3;

#[derive(Debug)]
struct NotaryHttpError {
    status: reqwest::StatusCode,
    body: String,
}

impl std::fmt::Display for NotaryHttpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "VComp Notary returned {} for /v1/sign: {}",
            self.status, self.body
        )
    }
}

impl std::error::Error for NotaryHttpError {}

async fn retry_delay(retry: usize) {
    tokio::time::sleep(std::time::Duration::from_millis(250 * (retry as u64 + 1))).await;
}

/// GET `url` over `connection`, retrying a refusal; any other error status is
/// an error.
async fn get_with_extra_headers(
    connection: &NotaryConnection,
    url: &str,
    extra_headers: ExtraHeaders,
) -> Result<NotaryResponse> {
    connection
        .send(reqwest::Method::GET, url, extra_headers, |request| request)
        .await?
        .error_for_status()
}

/// Apply freshly generated extra headers to a reqwest builder.
fn with_extra_headers(
    mut builder: reqwest::RequestBuilder,
    extra_headers: ExtraHeaders,
) -> reqwest::RequestBuilder {
    if let Some(generate) = extra_headers {
        for (name, value) in generate() {
            builder = builder.header(name, value);
        }
    }
    builder
}

fn strip_urn_cid(cid: &str) -> &str {
    cid.strip_prefix("urn:cid:").unwrap_or(cid)
}

impl VCompNotarySigner {
    fn did_doc_from_public_key(pub_key: &[u8]) -> Result<Document> {
        let key_pair = P256KeyPair::from_public_key(pub_key);
        let mut did_doc = key_pair.get_did_document(did_key::Config {
            use_jose_format: true,
            serialize_secrets: true,
        });
        let encoded_point = p256_encoded_point_from_public_key(pub_key)?;
        fix_p256_jwk_from_encoded_point(&mut did_doc, &encoded_point, None)?;

        Ok(did_doc)
    }

    /// Creates a new VCompNotarySigner by connecting to a verified computing notary service.
    ///
    /// # Arguments
    ///
    /// * `url` - URL of the notary service endpoint.
    /// * `pub_key` - Optional hex-encoded public key; if not provided, fetches from the service.
    ///
    /// # Returns
    ///
    /// A new `VCompNotarySigner` with the DID document and registration data from the service.
    pub async fn create(url: &str, pub_key: Option<String>) -> Result<Self> {
        Self::create_with_headers(url, pub_key, None).await
    }

    /// As [`Self::create`], attaching `extra_headers` to every request the
    /// resulting signer makes, including the three made here.
    pub async fn create_with_headers(
        url: &str,
        pub_key: Option<String>,
        extra_headers: ExtraHeaders,
    ) -> Result<Self> {
        Self::create_with_connection(url, pub_key, extra_headers, NotaryConnection::default()).await
    }

    /// As [`Self::create_with_headers`], sending every request over
    /// `connection`; an earlier signer's connection keeps its attributed socket.
    pub async fn create_with_connection(
        url: &str,
        pub_key: Option<String>,
        extra_headers: ExtraHeaders,
        connection: NotaryConnection,
    ) -> Result<Self> {
        let client = &connection;

        let pub_key = if let Some(pub_key) = pub_key {
            pub_key
        } else {
            get_with_extra_headers(client, &format!("{url}/v1/public_key"), extra_headers)
                .await?
                .json()?
                .get("public_key")
                .ok_or_else(|| anyhow!("API response is missing `public_key` field"))?
                .as_str()
                .ok_or_else(|| anyhow!("API response `public_key` field is not a string"))?
                .to_owned()
        };
        let pub_key = hex::decode(pub_key)?;

        log::trace!("Importing a secp256r1 VComp Notary signer");
        let did_doc = Self::did_doc_from_public_key(&pub_key)?;

        let response = get_with_extra_headers(client, &format!("{url}/get_dids"), extra_headers)
            .await?
            .json()?;

        let operated_by = response
            .get("operatedBy")
            .and_then(|v| v.as_str())
            .map(String::from);

        let executed_on = response
            .get("executedOn")
            .and_then(|v| v.as_str())
            .map(String::from);

        let manifest =
            get_with_extra_headers(client, &format!("{url}/v1/did_registration"), extra_headers)
                .await?
                .json()?;

        let signer = VCompNotarySigner {
            url: url.to_owned(),
            version: "1".to_owned(),
            did_doc,
            operated_by,
            executed_on,
            credentials: manifest["statements"].as_object().map(|obj| {
                obj.iter()
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect::<HashMap<String, serde_json::Value>>()
                    .into()
            }),

            extra_headers,

            did_blobs: manifest["blobs"]
                .as_object()
                .map(|obj| {
                    obj.iter()
                        .map(|(k, v)| {
                            let inner = v.as_str().unwrap_or("").trim_matches('"');
                            let decoded = BASE64.decode(inner)?;
                            Ok((k.clone(), decoded))
                        })
                        .collect::<Result<HashMap<_, _>>>()
                        .map(Arc::new)
                })
                .transpose()?,

            connection,
        };

        Ok(signer)
    }

    /// Exercise the kept-alive connection so the notary does not close it as
    /// idle. Does nothing, and returns `false`, unless the notary attributes
    /// per connection.
    pub async fn keep_alive(&self) -> Result<bool> {
        if !self.connection.reuses_connection() {
            return Ok(false);
        }
        get_with_extra_headers(
            &self.connection,
            &format!("{}/v1/public_key", self.url),
            self.extra_headers,
        )
        .await?;
        Ok(true)
    }

    /// Copies the signer's DID statements and blobs to the specified directories.
    ///
    /// # Arguments
    ///
    /// * `statement_dir` - Directory to write DID statement JSON-LD files.
    /// * `blob_dir` - Directory to write binary blob files.
    ///
    /// # Returns
    ///
    /// `Ok(())` on success, or an error if writing fails.
    pub fn copy_data(&self, statement_dir: PathBuf, blob_dir: PathBuf) -> Result<()> {
        if let Some(statements) = &self.credentials {
            fs::create_dir_all(&statement_dir).ok();
            for (cid, content) in statements.iter() {
                let cid = strip_urn_cid(cid);
                let path = statement_dir.join(format!("{}.jsonld", cid));
                fs::write(&path, serde_json::to_vec(&content)?)?;
                log::debug!("Wrote VComp DID statement to: {:?}", path);
            }
        }

        if let Some(blobs) = &self.did_blobs {
            fs::create_dir_all(&blob_dir).ok();
            for (cid, content) in blobs.iter() {
                let path = blob_dir.join(cid);
                fs::write(&path, content)?;
                log::debug!("Wrote VComp DID blob to: {:?}", path);
            }
        }
        Ok(())
    }
}

#[async_trait]
impl Signer for VCompNotarySigner {
    async fn sign(&self, data: &[u8]) -> Result<[u8; 64]> {
        // Refusals are retried inside `NotaryConnection::send`.
        self.sign_once(data).await
    }

    async fn get_did_doc(&self) -> Result<Option<Document>> {
        Ok(Some(self.did_doc.clone()))
    }
}

impl VCompNotarySigner {
    async fn sign_once(&self, data: &[u8]) -> Result<[u8; 64]> {
        let payload = json!({ "data": hex::encode(data) }).to_string();
        let url = format!("{}/v1/sign", self.url);
        debug!("POST {url}");
        let res = self
            .connection
            .send(reqwest::Method::POST, &url, self.extra_headers, |request| {
                request
                    .header(reqwest::header::ACCEPT, "application/json")
                    .header(reqwest::header::CONTENT_TYPE, "application/json")
                    .body(payload.clone())
            })
            .await?;

        let status = res.status;
        let bytes = res.bytes;

        // A refusal to sign is a runtime condition, an error rather than a panic.
        if !status.is_success() {
            return Err(NotaryHttpError {
                status,
                body: String::from_utf8_lossy(&bytes).into_owned(),
            }
            .into());
        }

        let v: Value = serde_json::from_slice(&bytes).with_context(|| {
            format!(
                "VComp Notary /v1/sign response is not JSON: {}",
                String::from_utf8_lossy(&bytes)
            )
        })?;

        let sig_hex = v
            .get("signature")
            .and_then(|s| s.as_str())
            .ok_or_else(|| anyhow!("VComp Notary /v1/sign response has no `signature` field"))?;
        let sig = hex::decode(sig_hex)
            .with_context(|| "VComp Notary `signature` field is not hex".to_owned())?;
        let sig_len = sig.len();
        let sig: [u8; 64] = sig.try_into().map_err(|_| {
            anyhow!("VComp Notary signature must be 64 bytes (r||s), got {sig_len}")
        })?;

        Ok(sig)
    }
}

#[cfg(test)]
mod tests {
    use base64::engine::{general_purpose::URL_SAFE_NO_PAD as BASE64_URL_NO_PAD, Engine};
    use did_key::KeyFormat;
    use p256::ecdsa::SigningKey;

    use super::*;

    #[test]
    fn loopback_notaries_are_recognized() {
        for url in [
            "http://127.0.0.1:8080",
            "http://127.0.0.9",
            "http://[::1]:8080",
            "http://localhost:8080",
            "http://LocalHost",
            "http://notary.localhost",
        ] {
            assert!(is_loopback(url), "{url}");
        }
        for url in [
            "http://10.0.0.1",
            "http://notary.example.com",
            "http://localhost.example.com",
            "not a url",
        ] {
            assert!(!is_loopback(url), "{url}");
        }
    }

    #[test]
    fn clone_shares_cached_manifest() {
        let signing_key = SigningKey::from_bytes((&[7u8; 32]).into()).unwrap();
        let pub_key = signing_key.verifying_key().to_encoded_point(true);
        let signer = VCompNotarySigner {
            version: "1".to_owned(),
            url: "http://notary".to_owned(),
            did_doc: VCompNotarySigner::did_doc_from_public_key(pub_key.as_bytes()).unwrap(),
            operated_by: None,
            executed_on: None,
            credentials: Some(Arc::new(HashMap::from([(
                "urn:cid:a".to_owned(),
                json!({"k": "v"}),
            )]))),
            did_blobs: Some(Arc::new(HashMap::from([("b".to_owned(), vec![1, 2, 3])]))),
            extra_headers: None,
            connection: NotaryConnection::default(),
        };

        let copy = signer.clone();

        assert!(Arc::ptr_eq(
            signer.credentials.as_ref().unwrap(),
            copy.credentials.as_ref().unwrap()
        ));
        assert!(Arc::ptr_eq(
            signer.did_blobs.as_ref().unwrap(),
            copy.did_blobs.as_ref().unwrap()
        ));
    }

    #[test]
    fn compressed_vcomp_public_key_repairs_verification_method_jwk() {
        let signing_key = SigningKey::from_bytes((&[7u8; 32]).into()).unwrap();
        let verifying_key = signing_key.verifying_key();
        let compressed_pub_key = verifying_key.to_encoded_point(true);
        let uncompressed_pub_key = verifying_key.to_encoded_point(false);

        let key_pair = P256KeyPair::from_public_key(compressed_pub_key.as_bytes());
        let broken_did_doc = key_pair.get_did_document(did_key::Config {
            use_jose_format: true,
            serialize_secrets: true,
        });

        let fixed_did_doc =
            VCompNotarySigner::did_doc_from_public_key(compressed_pub_key.as_bytes()).unwrap();

        let expected_x = BASE64_URL_NO_PAD.encode(uncompressed_pub_key.x().unwrap());
        let expected_y = BASE64_URL_NO_PAD.encode(uncompressed_pub_key.y().unwrap());
        let compressed_b64 = BASE64_URL_NO_PAD.encode(compressed_pub_key.as_bytes());

        let broken_jwk = match &broken_did_doc.verification_method[0].public_key {
            Some(KeyFormat::JWK(jwk)) => jwk,
            _ => panic!("expected JWK verification method"),
        };
        assert_eq!(broken_jwk.x.as_deref(), Some(compressed_b64.as_str()));
        assert_eq!(broken_jwk.y, None);

        let fixed_jwk = match &fixed_did_doc.verification_method[0].public_key {
            Some(KeyFormat::JWK(jwk)) => jwk,
            _ => panic!("expected JWK verification method"),
        };
        assert_eq!(fixed_jwk.x.as_deref(), Some(expected_x.as_str()));
        assert_eq!(fixed_jwk.y.as_deref(), Some(expected_y.as_str()));
    }
}

#[cfg(test)]
mod connection_tests {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    use super::*;

    fn headers() -> Vec<(String, String)> {
        vec![("x-padding".to_string(), "x".repeat(1500))]
    }

    /// Requests a stand-in notary served: (connection number, request line).
    type Served = Arc<std::sync::Mutex<Vec<(usize, String)>>>;

    /// A stand-in notary that answers every request on whichever connection it
    /// arrives on, honouring keep-alive, and announces per-connection
    /// attribution when `announce` is set.
    async fn stand_in_notary(announce: bool) -> (String, Served) {
        notary_with(announce, false, Duration::ZERO).await
    }

    /// As [`stand_in_notary`], but `first_403` answers the first request with a
    /// headerless 403 (an attribution proxy still deciding), and `sign_delay`
    /// holds each `/v1/sign` response so concurrent callers overlap.
    async fn notary_with(
        announce: bool,
        first_403: bool,
        sign_delay: Duration,
    ) -> (String, Served) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let served: Served = Default::default();
        let signing_key = p256::ecdsa::SigningKey::from_bytes((&[7u8; 32]).into()).unwrap();
        let pub_key = hex::encode(
            signing_key
                .verifying_key()
                .to_encoded_point(true)
                .as_bytes(),
        );
        let log = served.clone();
        let seen = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        tokio::spawn(async move {
            for connection in 0.. {
                let (socket, _) = listener.accept().await.unwrap();
                tokio::spawn(serve_connection(
                    socket,
                    connection,
                    announce,
                    first_403,
                    sign_delay,
                    seen.clone(),
                    log.clone(),
                    pub_key.clone(),
                ));
            }
        });
        (url, served)
    }

    #[allow(clippy::too_many_arguments)]
    async fn serve_connection(
        mut socket: tokio::net::TcpStream,
        connection: usize,
        announce: bool,
        first_403: bool,
        sign_delay: Duration,
        seen: Arc<std::sync::atomic::AtomicUsize>,
        log: Served,
        pub_key: String,
    ) {
        let mut buf = Vec::new();
        loop {
            let head_end = loop {
                if let Some(at) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    break at + 4;
                }
                let mut chunk = [0u8; 4096];
                match socket.read(&mut chunk).await {
                    Ok(0) | Err(_) => return,
                    Ok(n) => buf.extend_from_slice(&chunk[..n]),
                }
            };
            let head = String::from_utf8_lossy(&buf[..head_end]).to_lowercase();
            let body_len: usize = head
                .lines()
                .find_map(|line| line.strip_prefix("content-length:"))
                .map_or(0, |len| len.trim().parse().unwrap());
            while buf.len() < head_end + body_len {
                let mut chunk = [0u8; 4096];
                match socket.read(&mut chunk).await {
                    Ok(0) | Err(_) => return,
                    Ok(n) => buf.extend_from_slice(&chunk[..n]),
                }
            }
            buf.drain(..head_end + body_len);
            let line = head.lines().next().unwrap().to_owned();
            let close = head.contains("connection: close");
            log.lock().unwrap().push((connection, line.clone()));

            // The whole stand-in's first request gets a headerless 403, as an
            // attribution proxy does before it attributes the socket. The socket
            // stays open, so the client's retry reuses it.
            if first_403 && seen.fetch_add(1, Ordering::SeqCst) == 0 {
                if socket
                    .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
                    .await
                    .is_err()
                {
                    return;
                }
                continue;
            }

            let body = if line.contains("/v1/public_key") {
                json!({ "public_key": pub_key })
            } else if line.contains("/v1/did_registration") {
                json!({ "statements": {}, "blobs": {} })
            } else if line.contains("/v1/sign") {
                if !sign_delay.is_zero() {
                    tokio::time::sleep(sign_delay).await;
                }
                json!({ "signature": "00".repeat(64) })
            } else {
                json!({})
            }
            .to_string();
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n{}{}\r\n{body}",
                body.len(),
                if announce {
                    "x-connection-attribution: per-connection\r\n"
                } else {
                    ""
                },
                if close { "Connection: close\r\n" } else { "" },
            );
            if socket.write_all(response.as_bytes()).await.is_err() || close {
                return;
            }
        }
    }

    /// A notary that attributes per connection gets the whole exchange, from
    /// registration through signing and keep-alive, on the one socket it
    /// attributed.
    #[tokio::test]
    async fn reuses_one_connection_when_the_notary_announces_it() {
        let (url, served) = stand_in_notary(true).await;
        let signer = VCompNotarySigner::create_with_connection(
            &url,
            None,
            Some(headers),
            NotaryConnection::default(),
        )
        .await
        .unwrap();
        signer.sign(b"payload").await.unwrap();
        assert!(signer.keep_alive().await.unwrap());
        // A second signer on the same connection, as in a settle retry.
        let again = VCompNotarySigner::create_with_connection(
            &url,
            None,
            Some(headers),
            signer.connection.clone(),
        )
        .await
        .unwrap();
        again.sign(b"payload").await.unwrap();

        let served = served.lock().unwrap();
        assert_eq!(served.len(), 9, "{served:?}");
        assert!(
            served.iter().all(|(connection, _)| *connection == 0),
            "expected one connection, got {served:?}"
        );
    }

    /// A notary that does not announce it keeps the original behaviour: one
    /// connection per request, and nothing kept alive.
    #[tokio::test]
    async fn one_connection_per_request_when_the_notary_does_not_announce_it() {
        let (url, served) = stand_in_notary(false).await;
        let signer = VCompNotarySigner::create_with_connection(
            &url,
            None,
            Some(headers),
            NotaryConnection::default(),
        )
        .await
        .unwrap();
        signer.sign(b"payload").await.unwrap();
        assert!(!signer.keep_alive().await.unwrap());

        let served = served.lock().unwrap();
        let connections: std::collections::HashSet<_> =
            served.iter().map(|(connection, _)| *connection).collect();
        assert_eq!(served.len(), 4, "{served:?}");
        assert_eq!(
            connections.len(),
            served.len(),
            "expected a connection per request, got {served:?}"
        );
    }

    #[tokio::test]
    async fn sign_sends_extra_headers_on_the_wire() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 16384];
            let n = socket.read(&mut buf).await.unwrap();
            let request = String::from_utf8_lossy(&buf[..n]).to_string();
            let body = br#"{"signature":"00"}"#;
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
                body.len()
            );
            socket.write_all(response.as_bytes()).await.unwrap();
            socket.write_all(body).await.unwrap();
            socket.flush().await.unwrap();
            request
        });

        let signer = VCompNotarySigner {
            version: "1".to_owned(),
            url: format!("http://{addr}"),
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
            extra_headers: Some(headers),
            connection: NotaryConnection::default(),
        };
        // The stub returns a 1-byte signature, so signing errors on length,
        // which is irrelevant here: the request has already been sent.
        let _ = signer.sign(b"payload").await;

        let request = server.await.unwrap();
        let lower = request.to_lowercase();
        assert!(
            lower.contains("x-padding:"),
            "sign() did not send the padding header:\n{}",
            &request[..request.len().min(400)]
        );
        assert!(
            request.len() > 1400,
            "padded request was only {} bytes",
            request.len()
        );
    }

    /// A headerless 403 from an attribution proxy, before the notary answers,
    /// must not disable keep-alive for the signer's life: once the notary
    /// announces, the signer settles on one reused connection. (Review finding:
    /// an initial error permanently selected per-request mode.)
    #[tokio::test]
    async fn headerless_first_403_then_announce_settles_on_reuse() {
        let (url, served) = notary_with(true, true, Duration::ZERO).await;
        let signer = VCompNotarySigner::create_with_connection(
            &url,
            None,
            Some(headers),
            NotaryConnection::default(),
        )
        .await
        .unwrap();
        signer.sign(b"payload").await.unwrap();
        assert!(
            signer.connection.reuses_connection(),
            "a later announcement must settle on reuse, not the first error"
        );
        let served = served.lock().unwrap();
        assert!(
            served.iter().all(|(connection, _)| *connection == 0),
            "expected one connection, got {served:?}"
        );
    }

    /// Concurrent calls over a shared connection must not each open their own
    /// socket. With the notary attributing per connection, a sign racing a
    /// keep-alive stays on the one attributed connection. (Review finding: the
    /// idle-pool limit did not preserve one socket under concurrency.)
    #[tokio::test]
    async fn concurrent_calls_share_one_connection() {
        let (url, served) = notary_with(true, false, Duration::from_millis(150)).await;
        let signer = VCompNotarySigner::create_with_connection(
            &url,
            None,
            Some(headers),
            NotaryConnection::default(),
        )
        .await
        .unwrap();
        let s1 = signer.clone();
        let s2 = signer.clone();
        let (r1, r2) = tokio::join!(
            tokio::spawn(async move { s1.sign(b"payload").await }),
            tokio::spawn(async move { s2.keep_alive().await }),
        );
        r1.unwrap().unwrap();
        r2.unwrap().unwrap();
        let served = served.lock().unwrap();
        assert!(
            served.iter().all(|(connection, _)| *connection == 0),
            "expected one connection, got {served:?}"
        );
    }
}
