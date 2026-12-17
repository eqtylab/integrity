//! HTTP client for the Integrity Service API: graphs, blobs and statements.

use std::{fmt, time::Duration};

use reqwest::{Method, RequestBuilder, Response};
use serde::de::DeserializeOwned;

mod blobs;
mod error;
mod graph;
mod statements;
#[cfg(test)]
mod tests;

pub use blobs::{BlobBatchEntry, BlobBatchResponse, PutResponse};
pub use error::{Error, Result};
pub use graph::{GraphRegistration, GraphStatus};
pub use statements::{CreateStatementBatchResponse, CreateStatementResponse, StatementBatchResult};

/// How long [`Client::new`]'s client waits to connect.
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// How long [`Client::new`]'s client waits for a whole call, sending to the last byte of the
/// answer. Long enough for a batch of several MiB, which the service stores item by item
/// before it answers.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(120);

/// Client for one Integrity Service deployment.
#[derive(Clone)]
pub struct Client {
    base_url: String,
    bearer_token: Option<String>,
    http: reqwest::Client,
}

impl Client {
    /// Creates a client for the service at `base_url` (for example
    /// `https://integrity.example.com`), sending `bearer_token`, if given, on every request.
    ///
    /// Each call gives up after [`DEFAULT_CONNECT_TIMEOUT`] connecting and
    /// [`DEFAULT_TIMEOUT`] overall, with an [`Error::Transport`] that
    /// [`Error::is_timeout`] reports. For other limits, use [`Self::with_http_client`].
    ///
    /// # Panics
    ///
    /// If the TLS backend can't be initialised, as `reqwest::Client::new` does.
    pub fn new(base_url: impl Into<String>, bearer_token: Option<String>) -> Self {
        // Followed, a redirect to a login page's 200 would read as success, and a
        // cross-host one resends the body without the key.
        let http = reqwest::Client::builder()
            .connect_timeout(DEFAULT_CONNECT_TIMEOUT)
            .timeout(DEFAULT_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .expect("the TLS backend could not be initialised");
        Self::with_http_client(base_url, bearer_token, http)
    }

    /// Creates a client like [`Self::new`] that sends its requests through `http`. Its own
    /// timeouts and redirect policy apply: a `reqwest::Client` built without a timeout waits
    /// forever, and one that follows redirects can take a redirect to a login page for
    /// success. Build it with `.redirect(reqwest::redirect::Policy::none())`, as
    /// [`Self::new`] does.
    pub fn with_http_client(
        base_url: impl Into<String>,
        bearer_token: Option<String>,
        http: reqwest::Client,
    ) -> Self {
        Self {
            base_url: base_url.into().trim_end_matches('/').to_owned(),
            bearer_token,
            http,
        }
    }

    /// Returns the service's base URL.
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    fn request(&self, method: Method, path: &str) -> RequestBuilder {
        let req = self
            .http
            .request(method, format!("{}{path}", self.base_url));
        match &self.bearer_token {
            Some(token) => req.bearer_auth(token),
            None => req,
        }
    }
}

impl fmt::Debug for Client {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Client")
            .field("base_url", &self.base_url)
            .field(
                "bearer_token",
                &self.bearer_token.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}

/// Sends `req`, failing with [`Error::Transport`] if it gets no answer.
async fn send(req: RequestBuilder, what: &str) -> Result<Response> {
    req.send().await.map_err(|e| Error::transport(what, e))
}

/// Fails with the status and body unless `resp` is a success.
async fn check(resp: Response, what: &str) -> Result<Response> {
    if resp.status().is_success() {
        Ok(resp)
    } else {
        Err(status_error(resp, what).await)
    }
}

async fn status_error(resp: Response, what: &str) -> Error {
    let status = resp.status();
    let location = status
        .is_redirection()
        .then(|| resp.headers().get(reqwest::header::LOCATION))
        .flatten()
        .map(|location| String::from_utf8_lossy(location.as_bytes()).into_owned());
    let body = resp.text().await.unwrap_or_default();
    let body = match location {
        Some(location) => format!("redirected to {location}; {body}"),
        None => body,
    };
    Error::status_error(what, status, body)
}

async fn parse<T: DeserializeOwned>(resp: Response, what: &str) -> Result<T> {
    let body = check(resp, what)
        .await?
        .text()
        .await
        .map_err(|e| Error::transport(what, e))?;
    serde_json::from_str(&body).map_err(|e| Error::Decode {
        operation: what.to_owned(),
        message: e.to_string(),
    })
}

/// Fails with [`Error::ShortAnswer`] unless a batch answered with one result per item sent.
fn check_count(what: &str, sent: usize, answered: usize) -> Result<()> {
    if sent == answered {
        Ok(())
    } else {
        Err(Error::ShortAnswer {
            operation: what.to_owned(),
            sent,
            answered,
        })
    }
}
