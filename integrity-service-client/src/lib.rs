//! HTTP client for the Integrity Service API: graphs, blobs and statements.

use std::fmt;

use anyhow::{anyhow, Result};
use reqwest::{Method, RequestBuilder, Response};
use serde::de::DeserializeOwned;

mod blobs;
mod graph;
mod statements;
#[cfg(test)]
mod tests;

pub use blobs::{BlobBatchEntry, PutResponse};
pub use graph::{GraphRegistration, GraphStatus};
pub use statements::CreateStatementResponse;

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
    pub fn new(base_url: impl Into<String>, bearer_token: Option<String>) -> Self {
        Self::with_http_client(base_url, bearer_token, reqwest::Client::new())
    }

    /// Creates a client like [`Self::new`] that sends its requests through `http`.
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

/// Fails with the status and body unless `resp` is a success.
async fn check(resp: Response, what: &str) -> Result<Response> {
    let status = resp.status();
    if status.is_success() {
        Ok(resp)
    } else {
        Err(status_error(resp, what).await)
    }
}

async fn status_error(resp: Response, what: &str) -> anyhow::Error {
    let status = resp.status();
    let body = resp.text().await.unwrap_or_default();
    anyhow!("{what} failed with status {status}: {body}")
}

async fn parse<T: DeserializeOwned>(resp: Response, what: &str) -> Result<T> {
    let body = check(resp, what).await?.text().await?;
    serde_json::from_str(&body).map_err(|e| anyhow!("Failed to parse {what} response: {e}"))
}
