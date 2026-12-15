use anyhow::Result;
use reqwest::Method;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{check, parse, Client};

/// One blob in a [`Client::put_blob_batch`] request.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct BlobBatchEntry {
    /// Base64-encoded (standard alphabet, padded) blob contents.
    pub blob: String,
    /// The blob's CID.
    pub cid: String,
    /// Multicodec code of the blob's format.
    pub multicodec_code: u64,
}

#[derive(Serialize)]
struct BlobBatchRequest<'a> {
    blobs: &'a [BlobBatchEntry],
}

/// Response of the blob store `PUT` endpoints.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PutResponse {
    /// CID the service computed for the stored blob.
    pub cid: String,
}

impl Client {
    /// Stores a JSON document, canonicalized with JCS by the service.
    pub async fn put_jcs(&self, json: &Value) -> Result<PutResponse> {
        let resp = self
            .request(Method::PUT, "/store/v1/jcs")
            .json(json)
            .send()
            .await?;
        parse(resp, "Put JCS").await
    }

    /// Stores raw bytes under the given multicodec.
    pub async fn put_blob(&self, blob: Vec<u8>, multicodec_code: u64) -> Result<PutResponse> {
        let resp = self
            .request(Method::PUT, "/store/v1/blob")
            .query(&[("multicodec_code", multicodec_code)])
            .body(blob)
            .send()
            .await?;
        parse(resp, "Put blob").await
    }

    /// Stores several blobs in one request.
    pub async fn put_blob_batch(&self, blobs: &[BlobBatchEntry]) -> Result<()> {
        let resp = self
            .request(Method::PUT, "/store/v1/blob/batch")
            .json(&BlobBatchRequest { blobs })
            .send()
            .await?;
        check(resp, "Put blob batch").await?;
        Ok(())
    }
}
