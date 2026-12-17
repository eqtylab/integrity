use reqwest::Method;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{check_count, parse, send, Client, Result};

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

/// Response of the blob store `PUT` endpoints, and one result of a batch.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PutResponse {
    /// CID the service computed for the stored blob.
    pub cid: String,
}

/// Response of [`Client::put_blob_batch`]: one result per blob, in request order.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct BlobBatchResponse {
    /// The stored blobs' CIDs.
    pub results: Vec<PutResponse>,
}

impl Client {
    /// Stores a JSON document, canonicalized with JCS by the service.
    pub async fn put_jcs(&self, json: &Value) -> Result<PutResponse> {
        const WHAT: &str = "Put JCS";
        let resp = send(self.request(Method::PUT, "/store/v1/jcs").json(json), WHAT).await?;
        parse(resp, WHAT).await
    }

    /// Stores raw bytes under the given multicodec.
    pub async fn put_blob(&self, blob: Vec<u8>, multicodec_code: u64) -> Result<PutResponse> {
        const WHAT: &str = "Put blob";
        let req = self
            .request(Method::PUT, "/store/v1/blob")
            .query(&[("multicodec_code", multicodec_code)])
            .body(blob);
        parse(send(req, WHAT).await?, WHAT).await
    }

    /// Stores several blobs in one request, and returns the CID the service stored each as.
    ///
    /// An answer without exactly one result per blob fails with [`crate::Error::ShortAnswer`]:
    /// the blobs it leaves out may not have been stored.
    pub async fn put_blob_batch(&self, blobs: &[BlobBatchEntry]) -> Result<BlobBatchResponse> {
        const WHAT: &str = "Put blob batch";
        let req = self
            .request(Method::PUT, "/store/v1/blob/batch")
            .json(&BlobBatchRequest { blobs });
        let answer: BlobBatchResponse = parse(send(req, WHAT).await?, WHAT).await?;
        check_count(WHAT, blobs.len(), answer.results.len())?;
        Ok(answer)
    }
}
