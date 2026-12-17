use integrity_lineage_models::models::statements::Statement;
use reqwest::Method;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{check_count, parse, send, Client, Result};

#[derive(Serialize)]
struct CreateStatementRequest<'a> {
    statement: &'a Statement,
    graph_id: Uuid,
}

#[derive(Serialize)]
struct CreateStatementBatchRequest<'a> {
    generate_id: bool,
    graph_id: Uuid,
    issue_vc: bool,
    statements: &'a [Statement],
}

/// Response of [`Client::create_statement`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CreateStatementResponse {
    /// CID of the statement canonicalized with JCS.
    pub jcs_cid: String,
    /// CID of the statement canonicalized with RDFC.
    pub rdfc_cid: String,
}

/// One result of [`Client::create_statement_batch`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct StatementBatchResult {
    /// The ID the service stored the statement under: its `@id`, as the client never asks the
    /// service to generate one.
    pub statement_id: String,
    /// CID of the statement canonicalized with JCS.
    pub jcs_cid: String,
    /// CID of the statement canonicalized with RDFC.
    pub rdfc_cid: String,
}

/// Response of [`Client::create_statement_batch`]: one result per statement, in request order.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CreateStatementBatchResponse {
    /// Each statement's stored ID and CIDs.
    pub results: Vec<StatementBatchResult>,
}

impl Client {
    /// Registers a statement in the graph `graph_id`.
    pub async fn create_statement(
        &self,
        graph_id: Uuid,
        statement: &Statement,
    ) -> Result<CreateStatementResponse> {
        const WHAT: &str = "Create statement";
        let req = self
            .request(Method::PUT, "/statements/v1")
            .json(&CreateStatementRequest {
                statement,
                graph_id,
            });
        parse(send(req, WHAT).await?, WHAT).await
    }

    /// Registers several statements in the graph `graph_id` in one request, and returns each
    /// one's stored ID and CIDs.
    ///
    /// An answer without exactly one result per statement fails with
    /// [`crate::Error::ShortAnswer`]: the statements it leaves out may not have been stored.
    pub async fn create_statement_batch(
        &self,
        graph_id: Uuid,
        statements: &[Statement],
    ) -> Result<CreateStatementBatchResponse> {
        const WHAT: &str = "Create statement batch";
        let req =
            self.request(Method::PUT, "/statements/v1/batch")
                .json(&CreateStatementBatchRequest {
                    generate_id: false,
                    graph_id,
                    issue_vc: false,
                    statements,
                });
        let answer: CreateStatementBatchResponse = parse(send(req, WHAT).await?, WHAT).await?;
        check_count(WHAT, statements.len(), answer.results.len())?;
        Ok(answer)
    }
}
