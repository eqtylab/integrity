use anyhow::Result;
use integrity_lineage_models::models::statements::Statement;
use reqwest::Method;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{check, parse, Client};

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

impl Client {
    /// Registers a statement in the graph `graph_id`.
    pub async fn create_statement(
        &self,
        graph_id: Uuid,
        statement: &Statement,
    ) -> Result<CreateStatementResponse> {
        let resp = self
            .request(Method::PUT, "/statements/v1")
            .json(&CreateStatementRequest {
                statement,
                graph_id,
            })
            .send()
            .await?;
        parse(resp, "Create statement").await
    }

    /// Registers several statements in the graph `graph_id` in one request.
    pub async fn create_statement_batch(
        &self,
        graph_id: Uuid,
        statements: &[Statement],
    ) -> Result<()> {
        let resp = self
            .request(Method::PUT, "/statements/v1/batch")
            .json(&CreateStatementBatchRequest {
                generate_id: false,
                graph_id,
                issue_vc: false,
                statements,
            })
            .send()
            .await?;
        check(resp, "Create statement batch").await?;
        Ok(())
    }
}
