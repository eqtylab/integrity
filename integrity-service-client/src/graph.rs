use anyhow::Result;
use reqwest::{Method, StatusCode};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{status_error, Client};

/// Request body for `PUT /graph/v1`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct GraphRegistration {
    /// Graph ID.
    pub graph_id: Uuid,
    /// Human-readable graph name.
    pub name: String,
    /// Parent graph ID, for a graph nested under another.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_id: Option<Uuid>,
}

/// Outcome of a successful graph registration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GraphStatus {
    /// The service created the graph.
    Created,
    /// The service already had a graph with this ID.
    AlreadyRegistered,
}

impl Client {
    /// Registers a graph. Registering an ID the service already has succeeds with
    /// [`GraphStatus::AlreadyRegistered`], so registering a graph's ancestors is safe to repeat.
    pub async fn create_graph(&self, graph: &GraphRegistration) -> Result<GraphStatus> {
        let resp = self
            .request(Method::PUT, "/graph/v1")
            .json(graph)
            .send()
            .await?;
        match resp.status() {
            StatusCode::CONFLICT => Ok(GraphStatus::AlreadyRegistered),
            s if s.is_success() => Ok(GraphStatus::Created),
            _ => {
                let what = format!("Registering graph {}", graph.graph_id);
                Err(status_error(resp, &what).await)
            }
        }
    }
}
