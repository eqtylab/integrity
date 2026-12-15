use integrity_lineage_models::models::statements::{DataStatement, Statement};
use serde_json::{json, Value};
use uuid::Uuid;
use wiremock::{
    matchers::{body_bytes, body_json, header, method, path, query_param},
    Mock, MockServer, Request, ResponseTemplate,
};

use crate::{BlobBatchEntry, Client, GraphRegistration, GraphStatus};

const TOKEN: &str = "test-token";

async fn server_and_client() -> (MockServer, Client) {
    let server = MockServer::start().await;
    let client = Client::new(server.uri(), Some(TOKEN.to_owned()));
    (server, client)
}

fn statement(id: &str) -> Statement {
    let data: DataStatement = serde_json::from_value(json!({
        "@context": "https://example.com/context.jsonld",
        "@id": id,
        "@type": "DataRegistration",
        "data": "urn:cid:bafkreiexample",
        "registeredBy": "did:key:z6Mkexample",
        "timestamp": "2026-01-01T00:00:00Z",
    }))
    .unwrap();
    Statement::DataRegistration(data)
}

fn graph(parent_id: Option<Uuid>) -> GraphRegistration {
    GraphRegistration {
        graph_id: Uuid::new_v4(),
        name: "graph".to_owned(),
        parent_id,
    }
}

fn received_json(req: &Request) -> Value {
    serde_json::from_slice(&req.body).unwrap()
}

#[tokio::test]
async fn create_graph_sends_ids_and_token() {
    let (server, client) = server_and_client().await;
    let parent = Uuid::new_v4();
    let graph = graph(Some(parent));
    Mock::given(method("PUT"))
        .and(path("/graph/v1"))
        .and(header("authorization", format!("Bearer {TOKEN}")))
        .and(body_json(json!({
            "graph_id": graph.graph_id,
            "name": "graph",
            "parent_id": parent,
        })))
        .respond_with(ResponseTemplate::new(201))
        .expect(1)
        .mount(&server)
        .await;

    assert_eq!(
        client.create_graph(&graph).await.unwrap(),
        GraphStatus::Created
    );
}

#[tokio::test]
async fn create_graph_omits_missing_parent() {
    let (server, client) = server_and_client().await;
    Mock::given(method("PUT"))
        .and(path("/graph/v1"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&server)
        .await;

    client.create_graph(&graph(None)).await.unwrap();

    let requests = server.received_requests().await.unwrap();
    let body = received_json(&requests[0]);
    assert!(body.get("parent_id").is_none(), "{body}");
}

#[tokio::test]
async fn create_graph_treats_conflict_as_registered() {
    let (server, client) = server_and_client().await;
    Mock::given(method("PUT"))
        .and(path("/graph/v1"))
        .respond_with(ResponseTemplate::new(409))
        .mount(&server)
        .await;

    assert_eq!(
        client.create_graph(&graph(None)).await.unwrap(),
        GraphStatus::AlreadyRegistered
    );
}

#[tokio::test]
async fn create_graph_reports_status_and_body() {
    let (server, client) = server_and_client().await;
    Mock::given(method("PUT"))
        .and(path("/graph/v1"))
        .respond_with(ResponseTemplate::new(400).set_body_string("bad name"))
        .mount(&server)
        .await;

    let err = client.create_graph(&graph(None)).await.unwrap_err();
    let err = err.to_string();
    assert!(err.contains("400") && err.contains("bad name"), "{err}");
}

#[tokio::test]
async fn put_blob_sends_bytes_and_multicodec() {
    let (server, client) = server_and_client().await;
    Mock::given(method("PUT"))
        .and(path("/store/v1/blob"))
        .and(query_param("multicodec_code", "85"))
        .and(body_bytes(b"raw".to_vec()))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"cid": "bafy"})))
        .expect(1)
        .mount(&server)
        .await;

    let resp = client.put_blob(b"raw".to_vec(), 0x55).await.unwrap();
    assert_eq!(resp.cid, "bafy");
}

#[tokio::test]
async fn put_jcs_sends_json() {
    let (server, client) = server_and_client().await;
    let doc = json!({"b": 1, "a": 2});
    Mock::given(method("PUT"))
        .and(path("/store/v1/jcs"))
        .and(body_json(&doc))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"cid": "bafj"})))
        .expect(1)
        .mount(&server)
        .await;

    assert_eq!(client.put_jcs(&doc).await.unwrap().cid, "bafj");
}

#[tokio::test]
async fn put_blob_batch_sends_entries() {
    let (server, client) = server_and_client().await;
    Mock::given(method("PUT"))
        .and(path("/store/v1/blob/batch"))
        .and(body_json(json!({
            "blobs": [{"blob": "cmF3", "cid": "bafy", "multicodec_code": 85}],
        })))
        .respond_with(ResponseTemplate::new(204))
        .expect(1)
        .mount(&server)
        .await;

    client
        .put_blob_batch(&[BlobBatchEntry {
            blob: "cmF3".to_owned(),
            cid: "bafy".to_owned(),
            multicodec_code: 0x55,
        }])
        .await
        .unwrap();
}

#[tokio::test]
async fn put_blob_reports_failure() {
    let (server, client) = server_and_client().await;
    Mock::given(method("PUT"))
        .and(path("/store/v1/blob"))
        .respond_with(ResponseTemplate::new(500).set_body_string("disk full"))
        .mount(&server)
        .await;

    let err = client
        .put_blob(vec![1], 0x55)
        .await
        .unwrap_err()
        .to_string();
    assert!(err.contains("500") && err.contains("disk full"), "{err}");
}

#[tokio::test]
async fn create_statement_sends_statement_and_graph() {
    let (server, client) = server_and_client().await;
    let graph_id = Uuid::new_v4();
    let statement = statement("urn:uuid:one");
    Mock::given(method("PUT"))
        .and(path("/statements/v1"))
        .and(body_json(json!({
            "statement": statement,
            "graph_id": graph_id,
        })))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({"jcs_cid": "j", "rdfc_cid": "r"})),
        )
        .expect(1)
        .mount(&server)
        .await;

    let resp = client.create_statement(graph_id, &statement).await.unwrap();
    assert_eq!((resp.jcs_cid.as_str(), resp.rdfc_cid.as_str()), ("j", "r"));
}

#[tokio::test]
async fn create_statement_batch_sends_all_statements() {
    let (server, client) = server_and_client().await;
    let graph_id = Uuid::new_v4();
    let statements = vec![statement("urn:uuid:one"), statement("urn:uuid:two")];
    Mock::given(method("PUT"))
        .and(path("/statements/v1/batch"))
        .and(body_json(json!({
            "generate_id": false,
            "graph_id": graph_id,
            "issue_vc": false,
            "statements": statements,
        })))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount(&server)
        .await;

    client
        .create_statement_batch(graph_id, &statements)
        .await
        .unwrap();
}

#[tokio::test]
async fn no_token_sends_no_authorization() {
    let server = MockServer::start().await;
    let client = Client::new(format!("{}/", server.uri()), None);
    Mock::given(method("PUT"))
        .and(path("/store/v1/jcs"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"cid": "c"})))
        .mount(&server)
        .await;

    client.put_jcs(&json!({})).await.unwrap();

    let requests = server.received_requests().await.unwrap();
    assert!(!requests[0].headers.contains_key("authorization"));
}

#[test]
fn debug_redacts_token() {
    let client = Client::new("http://service", Some(TOKEN.to_owned()));
    assert!(!format!("{client:?}").contains(TOKEN));
}
