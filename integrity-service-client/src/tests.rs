use std::time::Duration;

use integrity_lineage_models::models::statements::{DataStatement, Statement};
use reqwest::StatusCode;
use serde_json::{json, Value};
use uuid::Uuid;
use wiremock::{
    matchers::{body_bytes, body_json, header, method, path, query_param},
    Mock, MockServer, Request, ResponseTemplate,
};

use crate::{BlobBatchEntry, Client, Error, GraphRegistration, GraphStatus};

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
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({"results": [{"cid": "bafy"}]})),
        )
        .expect(1)
        .mount(&server)
        .await;

    let answer = client.put_blob_batch(&[entry("bafy")]).await.unwrap();
    assert_eq!(answer.results[0].cid, "bafy");
}

fn entry(cid: &str) -> BlobBatchEntry {
    BlobBatchEntry {
        blob: "cmF3".to_owned(),
        cid: cid.to_owned(),
        multicodec_code: 0x55,
    }
}

#[tokio::test]
async fn put_blob_batch_refuses_a_short_answer() {
    let (server, client) = server_and_client().await;
    Mock::given(method("PUT"))
        .and(path("/store/v1/blob/batch"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({"results": [{"cid": "bafy"}]})),
        )
        .mount(&server)
        .await;

    let err = client
        .put_blob_batch(&[entry("bafy"), entry("bafz")])
        .await
        .unwrap_err();
    assert!(
        matches!(
            err,
            Error::ShortAnswer {
                sent: 2,
                answered: 1,
                ..
            }
        ),
        "{err:?}"
    );
    assert!(err.is_retryable());
}

#[tokio::test]
async fn an_unreadable_answer_is_a_decode_error() {
    let (server, client) = server_and_client().await;
    Mock::given(method("PUT"))
        .and(path("/store/v1/blob/batch"))
        .respond_with(ResponseTemplate::new(200).set_body_string("ok"))
        .mount(&server)
        .await;

    let err = client.put_blob_batch(&[entry("bafy")]).await.unwrap_err();
    assert!(matches!(err, Error::Decode { .. }), "{err:?}");
    assert!(!err.is_retryable());
}

#[tokio::test]
async fn an_expired_key_is_a_status_not_worth_retrying() {
    let (server, client) = server_and_client().await;
    Mock::given(method("PUT"))
        .and(path("/statements/v1/batch"))
        .respond_with(ResponseTemplate::new(401).set_body_json(json!({"error": "expired"})))
        .mount(&server)
        .await;

    let err = client
        .create_statement_batch(Uuid::new_v4(), &[statement("urn:uuid:one")])
        .await
        .unwrap_err();
    assert_eq!(err.status(), Some(StatusCode::UNAUTHORIZED));
    assert!(!err.is_retryable());
    assert!(err.to_string().contains("expired"), "{err}");
    // Callers that use anyhow keep `?`, and can still reach the status.
    let wrapped = anyhow::Error::from(err);
    assert_eq!(
        wrapped.downcast_ref::<Error>().and_then(Error::status),
        Some(StatusCode::UNAUTHORIZED)
    );
}

#[tokio::test]
async fn an_unavailable_service_is_worth_retrying() {
    let (server, client) = server_and_client().await;
    Mock::given(method("PUT"))
        .and(path("/graph/v1"))
        .respond_with(ResponseTemplate::new(503))
        .mount(&server)
        .await;

    let err = client.create_graph(&graph(None)).await.unwrap_err();
    assert_eq!(err.status(), Some(StatusCode::SERVICE_UNAVAILABLE));
    assert!(err.is_retryable());
}

#[tokio::test]
async fn a_redirect_to_a_login_page_is_not_a_registration() {
    let (server, client) = server_and_client().await;
    Mock::given(method("PUT"))
        .and(path("/graph/v1"))
        .respond_with(ResponseTemplate::new(303).insert_header("location", "/login"))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/login"))
        .respond_with(ResponseTemplate::new(200).set_body_string("<html>sign in</html>"))
        .mount(&server)
        .await;

    let err = client.create_graph(&graph(None)).await.unwrap_err();
    assert_eq!(err.status(), Some(StatusCode::SEE_OTHER));
    assert!(!err.is_retryable());
    assert!(err.to_string().contains("redirected to /login"), "{err}");
    let requests = server.received_requests().await.unwrap();
    assert_eq!(requests.len(), 1, "the redirect isn't followed");
}

#[tokio::test]
async fn a_request_that_cannot_be_built_is_not_worth_retrying() {
    let no_scheme = Client::new("integrity.example.com", None);
    let err = no_scheme.create_graph(&graph(None)).await.unwrap_err();
    assert!(matches!(err, Error::Transport { .. }), "{err:?}");
    assert!(!err.is_retryable(), "{err:?}");

    let (_server, client) = server_and_client().await;
    let newline_token = Client::new(client.base_url(), Some("ak_abc\ndef".to_owned()));
    let err = newline_token.create_graph(&graph(None)).await.unwrap_err();
    assert!(matches!(err, Error::Transport { .. }), "{err:?}");
    assert!(!err.is_retryable(), "{err:?}");
}

#[tokio::test]
async fn a_long_error_body_is_cut() {
    let (server, client) = server_and_client().await;
    Mock::given(method("PUT"))
        .and(path("/store/v1/jcs"))
        .respond_with(ResponseTemplate::new(500).set_body_string("x".repeat(10_000)))
        .mount(&server)
        .await;

    match client.put_jcs(&json!({})).await.unwrap_err() {
        Error::Status { body, .. } => assert_eq!(body.chars().count(), 4097),
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn a_slow_service_times_out_and_is_worth_retrying() {
    let server = MockServer::start().await;
    let http = reqwest::Client::builder()
        .timeout(Duration::from_millis(100))
        .build()
        .unwrap();
    let client = Client::with_http_client(server.uri(), None, http);
    Mock::given(method("PUT"))
        .and(path("/store/v1/jcs"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({"cid": "c"}))
                .set_delay(Duration::from_secs(5)),
        )
        .mount(&server)
        .await;

    let err = client.put_jcs(&json!({})).await.unwrap_err();
    assert!(err.is_timeout(), "{err:?}");
    assert!(err.is_retryable());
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
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"results": [
            {"statement_id": "urn:uuid:one", "jcs_cid": "j1", "rdfc_cid": "r1"},
            {"statement_id": "urn:uuid:two", "jcs_cid": "j2", "rdfc_cid": "r2", "extra": 1},
        ]})))
        .expect(1)
        .mount(&server)
        .await;

    let answer = client
        .create_statement_batch(graph_id, &statements)
        .await
        .unwrap();
    let ids: Vec<_> = answer
        .results
        .iter()
        .map(|r| r.statement_id.as_str())
        .collect();
    assert_eq!(ids, ["urn:uuid:one", "urn:uuid:two"]);
    assert_eq!(answer.results[1].jcs_cid, "j2");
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
