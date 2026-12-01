use std::collections::HashMap;

use anyhow::Result;
use integrity_jsonld::ig_common_context_link;
use serde::{Deserialize, Serialize};
use ssi::claims::vc::v2::syntax::JsonCredential;

use super::{compute_cid_with_contexts, format_timestamp, get_jsonld_filename, StatementTrait};

/// Records a W3C Verifiable Credential
///
/// This statement type stores verifiable credentials in W3C VC format,
/// providing cryptographically verifiable claims about subjects.
#[derive(Clone, Debug, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct VcStatement {
    /// JSON-LD context URL
    #[serde(rename = "@context")]
    pub context: String,
    /// Unique identifier for this statement
    #[serde(rename = "@id")]
    id: String,
    /// Statement type identifier
    #[serde(rename = "@type")]
    pub type_: String,
    /// The W3C Verifiable Credential
    #[schema(value_type = serde_json::Value)]
    pub credential: JsonCredential,
    /// DID of the entity that registered this statement
    pub registered_by: String,
    /// ISO 8601 timestamp of when the statement was created
    pub timestamp: String,
}

/// `JsonCredential` doesn't implement `PartialEq`, so compare via canonical
/// JSON. Required because the `Statement` enum derives `PartialEq`.
impl PartialEq for VcStatement {
    fn eq(&self, other: &Self) -> bool {
        match (serde_jcs::to_string(self), serde_jcs::to_string(other)) {
            (Ok(a), Ok(b)) => a == b,
            _ => false,
        }
    }
}

impl StatementTrait for VcStatement {
    fn get_id(&self) -> String {
        self.id.clone()
    }

    fn jsonld_filename(&self) -> String {
        get_jsonld_filename(self)
    }

    fn referenced_cids(&self) -> Vec<String> {
        let mut refs = vec![];

        // include credential id
        if let Some(uri) = &self.credential.id {
            refs.push(uri.as_str().to_owned());
        }

        // Walk the whole credential for blob CIDs. Attestation VCs embed blob
        // references in shapes that vary per attestation type (legacy
        // `evidence[].report`/`certificateChain`/etc, or newer
        // `credentialSubject.identity.*` nested objects for VComp hardware/
        // workload attestations) -- rather than maintaining a per-shape
        // allowlist of field names, collect any string value anywhere in the
        // credential that looks like a CID URN.
        if let Ok(value) = serde_json::to_value(&self.credential) {
            collect_cid_urns(&value, &mut refs);
        }

        refs
    }
}

/// Recursively collects every string value that looks like a `urn:cid:...` blob reference, anywhere in a JSON value.
fn collect_cid_urns(value: &serde_json::Value, out: &mut Vec<String>) {
    match value {
        serde_json::Value::String(s) => {
            if s.starts_with("urn:cid:") {
                out.push(s.clone());
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                collect_cid_urns(item, out);
            }
        }
        serde_json::Value::Object(map) => {
            for item in map.values() {
                collect_cid_urns(item, out);
            }
        }
        _ => {}
    }
}

impl VcStatement {
    /// Creates a new verifiable credential statement.
    ///
    /// # Arguments
    ///
    /// * `credential` - The W3C Verifiable Credential to register.
    /// * `registered_by` - DID of the entity registering this statement.
    /// * `timestamp` - Optional ISO 8601 timestamp; uses current time if not provided.
    ///
    /// # Returns
    ///
    /// A new `VcStatement` with a computed CID as its identifier.
    pub async fn create(
        credential: JsonCredential,
        registered_by: String,
        timestamp: Option<String>,
    ) -> Result<Self> {
        Self::create_with_contexts(credential, registered_by, timestamp, None).await
    }

    /// [`Self::create`] with caller-supplied JSON-LD context documents.
    ///
    /// The statement CID is computed over the embedded credential too, so a
    /// credential whose `@context` names a document outside the static bundle
    /// needs that document supplied here (keyed by URL) - the same map the
    /// credential was signed with via `integrity_vc::sign_vc`.
    pub async fn create_with_contexts(
        credential: JsonCredential,
        registered_by: String,
        timestamp: Option<String>,
        contexts: Option<HashMap<String, String>>,
    ) -> Result<Self> {
        let type_ = "CredentialRegistration".to_owned();

        let statement = Self {
            context: ig_common_context_link(),
            id: String::from("in-progress"),
            type_,
            credential,
            registered_by,
            timestamp: format_timestamp(timestamp),
        };

        // compute real CID and set
        let id = compute_cid_with_contexts(&statement, contexts).await?;
        let statement = Self { id, ..statement };

        Ok(statement)
    }
}

#[cfg(test)]
mod tests {
    use chrono::{DateTime, Utc};
    use serde_json::json;

    use super::*;
    use crate::models::statements::Statement;

    /// A registration of a credential issued before ssi 0.16, hashed under the
    /// legacy W3C contexts, recomputes to its own `@id`. The FFI's
    /// `ig_lineage_statement_compute_cid` goes through the same function.
    #[tokio::test]
    async fn legacy_credential_registration_recomputes_its_id() {
        let json = include_str!("../../../../fixtures/legacy-vc/credential-registration.json");
        let id = serde_json::from_str::<serde_json::Value>(json).unwrap()["@id"]
            .as_str()
            .unwrap()
            .to_string();
        let Statement::CredentialRegistration(statement) = serde_json::from_str(json).unwrap()
        else {
            panic!("expected a CredentialRegistration");
        };

        assert_eq!(statement.get_id(), id);
        assert_eq!(super::super::compute_cid(&statement).await.unwrap(), id);
    }

    /// Creates a minimal valid W3C VC for testing
    fn create_test_credential() -> JsonCredential {
        let vc_json = json!({
            "@context": [
                "https://www.w3.org/ns/credentials/v2"
            ],
            "type": ["VerifiableCredential"],
            "id": "urn:uuid:12345678-1234-1234-1234-123456789012",
            "issuer": "did:key:z6Mkw2PvzC9DHXiYQHMDRwyxCCV9n4EDc6vqqp1uyi9nrwsP",
            "validFrom": "2024-01-01T00:00:00Z",
            "credentialSubject": {
                "id": "urn:cid:bafkr4ibthuzk3zug7ghmx63yjqaiu6rx4hhfdv3453j5bodskgw57bx2ya"
            }
        });

        serde_json::from_value(vc_json).unwrap()
    }

    #[tokio::test]
    async fn create_vc_statement() {
        let credential = create_test_credential();
        let registered_by = "did:key:z6Mkw2PvzC9DHXiYQHMDRwyxCCV9n4EDc6vqqp1uyi9nrwsP";
        let timestamp = "2024-06-27T21:40:37Z";

        let statement = VcStatement::create(
            credential.clone(),
            registered_by.to_owned(),
            Some(timestamp.to_owned()),
        )
        .await
        .unwrap();

        assert_eq!(
            statement.type_, "CredentialRegistration",
            "Type match failed"
        );
        assert_eq!(
            statement.registered_by, registered_by,
            "RegisteredBy match failed"
        );
        assert_eq!(statement.timestamp, timestamp, "Timestamp match failed");
        assert_eq!(
            statement.context,
            ig_common_context_link(),
            "Context match failed"
        );
        assert!(
            statement.id.starts_with("urn:cid:"),
            "ID should be a CID URN"
        );
    }

    /// A credential whose `@context` names a document the static bundle does not
    /// carry: `create` cannot resolve it, `create_with_contexts` can when handed it.
    const CUSTOM_CONTEXT_URL: &str = "https://example.com/ctx/v1";

    fn create_custom_context_credential() -> JsonCredential {
        let vc_json = json!({
            "@context": [
                "https://www.w3.org/ns/credentials/v2",
                CUSTOM_CONTEXT_URL
            ],
            "type": ["VerifiableCredential", "ExampleCredential"],
            "id": "urn:uuid:12345678-1234-1234-1234-123456789012",
            "issuer": "did:key:z6Mkw2PvzC9DHXiYQHMDRwyxCCV9n4EDc6vqqp1uyi9nrwsP",
            "validFrom": "2024-01-01T00:00:00Z",
            "credentialSubject": {
                "id": "urn:cid:bafkr4ibthuzk3zug7ghmx63yjqaiu6rx4hhfdv3453j5bodskgw57bx2ya",
                "example": "value"
            }
        });

        serde_json::from_value(vc_json).unwrap()
    }

    fn custom_contexts() -> HashMap<String, String> {
        let doc = json!({
            "@context": {
                "@protected": true,
                "ExampleCredential": "https://example.com/terms/ExampleCredential",
                "example": "https://example.com/terms/example"
            }
        });
        HashMap::from([(CUSTOM_CONTEXT_URL.to_owned(), doc.to_string())])
    }

    #[tokio::test]
    async fn create_fails_on_unresolvable_credential_context() {
        let credential = create_custom_context_credential();
        let registered_by = "did:key:z6Mkw2PvzC9DHXiYQHMDRwyxCCV9n4EDc6vqqp1uyi9nrwsP";

        let result = VcStatement::create(credential, registered_by.to_owned(), None).await;

        assert!(
            result.is_err(),
            "a context outside the static bundle must not resolve without being supplied"
        );
    }

    #[tokio::test]
    async fn create_with_contexts_resolves_supplied_context() {
        let credential = create_custom_context_credential();
        let registered_by = "did:key:z6Mkw2PvzC9DHXiYQHMDRwyxCCV9n4EDc6vqqp1uyi9nrwsP";
        let timestamp = "2024-06-27T21:40:37Z";

        let create = || {
            VcStatement::create_with_contexts(
                create_custom_context_credential(),
                registered_by.to_owned(),
                Some(timestamp.to_owned()),
                Some(custom_contexts()),
            )
        };
        let statement = create().await.unwrap();
        let again = create().await.unwrap();

        assert!(
            statement.id.starts_with("urn:cid:"),
            "ID should be a CID URN"
        );
        assert_eq!(statement.id, again.id, "CID must be deterministic");
        assert_eq!(statement.type_, "CredentialRegistration");
        assert_eq!(
            serde_json::to_value(&statement.credential).unwrap(),
            serde_json::to_value(&credential).unwrap(),
            "credential is embedded unchanged"
        );
    }

    #[tokio::test]
    async fn create_vc_statement_no_timestamp() {
        let credential = create_test_credential();
        let registered_by = "did:key:z6Mkw2PvzC9DHXiYQHMDRwyxCCV9n4EDc6vqqp1uyi9nrwsP";

        let statement = VcStatement::create(credential, registered_by.to_owned(), None)
            .await
            .unwrap();

        // Verify a timestamp was generated
        let min_timestamp: DateTime<Utc> = "2024-01-01T00:00:00Z".parse().unwrap();
        let generated_timestamp: DateTime<Utc> = statement.timestamp.parse().unwrap();
        assert!(
            generated_timestamp > min_timestamp,
            "Generated timestamp should be recent"
        );
    }

    #[tokio::test]
    async fn create_vc_statement_deterministic_cid() {
        let credential = create_test_credential();
        let registered_by = "did:key:z6Mkw2PvzC9DHXiYQHMDRwyxCCV9n4EDc6vqqp1uyi9nrwsP";
        let timestamp = "2024-06-27T21:40:37Z";

        // Create two statements with the same inputs
        let statement1 = VcStatement::create(
            credential.clone(),
            registered_by.to_owned(),
            Some(timestamp.to_owned()),
        )
        .await
        .unwrap();

        let statement2 = VcStatement::create(
            credential,
            registered_by.to_owned(),
            Some(timestamp.to_owned()),
        )
        .await
        .unwrap();

        // CIDs should be identical for same inputs
        assert_eq!(statement1.id, statement2.id, "CIDs should be deterministic");
    }

    #[tokio::test]
    async fn referenced_cids_extracts_credential_id() {
        let credential = create_test_credential();
        let registered_by = "did:key:z6Mkw2PvzC9DHXiYQHMDRwyxCCV9n4EDc6vqqp1uyi9nrwsP";
        let timestamp = "2024-06-27T21:40:37Z";

        let statement = VcStatement::create(
            credential,
            registered_by.to_owned(),
            Some(timestamp.to_owned()),
        )
        .await
        .unwrap();

        let refs = statement.referenced_cids();

        // Should contain the credential ID
        assert!(
            refs.contains(&"urn:uuid:12345678-1234-1234-1234-123456789012".to_string()),
            "Should reference the credential ID"
        );
    }

    #[tokio::test]
    async fn referenced_cids_extracts_nested_identity_attestation_blobs() {
        // Mirrors real VComp attestation credentials (e.g. VCompIntelTdxV1,
        // CoCoPodVmV1), which embed blob CIDs under credentialSubject.identity
        // rather than the legacy evidence[] array.
        let vc_json = json!({
            "@context": ["https://www.w3.org/ns/credentials/v2"],
            "type": ["VerifiableCredential", "IdentityAttestation"],
            "issuer": "did:key:z6Mkw2PvzC9DHXiYQHMDRwyxCCV9n4EDc6vqqp1uyi9nrwsP",
            "validFrom": "2024-01-01T00:00:00Z",
            "credentialSubject": {
                "id": "did:key:tester",
                "identity": {
                    "type": "CoCoPodVmV1",
                    "containers": [
                        {"config": "urn:cid:bafkr4iconfigone0000000000000000000000000000000000000000000"},
                        {"config": "urn:cid:bafkr4iconfigtwo0000000000000000000000000000000000000000000"}
                    ],
                    "initdata": "urn:cid:bafkr4iinitdata0000000000000000000000000000000000000000000",
                    "metaStore": "urn:cid:bafkr4imetastore0000000000000000000000000000000000000000000"
                }
            }
        });
        let credential: JsonCredential = serde_json::from_value(vc_json).unwrap();

        let statement = VcStatement::create(
            credential,
            "did:key:z6Mkw2PvzC9DHXiYQHMDRwyxCCV9n4EDc6vqqp1uyi9nrwsP".to_owned(),
            Some("2024-06-27T21:40:37Z".to_owned()),
        )
        .await
        .unwrap();

        let refs = statement.referenced_cids();

        for expected in [
            "urn:cid:bafkr4iconfigone0000000000000000000000000000000000000000000",
            "urn:cid:bafkr4iconfigtwo0000000000000000000000000000000000000000000",
            "urn:cid:bafkr4iinitdata0000000000000000000000000000000000000000000",
            "urn:cid:bafkr4imetastore0000000000000000000000000000000000000000000",
        ] {
            assert!(
                refs.iter().any(|r| r == expected),
                "expected {expected} in referenced_cids, got {refs:?}"
            );
        }
    }

    #[tokio::test]
    async fn deserialize_vc_statement() {
        // First create a statement to get a valid structure
        let credential = create_test_credential();
        let registered_by = "did:key:z6Mkw2PvzC9DHXiYQHMDRwyxCCV9n4EDc6vqqp1uyi9nrwsP";
        let timestamp = "2024-06-27T21:40:37Z";

        let original = VcStatement::create(
            credential,
            registered_by.to_owned(),
            Some(timestamp.to_owned()),
        )
        .await
        .unwrap();

        // Serialize and deserialize through the Statement enum
        let json_value = serde_json::to_value(&original).unwrap();
        let deserialized: Statement = serde_json::from_value(json_value).unwrap();

        if let Statement::CredentialRegistration(vc_statement) = deserialized {
            assert_eq!(vc_statement.get_id(), original.get_id(), "ID match failed");
            assert_eq!(
                vc_statement.registered_by, original.registered_by,
                "RegisteredBy match failed"
            );
            assert_eq!(
                vc_statement.timestamp, original.timestamp,
                "Timestamp match failed"
            );
        } else {
            panic!("Expected CredentialRegistration variant");
        }
    }

    #[tokio::test]
    async fn vc_statement_jsonld_filename() {
        let credential = create_test_credential();
        let registered_by = "did:key:z6Mkw2PvzC9DHXiYQHMDRwyxCCV9n4EDc6vqqp1uyi9nrwsP";
        let timestamp = "2024-06-27T21:40:37Z";

        let statement = VcStatement::create(
            credential,
            registered_by.to_owned(),
            Some(timestamp.to_owned()),
        )
        .await
        .unwrap();

        let filename = statement.jsonld_filename();
        assert!(
            filename.ends_with(".jsonld"),
            "Filename should end with .jsonld"
        );

        // The filename should be based on the CID
        let cid = statement.get_id_no_prefix();
        assert_eq!(
            filename,
            format!("{}.jsonld", cid),
            "Filename should match CID"
        );
    }

    #[tokio::test]
    async fn vc_statement_jcs_serialization() {
        let credential = create_test_credential();
        let registered_by = "did:key:z6Mkw2PvzC9DHXiYQHMDRwyxCCV9n4EDc6vqqp1uyi9nrwsP";
        let timestamp = "2024-06-27T21:40:37Z";

        let statement = VcStatement::create(
            credential,
            registered_by.to_owned(),
            Some(timestamp.to_owned()),
        )
        .await
        .unwrap();

        // Should be able to serialize to JCS without errors
        let jcs = serde_jcs::to_string(&statement);
        assert!(jcs.is_ok(), "JCS serialization should succeed");

        // Verify the JCS output contains expected fields
        let jcs_string = jcs.unwrap();
        assert!(jcs_string.contains("\"@type\":\"CredentialRegistration\""));
        assert!(jcs_string.contains(
            "\"registeredBy\":\"did:key:z6Mkw2PvzC9DHXiYQHMDRwyxCCV9n4EDc6vqqp1uyi9nrwsP\""
        ));
    }
}
