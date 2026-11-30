//! Credentials issued before integrity moved to ssi 0.16, and the W3C contexts
//! they were signed and hashed under.
//!
//! Those credentials use the VC 2.0 `@context` with the v1 field `issuanceDate`,
//! and were canonicalized under the ssi-contexts 0.1.5 revision of
//! `https://www.w3.org/ns/credentials/v2`. That revision has a top-level
//! `@vocab: "https://www.w3.org/ns/credentials/issuer-dependent#"`, which gave
//! `issuanceDate` and any custom evidence terms an IRI. The published context has
//! no `@vocab`, so expanding these credentials under it drops those terms (or
//! fails), and neither their proofs nor the CIDs of statements embedding them can
//! be recomputed. [`legacy_context_overrides`] holds the contexts they were
//! made under, for a loader that answers those URLs before ssi's built-in copies
//! (see [`crate::loader::loader_with_overrides`]).

use std::collections::HashMap;

use serde_json::Value;

const CREDENTIALS_V2: &str = "https://www.w3.org/ns/credentials/v2";

/// Whether `vc` is a legacy credential: its top-level `@context` array lists the
/// W3C VC 2.0 context, and it has `issuanceDate`, a v1 field that VC 2.0 doesn't
/// define. Together these identify integrity's pre-ssi-0.16 output.
pub fn is_legacy_vc(vc: &Value) -> bool {
    let has_issuance_date = vc.get("issuanceDate").is_some();
    let v2_context = vc
        .get("@context")
        .and_then(Value::as_array)
        .is_some_and(|contexts| contexts.iter().any(|c| c.as_str() == Some(CREDENTIALS_V2)));
    has_issuance_date && v2_context
}

/// The W3C contexts legacy credentials were made under, by URL: the
/// ssi-contexts 0.1.5 revisions of `credentials/v2`, `security/v2` and
/// `security/v1`.
///
/// These documents are frozen. Changing one changes the canonical form of every
/// legacy credential and of every statement that embeds one, which breaks their
/// proofs and CIDs.
pub fn legacy_context_overrides() -> HashMap<String, String> {
    HashMap::from([
        (
            CREDENTIALS_V2.to_string(),
            include_str!("../legacy_contexts/credentials-v2.jsonld").to_string(),
        ),
        (
            "https://w3id.org/security/v2".to_string(),
            include_str!("../legacy_contexts/security-v2.jsonld").to_string(),
        ),
        (
            "https://w3id.org/security/v1".to_string(),
            include_str!("../legacy_contexts/security-v1.jsonld").to_string(),
        ),
    ])
}

/// The context overrides to expand an integrity statement under to recompute its
/// CID, or `None` if it needs none.
///
/// A statement embedding a legacy credential ([`is_legacy_vc`]) in its
/// `credential` field, as a `CredentialRegistration` does, was hashed under the
/// same contexts that credential was signed against, so it is expanded under
/// [`legacy_context_overrides`]. The statement's own context doesn't reference
/// those URLs, so only the embedded credential is affected.
pub fn statement_context_overrides(statement: &Value) -> Option<HashMap<String, String>> {
    statement
        .get("credential")
        .is_some_and(is_legacy_vc)
        .then(legacy_context_overrides)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    const REGISTRATION: &str =
        include_str!("../../fixtures/legacy-vc/credential-registration.json");

    #[test]
    fn detects_legacy_credentials() {
        let cases = [
            (
                "legacy hybrid shape",
                json!({"@context": [CREDENTIALS_V2], "issuanceDate": "2026-05-14T13:43:44Z"}),
                true,
            ),
            (
                "v1 context",
                json!({"@context": ["https://www.w3.org/2018/credentials/v1"], "issuanceDate": "2026-05-14T13:43:44Z"}),
                false,
            ),
            (
                "modern v2 shape",
                json!({"@context": [CREDENTIALS_V2], "validFrom": "2026-05-14T13:43:44Z"}),
                false,
            ),
            (
                "non-array context",
                json!({"@context": CREDENTIALS_V2, "issuanceDate": "2026-05-14T13:43:44Z"}),
                false,
            ),
        ];
        for (name, vc, expected) in cases {
            assert_eq!(is_legacy_vc(&vc), expected, "case: {name}");
        }
    }

    #[test]
    fn overrides_only_statements_embedding_a_legacy_credential() {
        let registration: Value = serde_json::from_str(REGISTRATION).unwrap();
        assert_eq!(
            statement_context_overrides(&registration),
            Some(legacy_context_overrides())
        );

        let mut current = registration.clone();
        let credential = current["credential"].as_object_mut().unwrap();
        credential.remove("issuanceDate");
        assert_eq!(statement_context_overrides(&current), None);

        let data = json!({
            "@type": "DataRegistration",
            "data": "urn:cid:bafkr4ibthuzk3zug7ghmx63yjqaiu6rx4hhfdv3453j5bodskgw57bx2ya",
        });
        assert_eq!(statement_context_overrides(&data), None);
    }

    #[test]
    fn the_pinned_contexts_parse() {
        for (url, json) in legacy_context_overrides() {
            serde_json::from_str::<Value>(&json).unwrap_or_else(|e| panic!("{url}: {e}"));
        }
    }
}
