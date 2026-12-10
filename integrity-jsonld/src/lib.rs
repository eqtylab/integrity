/// Credentials from before ssi 0.16, and the contexts they were made under.
pub mod legacy;
/// JSON-LD context loading utilities.
pub mod loader;
/// N-Quads parsing and canonicalization utilities.
pub mod nquads;
/// JSON-LD to N-Quads conversion.
pub mod to_nquads;
mod top_level_context;

use anyhow::Result;
use cid::{multihash::Multihash as MultihashGeneric, Cid};
use serde_json::Value;

use crate::{
    legacy::statement_context_overrides, nquads::canonicalize_nquads,
    to_nquads::jsonld_to_nquads_with_overrides,
};

type Multihash = MultihashGeneric<64>;

const MULTICODEC_RDFC_1_0: u64 = 0xb403;

/// Returns the Integrity Graph common context link as a CID URN.
///
/// # Returns
/// URN string in format `urn:cid:{cid}` for the IG common context.
pub fn ig_common_context_link() -> String {
    let cid: &'static str = "bafkr4icploa577ziqnb57jlpoj7l2hi5kgt3knxpdtunlttjd3q33zeqpy";

    format!("urn:cid:{cid}").trim_end().to_owned()
}

/// Computes RDFC CID for JSON-LD data.
///
/// Converts JSON-LD to N-Quads, canonicalizes using URDNA2015, and computes a CID.
/// A statement embedding a legacy credential is expanded under the contexts it was
/// hashed with, as in [`canon_nquads_from_jsonld`].
///
/// # Arguments
/// * `jsonld` - JSON-LD document as a serde_json::Value.
///
/// # Returns
/// Tuple of (CID string, canonicalized N-Quads bytes).
pub async fn compute_rdfc_cid_for_jsonld(jsonld: Value) -> Result<(String, Vec<u8>)> {
    let canon_nquads = canon_nquads_from_jsonld(jsonld).await?;

    let cid = blake3_cid(MULTICODEC_RDFC_1_0, canon_nquads.as_bytes())?;

    Ok((cid, canon_nquads.as_bytes().to_vec()))
}

/// Converts JSON-LD to canonical N-Quads format.
///
/// A statement embedding a legacy credential is expanded under the contexts it was
/// hashed with ([`legacy::statement_context_overrides`]), so its canonical form is
/// the one its CID was computed over.
///
/// # Arguments
/// * `jsonld` - JSON-LD document as a serde_json::Value.
///
/// # Returns
/// Canonicalized N-Quads string.
pub async fn canon_nquads_from_jsonld(jsonld: Value) -> Result<String> {
    let overrides = statement_context_overrides(&jsonld);
    let nquads = jsonld_to_nquads_with_overrides(jsonld, None, overrides).await?;

    canonicalize_nquads(nquads)
}

fn blake3_cid(codec: u64, data: &[u8]) -> Result<String> {
    #[cfg(not(target_arch = "wasm32"))]
    let hash = iroh_blake3::hash(data);

    #[cfg(target_arch = "wasm32")]
    let hash = blake3::hash(data);

    let multihash = Multihash::wrap(0x1e, hash.as_bytes())?;
    Ok(Cid::new_v1(codec, multihash).to_string())
}

#[cfg(test)]
mod tests {
    use futures::executor::block_on;

    use super::*;

    #[test]
    fn legacy_credential_registration_rehashes_to_its_id() {
        let mut statement: Value = serde_json::from_str(include_str!(
            "../../fixtures/legacy-vc/credential-registration.json"
        ))
        .unwrap();
        let id = statement.as_object_mut().unwrap().remove("@id").unwrap();

        let (cid, canon) = block_on(compute_rdfc_cid_for_jsonld(statement.clone())).unwrap();
        assert_eq!(format!("urn:cid:{cid}"), id.as_str().unwrap());
        assert_eq!(
            block_on(canon_nquads_from_jsonld(statement.clone()))
                .unwrap()
                .as_bytes(),
            canon
        );
        // `issuanceDate` is part of the hash only under the legacy contexts.
        assert!(String::from_utf8(canon).unwrap().contains("issuanceDate"));

        statement["credential"]["issuanceDate"] = "2025-10-03T20:12:41Z".into();
        let (tampered, _) = block_on(compute_rdfc_cid_for_jsonld(statement)).unwrap();
        assert_ne!(format!("urn:cid:{tampered}"), id.as_str().unwrap());
    }
}
