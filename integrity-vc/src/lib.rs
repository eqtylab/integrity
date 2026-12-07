mod signer_adapter;

use std::collections::HashMap;

use anyhow::{anyhow, bail, Result};
use chrono::{DateTime, Utc};
use integrity_jsonld::legacy;
use integrity_signer::SignerType;
use serde_json::Value;
/// Re-export so callers (FFI, lineage-models, examples) don't depend on ssi
/// crate paths directly.
pub use ssi::claims::vc::v2::syntax::JsonCredential as Credential;
use ssi::{
    claims::{
        data_integrity::{AnySuite, CryptographicSuite, DataIntegrity, ProofOptions},
        vc::v2::syntax::JsonCredential,
        Invalid, InvalidClaims, InvalidProof, ProofValidationError, SignatureEnvironment,
        VerificationParameters,
    },
    dids::{AnyDidMethod, VerificationMethodDIDResolver},
    verification_methods::{AnyMethod, ProofPurpose},
};

use crate::signer_adapter::IntegritySigner;

/// A signed VC: a `JsonCredential` (W3C VC 2.0 syntax) bundled with one or
/// more Data-Integrity proofs from any supported cryptosuite.
pub type SignedVc = DataIntegrity<JsonCredential, AnySuite>;

/// Build an unsigned `JsonCredential` with the EQTY-flavored `@context`
/// bundle attached, ready to be passed to [`sign_vc`].
///
/// `@context` entries on the returned credential:
///   - `https://www.w3.org/ns/credentials/v2` — added by
///     `JsonCredential::default` (required by VC 2.0).
///   - `https://w3id.org/security/v2` — defines Data-Integrity proof
///     terms not covered by the v2 base context.
///   - `{"@vocab": "https://eqtylab.io/terms/"}` — an inline vocabulary
///     mapping for the EQTY-namespaced terms used by VComp evidence and
///     policy compliance VCs (`EqtyVComp*Evidence`, `report`,
///     `certificateChain`, `policy`, `statements`, …). Using `@vocab`
///     rather than a fetched/CID-pinned context document keeps the VC
///     self-describing: any term not already defined by the v2/security
///     contexts expands under this namespace, so no external schema is
///     required to canonicalize or verify.
///
/// `subject` must be a JSON object. Bare-identifier callers should wrap
/// as `serde_json::json!({"id": id})` before passing.
///
/// `credential_type`, when provided, is appended to the credential's
/// `type` array alongside the default `VerifiableCredential` entry.
///
/// All evidence entries are deserialized into the default
/// `MaybeIdentifiedTypedObject` evidence type, which keeps `type` typed
/// and routes any extra keys (`report`, `certificateChain`, …) into
/// `extra_properties`.
pub fn build_unsigned_with_eqty_contexts(
    id: &str,
    issuer_did: &str,
    subject: Value,
    credential_type: Option<&str>,
    valid_from: Option<DateTime<Utc>>,
    valid_until: Option<DateTime<Utc>>,
    evidence: Vec<Value>,
) -> Result<JsonCredential> {
    use iref::{IriRefBuf, UriBuf};
    use ssi::{
        claims::vc::syntax::{IdOr, MaybeIdentifiedTypedObject, NonEmptyObject, NonEmptyVec},
        json_ld::syntax::ContextEntry,
    };

    let subject_non_empty: NonEmptyObject = serde_json::from_value(subject)
        .map_err(|e| anyhow!("credential subject must be a non-empty JSON object: {e}"))?;

    let id_uri = UriBuf::new(id.as_bytes().to_vec())
        .map_err(|e| anyhow!("invalid credential id '{id}': {e:?}"))?;
    let issuer_uri = UriBuf::new(issuer_did.as_bytes().to_vec())
        .map_err(|e| anyhow!("invalid issuer DID '{issuer_did}': {e:?}"))?;

    let mut credential = JsonCredential::new(
        Some(id_uri),
        IdOr::Id(issuer_uri),
        NonEmptyVec::new(subject_non_empty),
    );

    if let Some(credential_type) = credential_type {
        let mut credential_json = serde_json::to_value(&credential)?;
        let types = credential_json
            .get_mut("type")
            .and_then(Value::as_array_mut)
            .ok_or_else(|| anyhow!("credential type must serialize as an array"))?;

        if !types
            .iter()
            .any(|value| value.as_str() == Some(credential_type))
        {
            types.push(Value::String(credential_type.to_string()));
        }

        credential = serde_json::from_value(credential_json)?;
    }

    if let Some(dt) = valid_from {
        credential.valid_from = Some(xsd_types::DateTimeStamp::from(dt).into());
    }
    if let Some(dt) = valid_until {
        credential.valid_until = Some(xsd_types::DateTimeStamp::from(dt).into());
    }

    // `https://w3id.org/security/v2` — Data-Integrity proof terms not
    // covered by the v2 base context.
    credential.context.insert(ContextEntry::IriRef(
        IriRefBuf::new("https://w3id.org/security/v2".to_string())
            .map_err(|e| anyhow!("invalid context IRI: {e:?}"))?,
    ));

    // EQTY-namespaced terms (`EqtyVComp*Evidence`, `report`,
    // `certificateChain`, `policy`, `statements`, …) are mapped with an
    // inline `@vocab` instead of a CID-pinned context document, so the VC
    // is self-describing and needs no external schema to canonicalize.
    // Terms already defined by the v2/security contexts keep their
    // mappings; anything else expands under this namespace.
    let eqty_vocab: ContextEntry = serde_json::from_value(serde_json::json!({
        "@vocab": "https://eqtylab.io/terms/"
    }))
    .map_err(|e| anyhow!("failed to build EQTY @vocab context entry: {e}"))?;
    credential.context.insert(eqty_vocab);

    credential.evidence = evidence
        .into_iter()
        .map(|v| {
            serde_json::from_value::<MaybeIdentifiedTypedObject>(v)
                .map_err(|e| anyhow!("invalid evidence entry: {e}"))
        })
        .collect::<Result<Vec<_>>>()?;

    Ok(credential)
}

/// Creates and signs a Verifiable Credential.
///
/// # Arguments
/// * `subject` - Credential subject. If it parses as a JSON object, used
///   directly; otherwise wrapped as `{"id": subject}`.
/// * `signer` - Signer for the credential. The issuer DID is derived from
///   `signer.get_did_doc().id`.
pub async fn issue_vc(subject: &str, signer: SignerType) -> Result<SignedVc> {
    log::debug!("Issuing VC for '{subject}'");
    let adapter = IntegritySigner::new(signer);
    let unsigned = build_unsigned(subject, &adapter)?;
    log::trace!("Unsigned VC: {}", serde_json::to_string_pretty(&unsigned)?);
    // `build_unsigned` only ever attaches the W3C base contexts, so there is
    // nothing here a caller could need to supply.
    sign(unsigned, adapter, None).await
}

/// Creates and signs a revocable Verifiable Credential.
///
/// Builds an unsigned VC, posts it to the vc-status-server at
/// `status_server_url` to allocate status-list slots, then signs the
/// returned VC (which now carries `credentialStatus` entries) and returns
/// it as a typed `SignedVc`.
///
/// The server's response shape (multi-entry `credentialStatus`) is now
/// natively supported by `JsonCredential` v2.
///
/// This is a thin wrapper over [`allocate_credential_status`] (the
/// allocate-and-augment step) followed by signing; callers holding a
/// pre-built unsigned credential should reach for that helper directly.
pub async fn issue_revocable_vc(
    subject: &str,
    signer: SignerType,
    status_server_url: &str,
    status_server_jwt: &str,
) -> Result<SignedVc> {
    log::debug!("Issuing revocable VC for '{subject}' via {status_server_url}");

    let adapter = IntegritySigner::new(signer);
    let unsigned = build_unsigned(subject, &adapter)?;
    let allocated =
        allocate_credential_status(unsigned, status_server_url, status_server_jwt).await?;
    sign(allocated, adapter, None).await
}

/// Allocates credential-status slots for an already-built unsigned
/// `JsonCredential` against a vc-status-server, returning the augmented
/// unsigned credential.
///
/// This is the lower-level half of [`issue_revocable_vc`], exposed so
/// callers who assemble their own credential — e.g. via
/// [`build_unsigned_with_eqty_contexts`], or any other path that yields a
/// [`Credential`] — can opt into revocability without going through the
/// subject-string builder. It POSTs the serialized credential to
/// `{status_server_url}/credentials/status/allocate` with
/// `status_server_jwt` as a Bearer token; the server reserves a slot in
/// its revocation and suspension bitstrings and echoes the credential
/// back with the matching `credentialStatus` entries appended.
///
/// The returned credential is still **unsigned** — feed it straight into
/// [`sign_vc`] to obtain a [`SignedVc`]. The server's response shape
/// (multi-entry `credentialStatus`) is natively supported by
/// `JsonCredential` v2, so the augmented credential round-trips through
/// serde without manual JSON surgery.
///
/// # Errors
///
/// Returns an error if the credential can't be serialized, the HTTP
/// request fails, the server responds non-2xx (its response body is
/// surfaced verbatim), or the response body doesn't parse back as a
/// `JsonCredential`.
pub async fn allocate_credential_status(
    unsigned: JsonCredential,
    status_server_url: &str,
    status_server_jwt: &str,
) -> Result<JsonCredential> {
    let unsigned_json = serde_json::to_string(&unsigned)?;
    log::trace!("Unsigned VC sent to status server: {unsigned_json}");

    let url = format!(
        "{}/credentials/status/allocate",
        status_server_url.trim_end_matches('/')
    );
    let resp = reqwest::Client::new()
        .post(&url)
        .bearer_auth(status_server_jwt)
        .header("Content-Type", "application/json")
        .body(unsigned_json)
        .send()
        .await?;

    let status = resp.status();
    let body = resp.text().await?;
    log::trace!("Status server response ({status}): {body}");

    if !status.is_success() {
        bail!("status server allocate failed ({status}): {body}");
    }

    serde_json::from_str(&body)
        .map_err(|e| anyhow!("failed to parse allocated VC as JsonCredential: {e}. Body: {body}"))
}

/// Signs an already-built unsigned `JsonCredential`.
///
/// `contexts` maps a context URL to the JSON-LD context document served
/// there, for any `@context` entry this library does not already bundle.
/// Signing canonicalizes the credential, so every context it references
/// has to resolve — an unknown one is a hard error, never a silent skip.
/// A credential using only the W3C base contexts can pass `None`.
///
/// Fails with [`IssuerNotSigner`] if the credential's `issuer` is not the
/// signer's DID, since [`verify_vc`] would reject the result.
pub async fn sign_vc(
    unsigned: JsonCredential,
    signer: SignerType,
    contexts: Option<HashMap<String, String>>,
) -> Result<SignedVc> {
    let adapter = IntegritySigner::new(signer);
    sign(unsigned, adapter, contexts).await
}

/// Verifies a signed VC's Data-Integrity proof, and that it was made with a key
/// of the credential's `issuer`.
///
/// **Cryptographic proof check only.** This function does not look at
/// the `credentialStatus` field, never fetches a status-list credential,
/// and never reads a revocation bit. To learn whether a credential has
/// been revoked or suspended, call [`check_credential_status`]
/// separately.
///
/// The split is deliberate. Proof verification here is offline (modulo
/// DID resolution, which for `did:key` is also offline) and
/// deterministic: it is purely a function of the input bytes plus the
/// contexts available to it. Status checking necessarily fetches
/// external bitstring lists over HTTP and so is treated as an opt-in
/// operation with different failure modes and security posture.
///
/// `contexts` maps a context URL to the JSON-LD context document served
/// there, for any `@context` entry this library does not already bundle.
/// Nothing is fetched on your behalf: a credential referencing a context
/// that is neither bundled nor supplied fails rather than verifying
/// against a partial vocabulary. It is ignored for pre-ssi-0.16 credentials,
/// which resolve against their own pinned documents.
///
/// Returns a human-readable summary on success. When the credential is not
/// accepted, the error carries a [`VcVerificationError`] saying why; recover it
/// with `err.downcast_ref::<VcVerificationError>()` rather than matching on the
/// message.
pub async fn verify_vc(vc_json: &str, contexts: Option<HashMap<String, String>>) -> Result<String> {
    verify_vc_with_date_time(vc_json, contexts, None).await
}

/// Why [`verify_vc`] or [`verify_vc_at`] did not accept a credential.
///
/// It travels inside the returned `anyhow::Error`, so the functions' signatures
/// are unchanged; `err.downcast_ref::<VcVerificationError>()` recovers it, and
/// [`code`](Self::code) gives a stable reason code. The messages keep their
/// prefixes (`invalid VC proof:`, `verification error:`), but what follows a claim or proof failure's prefix is new text,
/// no longer ssi's Debug output: `Claims(Expired { .. })` now reads `expired:
/// valid until …, judged at …`. Match on the variant, not the message. ssi
/// reports an unsupported suite, a context that did not load and a key that did
/// not resolve all as one untyped error, so `UnsupportedSuite`,
/// `UnresolvedContext` and `UnresolvedKey` are recognised from the start of its
/// message; one that is not recognised is `Unverifiable`. Errors
/// that say nothing about the credential itself, such as a caller-supplied
/// context that does not parse, are not of this type.
///
/// Every variant means the credential is not accepted. `UnsupportedSuite`,
/// `UnresolvedContext`, `UnresolvedKey` and `Unverifiable` say the proof could
/// not be completed, but what they come from (`proof.type`, `@context`,
/// `proof.verificationMethod`) is part of the credential, so a credential that
/// was altered there reads the same way. Treat them as a rejection, never as
/// "not checked".
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum VcVerificationError {
    /// `validUntil` is before the time the credential was judged at. The claims
    /// are validated before the proof, so the signature was not checked.
    Expired {
        /// The credential's `validUntil`.
        valid_until: DateTime<Utc>,
        /// The time it was judged at: now, or the `at` of [`verify_vc_at`].
        at: DateTime<Utc>,
    },
    /// `validFrom` is after the time the credential was judged at. The
    /// signature was not checked.
    NotYetValid {
        /// The credential's `validFrom`.
        valid_from: DateTime<Utc>,
        /// The time it was judged at.
        at: DateTime<Utc>,
    },
    /// Another claim failed validation. The signature was not checked.
    InvalidClaims(String),
    /// The signature does not verify under the key the proof names.
    InvalidSignature,
    /// The proof is present but does not fit the key or algorithm it names.
    InvalidProof(String),
    /// No proof was made with a key of the credential's `issuer`, so the
    /// credential could have been signed by anyone. It is checked before the
    /// dates and the signature, so neither was checked.
    IssuerKeyMismatch {
        /// The credential's `issuer`.
        issuer: String,
        /// The DID controlling each proof's key, in proof order.
        signers: Vec<String>,
    },
    /// The input is not a well-formed credential: it is not JSON, the JSON
    /// does not have a credential's shape, or its JSON-LD does not expand (an
    /// invalid `@type`, for example). Like every variant it is a rejection:
    /// editing a signed credential can produce it (a `proof.jws` that is not a
    /// JWS, an invalid `@type`), so it must not be read as "not checked". The
    /// FFI reports it as `IG_STATUS_JSON_ERROR`, as it did before this type
    /// existed.
    Malformed(String),
    /// The credential has no proof.
    MissingProof,
    /// The proof's cryptographic suite is not one this library verifies, so
    /// the proof could not be completed. A rejection: see the type's docs.
    UnsupportedSuite(String),
    /// A JSON-LD context the credential names did not load, so the proof could
    /// not be completed. A rejection: see the type's docs.
    UnresolvedContext(String),
    /// The key the proof names did not resolve: its DID could not be resolved,
    /// or the DID's document has no such key. A rejection: see the type's
    /// docs.
    UnresolvedKey(String),
    /// The proof could not be completed, for a reason the other variants do not
    /// name. A rejection: see the type's docs.
    Unverifiable(String),
}

impl VcVerificationError {
    /// A stable reason code: `expired`, `not_yet_valid`, `invalid_claims`,
    /// `invalid_signature`, `missing_proof`, `invalid_proof`,
    /// `issuer_key_mismatch`, `malformed`, `unsupported_suite`, `unresolved_context`, `unresolved_key`,
    /// or `unverifiable`.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Expired { .. } => "expired",
            Self::NotYetValid { .. } => "not_yet_valid",
            Self::InvalidClaims(_) => "invalid_claims",
            Self::InvalidSignature => "invalid_signature",
            Self::InvalidProof(_) => "invalid_proof",
            Self::IssuerKeyMismatch { .. } => "issuer_key_mismatch",
            Self::Malformed(_) => "malformed",
            Self::MissingProof => "missing_proof",
            Self::UnsupportedSuite(_) => "unsupported_suite",
            Self::UnresolvedContext(_) => "unresolved_context",
            Self::UnresolvedKey(_) => "unresolved_key",
            Self::Unverifiable(_) => "unverifiable",
        }
    }
}

impl std::fmt::Display for VcVerificationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Expired { valid_until, at } => write!(
                f,
                "invalid VC proof: expired: valid until {}, judged at {}",
                valid_until.to_rfc3339(),
                at.to_rfc3339()
            ),
            Self::NotYetValid { valid_from, at } => write!(
                f,
                "invalid VC proof: not yet valid: valid from {}, judged at {}",
                valid_from.to_rfc3339(),
                at.to_rfc3339()
            ),
            Self::InvalidClaims(e) => write!(f, "invalid VC proof: invalid claims: {e}"),
            Self::InvalidSignature => write!(f, "invalid VC proof: invalid signature"),
            Self::InvalidProof(e) => write!(f, "invalid VC proof: {e}"),
            Self::IssuerKeyMismatch { issuer, signers } => write!(
                f,
                "invalid VC proof: signed by `{}`, not by a key of the issuer `{issuer}`",
                signers.join("`, `")
            ),
            Self::Malformed(e) => write!(f, "malformed VC: {e}"),
            Self::MissingProof => write!(f, "invalid VC proof: missing proof"),
            Self::UnsupportedSuite(e)
            | Self::UnresolvedContext(e)
            | Self::UnresolvedKey(e)
            | Self::Unverifiable(e) => write!(f, "verification error: {e}"),
        }
    }
}

impl std::error::Error for VcVerificationError {}

/// [`sign_vc`] was asked to sign a credential whose `issuer` is not the
/// signer's DID. [`verify_vc`] would reject the result, so nothing is signed.
/// Recover it with `err.downcast_ref::<IssuerNotSigner>()`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssuerNotSigner {
    /// The credential's `issuer`.
    pub issuer: String,
    /// The signer's DID.
    pub signer: String,
}

impl std::fmt::Display for IssuerNotSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "credential issuer `{}` is not the signer `{}`",
            self.issuer, self.signer
        )
    }
}

impl std::error::Error for IssuerNotSigner {}

impl From<Invalid> for VcVerificationError {
    fn from(e: Invalid) -> Self {
        match e {
            Invalid::Claims(InvalidClaims::Expired { now, valid_until }) => Self::Expired {
                valid_until,
                at: now,
            },
            Invalid::Claims(InvalidClaims::Premature { now, valid_from }) => Self::NotYetValid {
                valid_from,
                at: now,
            },
            Invalid::Claims(other) => Self::InvalidClaims(other.to_string()),
            Invalid::Proof(InvalidProof::Signature) => Self::InvalidSignature,
            Invalid::Proof(InvalidProof::Missing) => Self::MissingProof,
            Invalid::Proof(other) => Self::InvalidProof(other.to_string()),
        }
    }
}

/// ssi reports some verdicts on the proof as errors from `verify` rather than
/// as an `Invalid` outcome. Those are verdicts all the same. What stopped the
/// proof from being completed gets the variant that names it
/// (`UnsupportedSuite`, `UnresolvedContext`, `UnresolvedKey`), or
/// `Unverifiable` when ssi's message is not recognised; each is still a
/// rejection.
impl From<ProofValidationError> for VcVerificationError {
    fn from(e: ProofValidationError) -> Self {
        use ProofValidationError as P;
        match e {
            P::InvalidSignature | P::MissingSignature => Self::InvalidSignature,
            P::InvalidProof
            | P::InvalidProofOptions
            | P::InvalidKey
            | P::MissingPublicKey
            | P::AmbiguousPublicKey
            | P::InvalidKeyController
            | P::InvalidKeyUse
            | P::MissingAlgorithm
            | P::InvalidVerificationMethod(_) => Self::InvalidProof(e.to_string()),
            // ssi reports an unsupported suite, a context that did not load and a
            // key that did not resolve alike as `Other(String)`, so they are told
            // apart by the start of the message. A message not recognised here
            // stays `Unverifiable`, and the tests pin the prefixes against ssi.
            P::Other(message) => Self::from_unchecked_reason(message),
            // Context loading (Preparation) and input the suite could not
            // process stop the check before any verdict.
            _ => Self::Unverifiable(e.to_string()),
        }
    }
}

impl VcVerificationError {
    /// Names why ssi stopped the check before a verdict, from its message.
    fn from_unchecked_reason(message: String) -> Self {
        if message.starts_with("unsupported cryptographic suite") {
            Self::UnsupportedSuite(message)
        } else if message.starts_with("JSON-LD expansion failed") {
            // ssi gives every expansion failure this prefix. Only a context that
            // did not load is unresolved; otherwise the credential's own JSON-LD
            // is invalid.
            // Both of ssi's expansion errors (the credential's and the proof
            // configuration's) carry json-ld's own phrase for a failed load.
            if message.contains("Context processing failed: loading document") {
                Self::UnresolvedContext(message)
            } else {
                Self::Malformed(message)
            }
        } else if message.starts_with("internal error: DID resolution failed")
            || message.starts_with("internal error: could not find resource")
        {
            Self::UnresolvedKey(message)
        } else {
            Self::Unverifiable(message)
        }
    }
}

/// Verifies a signed VC's Data-Integrity proof as of the time `at`,
/// instead of the current time.
///
/// Behaves like [`verify_vc`], except that the credential's `validFrom` /
/// `validUntil` are checked against `at` rather than now. For legacy
/// credentials, see below.
///
/// # Why use this
///
/// [`verify_vc`] checks the validity period before it checks the signature.
/// An expired credential is therefore rejected immediately, and its
/// signature is never examined. To find out whether an expired credential
/// was genuinely signed and valid at some earlier time, pass a time inside
/// its validity period as `at`.
///
/// # Choosing `at`
///
/// The result is only as meaningful as the `at` you pass. Pick a time that
/// falls within the credential's validity period.
///
/// The proof's `created` timestamp is often a good choice, but not always.
/// [`sign_vc`] backdates `created` by one hour. If the credential's
/// `validFrom` was set to the signing time, `created` falls *before*
/// `validFrom` and the check fails. In that case, use `validFrom` as `at`.
///
/// # Legacy credentials
///
/// Credentials created before ssi 0.16 ([`is_legacy_vc`]) have their dates
/// judged at `at` too: `validFrom`, and `validUntil` or `expirationDate`, give
/// [`VcVerificationError::Expired`] and [`VcVerificationError::NotYetValid`] as
/// on the current path. Their proof's `created` must also be no later than
/// `at`.
pub async fn verify_vc_at(
    vc_json: &str,
    contexts: Option<HashMap<String, String>>,
    at: DateTime<Utc>,
) -> Result<String> {
    verify_vc_with_date_time(vc_json, contexts, Some(at)).await
}

/// Whether the credential's dates were judged at `at` (or now, when `at` is
/// `None`), given `outcome`, the result of [`verify_vc_with_date_time`] for the
/// same `vc_json` and `at`.
///
/// It is `false` when the dates were never judged: the call failed before a
/// verdict, with [`VcVerificationError::Malformed`] (input that is not a
/// well-formed credential, including JSON-LD that does not expand), or with
/// [`VcVerificationError::IssuerKeyMismatch`], which is checked first.
/// Otherwise it is `true`, whether the credential was accepted or rejected.
/// Legacy credentials ([`is_legacy_vc`]) are judged at `at` like any other.
pub fn at_applied(_vc_json: &str, _at: Option<DateTime<Utc>>, outcome: &Result<String>) -> bool {
    match outcome {
        Ok(_) => true,
        Err(e) => matches!(
            e.downcast_ref::<VcVerificationError>(),
            Some(reason) if !matches!(
                reason,
                VcVerificationError::Malformed(_) | VcVerificationError::IssuerKeyMismatch { .. }
            )
        ),
    }
}

/// [`verify_vc`] when `at` is `None`, [`verify_vc_at`] otherwise, for callers
/// whose check time is optional.
pub async fn verify_vc_with_date_time(
    vc_json: &str,
    contexts: Option<HashMap<String, String>>,
    at: Option<DateTime<Utc>>,
) -> Result<String> {
    if is_legacy_vc(vc_json) {
        // `contexts` deliberately does not reach the legacy path; see
        // `verify_legacy_vc`. Boxed so this future's type does not nest a
        // second verification future, which overflows callers' recursion limit.
        return Box::pin(verify_legacy_vc(vc_json, at)).await;
    }

    let vc: SignedVc = serde_json::from_str(vc_json).map_err(|e| {
        VcVerificationError::Malformed(format!("not a well-formed signed credential: {e}"))
    })?;
    let resolver = VerificationMethodDIDResolver::<_, AnyMethod>::new(AnyDidMethod::default());
    let loader = integrity_jsonld::loader::loader(contexts)?;
    let mut params = VerificationParameters::from_resolver(resolver).with_json_ld_loader(loader);
    if let Some(at) = at {
        params = params.with_date_time(at);
    }
    // Before `verify`, so no key resolves for a credential with no proof by the
    // issuer. With one, ssi may still resolve the keys of the other proofs.
    check_signed_by_issuer(&vc)?;
    let outcome = vc.verify(params).await.map_err(VcVerificationError::from)?;
    outcome.map_err(VcVerificationError::from)?;
    Ok("VC verification result: ok".to_string())
}

/// The DID controlling the key `verification_method` names: the IRI before `#`.
fn key_controller(verification_method: &str) -> &str {
    verification_method
        .split_once('#')
        .map_or(verification_method, |(controller, _)| controller)
}

/// Requires a proof made with a key of the credential's `issuer`.
///
/// ssi checks each proof against the key its `verificationMethod` names, but
/// not that the key belongs to the `issuer`, so without this a credential could
/// name any issuer and be signed by any key. A key belongs to the issuer when
/// its controller, the `verificationMethod` IRI before `#`, is the issuer's
/// DID. One such proof is enough, since ssi requires every proof to verify,
/// but ssi then resolves the key of every proof, including those of other
/// parties.
///
/// A credential with no proof passes, for `verify` to report as
/// [`VcVerificationError::MissingProof`] once it has judged the dates.
fn check_signed_by_issuer(vc: &SignedVc) -> Result<(), VcVerificationError> {
    let issuer = vc.claims.issuer.id().as_str();
    let signers: Vec<&str> = vc
        .proofs
        .iter()
        .map(|proof| key_controller(proof.verification_method.id().as_str()))
        .collect();
    if signers.is_empty() || signers.contains(&issuer) {
        Ok(())
    } else {
        Err(VcVerificationError::IssuerKeyMismatch {
            issuer: issuer.to_string(),
            signers: signers.into_iter().map(String::from).collect(),
        })
    }
}

/// Outcome of a credential-status check.
///
/// Each field is `None` when the credential carries no `credentialStatus`
/// entry for that purpose, `Some(false)` when the status bit is clear, and
/// `Some(true)` when set. If a credential has multiple entries for the
/// same purpose (uncommon but spec-legal), their bits are OR'd — any one
/// set marks the credential as revoked/suspended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CredentialStatus {
    pub revoked: Option<bool>,
    pub suspended: Option<bool>,
}

/// Reads the bits referenced by the credential's `credentialStatus`
/// entries and reports whether revocation / suspension are set.
///
/// **Does not verify the input credential's own Data-Integrity proof.**
/// By design — proof verification belongs to [`verify_vc`]. Status truth
/// and signature truth are separate concerns; bundling them into one
/// call would couple two independent failure modes ("revoked" vs
/// "forged") and make the proof check implicit. Pair both functions
/// when you need both answers.
///
/// For each `credentialStatus` entry, fetches the referenced
/// `BitstringStatusListCredential`, **verifies that credential's own
/// Data-Integrity proof**, confirms it was signed by `status_list_signer`,
/// decodes the multibase/gzipped bitstring, and reads the bit at
/// `statusListIndex`. The two purposes (`"revocation"`, `"suspension"`)
/// are reported independently in the returned [`CredentialStatus`];
/// multiple entries for the same purpose are OR'd (any set ⇒ revoked).
///
/// # Required: `status_list_signer`
///
/// The DID expected to have signed every fetched status-list credential
/// — typically the issuer's DID, or the status server's DID if the
/// issuer delegates status-list signing. We refuse to read a status
/// from a list that is unsigned, signed by a DID other than
/// `status_list_signer`, or whose proof doesn't verify. Without this
/// pin, an attacker who can intercept the GET (DNS hijack, compromised
/// CDN, MITM on a non-TLS hop) could substitute their own valid
/// DID-signed bitstring and silently unflip the revocation bit. The
/// comparison is on the controller DID — everything before `#` in the
/// proof's `verificationMethod` IRI — so key rotation within the same
/// DID document is accepted; a different controller is not.
///
/// # No-status / legacy / unsupported cases
///
/// - No `credentialStatus` field, `null`, or empty array → both fields
///   `None`. (`status_list_signer` is ignored in this case.)
/// - Legacy (pre-ssi-0.16) VCs → both fields `None`: revocable VCs are
///   a post-VC-2.0 feature and legacy VCs by construction don't carry
///   `credentialStatus`.
/// - `"message"`-purpose entries are skipped (out of scope here).
pub async fn check_credential_status(
    vc_json: &str,
    status_list_signer: &str,
) -> Result<CredentialStatus> {
    check_credential_status_inner(vc_json, Some(status_list_signer), false).await
}

/// Which status bit a [`update_credential_status`] write targets.
///
/// A deliberate local mirror of the two *writable* purposes. We don't
/// re-export `ssi_status`'s `StatusPurpose` (which also carries a
/// `Message` variant that has no meaning for a revoke/suspend write), so
/// the crate's public surface stays free of `ssi` crate paths — matching
/// the policy behind the local [`CredentialStatus`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StatusPurpose {
    Revocation,
    Suspension,
}

impl StatusPurpose {
    /// The wire string the vc-status-server expects in `statusPurpose`,
    /// and the value `credentialStatus` entries are matched against.
    fn as_str(self) -> &'static str {
        match self {
            StatusPurpose::Revocation => "revocation",
            StatusPurpose::Suspension => "suspension",
        }
    }
}

/// Flips a credential's revocation or suspension bit on the
/// vc-status-server.
///
/// The write-side counterpart to [`check_credential_status`]: where that
/// function fetches a bitstring and reads a bit, this asks the server that
/// owns the bitstring to set or clear it. It POSTs to
/// `{status_server_url}/credentials/status` with `status_server_jwt` as a
/// Bearer token, identifying the credential by its top-level `id` and
/// forwarding the matching `credentialStatus` entry verbatim so the server
/// can cross-check it against the allocation it recorded at issuance.
///
/// `status = true` sets the bit (revoked / suspended); `status = false`
/// clears it. Returns the server-confirmed resulting bit (from the
/// `{"status": <bool>}` response) — which, for an idempotent no-op, equals
/// the value you passed.
///
/// # Revocation is one-way
///
/// The server refuses to clear a `revocation` bit once set (it answers
/// `409 revocation_irreversible`, surfaced here as an error). Suspension
/// is freely reversible — see [`suspend_vc`] / [`unsuspend_vc`]. This
/// asymmetry is why the purpose and `status` are explicit parameters
/// rather than the API implying a symmetry the server doesn't honor.
///
/// # Entry selection
///
/// The credential must carry exactly one `credentialStatus` entry whose
/// `statusPurpose` matches `purpose`. The whole entry object is forwarded
/// as-is (the server reads only `type`, `statusPurpose`, `statusListIndex`
/// and `statusListCredential` and ignores the rest, so the entry's `id`
/// rides along harmlessly). It is an error if the credential has no `id`,
/// no entry for the requested purpose, or more than one — a write can't
/// guess which allocation to flip. Legacy (pre-ssi-0.16) VCs never carry
/// `credentialStatus` and are rejected outright.
///
/// # Errors
///
/// Returns an error if `vc_json` isn't valid JSON, lacks a top-level
/// `id`, is a legacy VC, has zero or multiple matching entries, the HTTP
/// request fails, or the server responds non-2xx (its response body is
/// surfaced verbatim, including the `{"error","message"}` payload).
pub async fn update_credential_status(
    vc_json: &str,
    purpose: StatusPurpose,
    status: bool,
    status_server_url: &str,
    status_server_jwt: &str,
) -> Result<bool> {
    if is_legacy_vc(vc_json) {
        bail!("legacy VCs do not carry credentialStatus; nothing to update");
    }

    let v: Value =
        serde_json::from_str(vc_json).map_err(|e| anyhow!("input is not valid JSON: {e}"))?;

    let credential_id = v
        .get("id")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("credential has no top-level `id`; cannot update status"))?;

    let purpose_str = purpose.as_str();
    let entries: Vec<&Value> = match v.get("credentialStatus") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(arr)) => arr.iter().collect(),
        Some(single) => vec![single],
    };
    let mut matching = entries
        .into_iter()
        .filter(|e| e.get("statusPurpose").and_then(Value::as_str) == Some(purpose_str));
    let entry = matching.next().ok_or_else(|| {
        anyhow!("credential has no `{purpose_str}` credentialStatus entry to update")
    })?;
    if matching.next().is_some() {
        bail!(
            "credential has multiple `{purpose_str}` credentialStatus entries; \
             refusing to guess which to update"
        );
    }

    let body = serde_json::json!({
        "credentialId": credential_id,
        "credentialStatus": entry,
        "status": status,
    });

    let url = format!(
        "{}/credentials/status",
        status_server_url.trim_end_matches('/')
    );
    log::debug!(
        "Updating credential status for '{credential_id}' ({purpose_str}={status}) via {url}"
    );

    let resp = reqwest::Client::new()
        .post(&url)
        .bearer_auth(status_server_jwt)
        .json(&body)
        .send()
        .await?;

    let http_status = resp.status();
    let resp_body = resp.text().await?;
    log::trace!("Status server response ({http_status}): {resp_body}");

    if !http_status.is_success() {
        bail!("status server update failed ({http_status}): {resp_body}");
    }

    let parsed: Value = serde_json::from_str(&resp_body)
        .map_err(|e| anyhow!("failed to parse status update response: {e}. Body: {resp_body}"))?;
    parsed
        .get("status")
        .and_then(Value::as_bool)
        .ok_or_else(|| anyhow!("status update response missing boolean `status`: {resp_body}"))
}

/// Revokes a credential — sets its `revocation` bit on the
/// vc-status-server. One-way: a revoked credential can't be un-revoked.
///
/// Convenience wrapper over [`update_credential_status`]. See it for
/// entry-selection rules and errors.
pub async fn revoke_vc(
    vc_json: &str,
    status_server_url: &str,
    status_server_jwt: &str,
) -> Result<bool> {
    update_credential_status(
        vc_json,
        StatusPurpose::Revocation,
        true,
        status_server_url,
        status_server_jwt,
    )
    .await
}

/// Suspends a credential — sets its `suspension` bit on the
/// vc-status-server. Reversible via [`unsuspend_vc`].
///
/// Convenience wrapper over [`update_credential_status`]. See it for
/// entry-selection rules and errors.
pub async fn suspend_vc(
    vc_json: &str,
    status_server_url: &str,
    status_server_jwt: &str,
) -> Result<bool> {
    update_credential_status(
        vc_json,
        StatusPurpose::Suspension,
        true,
        status_server_url,
        status_server_jwt,
    )
    .await
}

/// Un-suspends a credential — clears its `suspension` bit on the
/// vc-status-server.
///
/// Convenience wrapper over [`update_credential_status`]. See it for
/// entry-selection rules and errors.
pub async fn unsuspend_vc(
    vc_json: &str,
    status_server_url: &str,
    status_server_jwt: &str,
) -> Result<bool> {
    update_credential_status(
        vc_json,
        StatusPurpose::Suspension,
        false,
        status_server_url,
        status_server_jwt,
    )
    .await
}

/// Test-only entrypoint behind [`check_credential_status`].
///
/// - `status_list_signer = Some(did)` enforces the signer pin documented
///   on [`check_credential_status`].
/// - `status_list_signer = None` skips the pin entirely. **Never** pass
///   `None` outside tests: doing so accepts any valid DID-signed list,
///   defeating the security invariant the public entrypoint exists to
///   enforce.
/// - `allow_unsecured = true` accepts status-list credentials that
///   carry no proof at all (used so wiremock tests don't have to sign
///   their fixtures). Implies trusting the transport; do not set in
///   production.
async fn check_credential_status_inner(
    vc_json: &str,
    status_list_signer: Option<&str>,
    allow_unsecured: bool,
) -> Result<CredentialStatus> {
    use ssi::claims::data_integrity::{self, AnySuite, DataIntegrity};
    use ssi_status::{
        bitstring_status_list::{
            BitstringStatusListCredential, BitstringStatusListEntry, StatusPurpose as BsPurpose,
        },
        StatusMap,
    };

    if is_legacy_vc(vc_json) {
        return Ok(CredentialStatus {
            revoked: None,
            suspended: None,
        });
    }

    // Pull `credentialStatus` straight off the input JSON via serde. We
    // deliberately do NOT route this through `ssi_status::AnyEntrySet`,
    // because that path parses the whole credential as a
    // `BitstringStatusListEntrySetCredential` and re-runs Data-Integrity
    // proof verification on the input as a side effect — which would
    // silently couple this function to `verify_vc`'s job. Status
    // checking and proof verification are intentionally separate.
    let v: Value =
        serde_json::from_str(vc_json).map_err(|e| anyhow!("input is not valid JSON: {e}"))?;
    let entries: Vec<BitstringStatusListEntry> = match v.get("credentialStatus") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(arr)) => arr
            .iter()
            .map(|e| serde_json::from_value(e.clone()))
            .collect::<std::result::Result<_, _>>()
            .map_err(|e| anyhow!("malformed credentialStatus entry: {e}"))?,
        Some(single) => vec![serde_json::from_value(single.clone())
            .map_err(|e| anyhow!("malformed credentialStatus entry: {e}"))?],
    };
    if entries.is_empty() {
        return Ok(CredentialStatus {
            revoked: None,
            suspended: None,
        });
    }

    let resolver = VerificationMethodDIDResolver::<_, AnyMethod>::new(AnyDidMethod::default());
    // No caller contexts here on purpose: this loader verifies the status-list
    // credential fetched from the status server, not the caller's VC. Status
    // lists are W3C-shaped and never carry a caller's vocabulary.
    let loader = integrity_jsonld::loader::loader(None)?;
    let verifier = VerificationParameters::from_resolver(resolver).with_json_ld_loader(loader);
    let http = reqwest::Client::new();

    let mut revoked: Option<bool> = None;
    let mut suspended: Option<bool> = None;

    for entry in &entries {
        let slot = match entry.status_purpose {
            BsPurpose::Revocation => &mut revoked,
            BsPurpose::Suspension => &mut suspended,
            BsPurpose::Message => continue,
        };

        let url = &entry.status_list_credential;
        let bytes = http
            .get(url.as_str())
            .send()
            .await
            .map_err(|e| anyhow!("failed to GET status list at {url}: {e}"))?
            .bytes()
            .await
            .map_err(|e| anyhow!("failed to read status list body from {url}: {e}"))?;

        let vc: DataIntegrity<BitstringStatusListCredential, AnySuite> =
            data_integrity::from_json_slice(&bytes)
                .map_err(|e| anyhow!("malformed status list at {url}: {e}"))?;

        if vc.proofs.is_empty() {
            if !allow_unsecured {
                bail!("status list at {url} is unsigned; refusing to trust it");
            }
        } else {
            // Cryptographic verification first ...
            vc.verify(&verifier)
                .await
                .map_err(|e| anyhow!("verification error for status list at {url}: {e}"))?
                .map_err(|e| anyhow!("invalid status list proof at {url}: {e:?}"))?;

            // ... then signer pinning: at least one proof must be from
            // the DID the caller approved. Compare on the controller
            // portion of the verificationMethod IRI (everything before
            // `#`) so key-id rotations within the same DID document
            // still pass.
            if let Some(expected) = status_list_signer {
                let signed_by_expected = vc.proofs.iter().any(|p| {
                    let vm = p.verification_method.id().as_str();
                    let controller = vm.split_once('#').map_or(vm, |(c, _)| c);
                    controller == expected
                });
                if !signed_by_expected {
                    let actual: Vec<&str> = vc
                        .proofs
                        .iter()
                        .map(|p| p.verification_method.id().as_str())
                        .collect();
                    bail!(
                        "status list at {url} not signed by expected DID `{expected}`; \
                         verificationMethod(s): {actual:?}"
                    );
                }
            }
        }

        let status_list = vc
            .claims
            .decode_status_list()
            .map_err(|e| anyhow!("failed to decode status list bitstring at {url}: {e}"))?;

        let bit = status_list
            .get_entry(entry)
            .map_err(|e| {
                anyhow!(
                    "invalid status size for entry at index {}: {e}",
                    entry.status_list_index
                )
            })?
            .ok_or_else(|| {
                anyhow!(
                    "status list index {} out of range for {url}",
                    entry.status_list_index
                )
            })?;

        let current = bit != 0;
        *slot = Some(slot.unwrap_or(false) || current);
    }

    Ok(CredentialStatus { revoked, suspended })
}

/// Detect a legacy VC: a JSON document whose top-level `@context` references
/// the W3C VC 2.0 base context AND whose top-level fields include
/// `issuanceDate` (a v1-only field that v2 doesn't define). Together these
/// uniquely identify pre-ssi-0.16 output from this repo, which used a
/// hybrid v1/v2 shape that only expands under the W3C contexts it was signed
/// against ([`integrity_jsonld::legacy::legacy_context_overrides`]).
///
/// Such a credential is verified against those contexts; see
/// [`verify_vc_at`]. [`integrity_jsonld::legacy::is_legacy_vc`] is the same check
/// on a parsed value.
pub fn is_legacy_vc(vc_json: &str) -> bool {
    serde_json::from_str(vc_json).is_ok_and(|v| legacy::is_legacy_vc(&v))
}

/// Verifies a legacy (pre-ssi-0.16) VC.
///
/// Those credentials were signed under ssi-contexts 0.1.5's `credentials/v2`,
/// whose top-level `@vocab: "https://www.w3.org/ns/credentials/issuer-dependent#"`
/// gave `issuanceDate` and undefined evidence terms fallback IRIs. The published
/// context has no `@vocab`, so they fail to expand under it. The proof is
/// checked with the same suites as the current path, but with
/// [`legacy::legacy_context_overrides`] as the only contexts.
///
/// Takes no caller-supplied contexts. This path exists only to verify
/// credentials issued before the switch to ssi 0.16, and its loader holds only
/// the documents those credentials were signed against. Admitting anything else
/// could change the canonicalized output and break a credential already in the
/// wild, and no legacy credential references a vocabulary a caller would need
/// to supply. Keys resolve through `did:key` alone, the only method these
/// credentials were issued with.
///
/// [`check_signed_by_issuer`] is checked first, as on the current path, then
/// the credential's dates and [`check_legacy_proof_binding`].
async fn verify_legacy_vc(vc_json: &str, at: Option<DateTime<Utc>>) -> Result<String> {
    // A credential that does not parse is malformed, as on the current path; a
    // loader built from the bundled contexts failing is ours, and stays untyped.
    let vc: SignedVc = serde_json::from_str(vc_json).map_err(|e| {
        VcVerificationError::Malformed(format!("not a well-formed legacy credential: {e}"))
    })?;
    let at = at.unwrap_or_else(Utc::now);
    check_signed_by_issuer(&vc)?;
    check_legacy_validity(vc_json, at)?;
    check_legacy_proof_binding(vc_json, at)?;

    let resolver = VerificationMethodDIDResolver::<_, AnyMethod>::new(ssi::dids::DIDKey);
    let loader = ssi::json_ld::ContextLoader::empty()
        .with_context_map_from(legacy::legacy_context_overrides())
        .map_err(|e| anyhow!("failed to build legacy context loader: {e}"))?;
    let params = VerificationParameters::from_resolver(resolver)
        .with_json_ld_loader(loader)
        .with_date_time(at);
    let outcome = vc.verify(params).await.map_err(VcVerificationError::from)?;
    outcome.map_err(VcVerificationError::from)?;
    Ok("VC verification result: ok (legacy path)".to_string())
}

/// What a legacy credential's proofs must satisfy besides their signature and
/// [`check_signed_by_issuer`], which ssi 0.16 doesn't check for them: each
/// `proofPurpose` is `assertionMethod`, and each `created` is no later than
/// `at`. A proof failing either is [`VcVerificationError::InvalidProof`].
fn check_legacy_proof_binding(vc_json: &str, at: DateTime<Utc>) -> Result<(), VcVerificationError> {
    let v: Value = serde_json::from_str(vc_json)
        .map_err(|e| VcVerificationError::Malformed(format!("not JSON: {e}")))?;
    let proofs = match v.get("proof") {
        Some(Value::Array(proofs)) => proofs.iter().collect(),
        Some(proof) => vec![proof],
        None => return Err(VcVerificationError::MissingProof),
    };
    for proof in proofs {
        let field = |key: &str| proof.get(key).and_then(Value::as_str);
        if field("proofPurpose") != Some("assertionMethod") {
            return Err(VcVerificationError::InvalidProof(
                "proof purpose is not assertionMethod".into(),
            ));
        }
        let created = field("created")
            .and_then(|d| DateTime::parse_from_rfc3339(d).ok())
            .ok_or_else(|| {
                VcVerificationError::InvalidProof("proof has no RFC 3339 `created`".into())
            })?;
        if created > at {
            return Err(VcVerificationError::InvalidProof(format!(
                "proof created {}, after the time judged at {}",
                created.to_rfc3339(),
                at.to_rfc3339()
            )));
        }
    }
    Ok(())
}

/// A legacy credential's `validFrom`, and its `validUntil` or `expirationDate`
/// (the v1 name its issuer may have used), judged at `at`.
fn check_legacy_validity(vc_json: &str, at: DateTime<Utc>) -> Result<(), VcVerificationError> {
    let v: Value = serde_json::from_str(vc_json)
        .map_err(|e| VcVerificationError::Malformed(format!("not JSON: {e}")))?;
    let date = |key: &str| -> Result<Option<DateTime<Utc>>, VcVerificationError> {
        v.get(key)
            .map(|d| {
                d.as_str()
                    .and_then(|d| DateTime::parse_from_rfc3339(d).ok())
                    .map(|d| d.with_timezone(&Utc))
                    .ok_or_else(|| {
                        VcVerificationError::Malformed(format!("`{key}` is not an RFC 3339 date"))
                    })
            })
            .transpose()
    };
    if let Some(valid_from) = date("validFrom")? {
        if at < valid_from {
            return Err(VcVerificationError::NotYetValid { valid_from, at });
        }
    }
    for key in ["validUntil", "expirationDate"] {
        if let Some(valid_until) = date(key)? {
            if at >= valid_until {
                return Err(VcVerificationError::Expired { valid_until, at });
            }
        }
    }
    Ok(())
}

fn build_unsigned(subject: &str, adapter: &IntegritySigner) -> Result<JsonCredential> {
    use iref::UriBuf;
    use ssi::claims::vc::syntax::{IdOr, NonEmptyVec};

    // Subject can be either a JSON object or an opaque string (DID, URN, ...)
    // — match the polymorphism of the old API.
    let subject_value: serde_json::Map<String, Value> =
        if let Ok(Value::Object(obj)) = serde_json::from_str::<Value>(subject) {
            obj
        } else {
            let mut m = serde_json::Map::new();
            m.insert("id".to_string(), Value::String(subject.to_string()));
            m
        };
    let subject_json_syntax: json_syntax::Object = serde_json::from_value(Value::Object(
        subject_value,
    ))
    .map(|v: json_syntax::Value| match v {
        json_syntax::Value::Object(o) => o,
        _ => unreachable!("we just serialized from a Value::Object"),
    })?;
    let subject_non_empty = ssi::claims::vc::syntax::NonEmptyObject::try_from(subject_json_syntax)
        .map_err(|_| anyhow!("credential subject must be a non-empty object"))?;

    let id = UriBuf::new(format!("urn:uuid:{}", uuid::Uuid::new_v4()).into_bytes())
        .map_err(|e| anyhow!("failed to construct urn:uuid id: {e:?}"))?;

    let issuer = IdOr::Id(adapter.issuer_uri()?);

    // Backdate by 1 hour so VCs are valid immediately even across systems
    // with slight clock drift — same heuristic as the old code at
    // integrity-vc/src/lib.rs:113.
    let valid_from: DateTime<Utc> = Utc::now() - chrono::Duration::hours(1);
    let valid_from_xsd = xsd_types::DateTimeStamp::from(valid_from);

    let mut credential = JsonCredential::new(Some(id), issuer, NonEmptyVec::new(subject_non_empty));
    credential.valid_from = Some(valid_from_xsd.into());

    // The v1-era proof suites (Ed25519Signature2018, EcdsaSecp256r1Signature2019,
    // EcdsaSecp256k1Signature2019) define their proof terms in
    // `https://w3id.org/security/v2` — without it, JSON-LD expansion of the
    // proof's `@type` fails. Adding the context here keeps both the v2 credential
    // body and the v1-era proof spec-coherent.
    credential
        .context
        .insert(ssi::json_ld::syntax::ContextEntry::IriRef(
            iref::IriRefBuf::new("https://w3id.org/security/v2".to_string())
                .map_err(|e| anyhow!("invalid security/v2 IRI: {e:?}"))?,
        ));

    Ok(credential)
}

async fn sign(
    unsigned: JsonCredential,
    adapter: IntegritySigner,
    contexts: Option<HashMap<String, String>>,
) -> Result<SignedVc> {
    // Verification rejects a credential not signed by its issuer, so refuse to
    // make one.
    let vm_iri = adapter.verification_method_iri()?;
    let issuer = unsigned.issuer.id().as_str();
    let signer_did = key_controller(vm_iri.as_str());
    if issuer != signer_did {
        return Err(IssuerNotSigner {
            issuer: issuer.to_string(),
            signer: signer_did.to_string(),
        }
        .into());
    }
    sign_unchecked(unsigned, adapter, contexts).await
}

/// [`sign`] without its issuer check, so tests can make a credential signed by
/// a key other than its issuer's.
async fn sign_unchecked(
    unsigned: JsonCredential,
    adapter: IntegritySigner,
    contexts: Option<HashMap<String, String>>,
) -> Result<SignedVc> {
    log::debug!("Signing VC");
    let suite = adapter.suite()?;
    let vm_iri = adapter.verification_method_iri()?;
    let resolver = VerificationMethodDIDResolver::<_, AnyMethod>::new(AnyDidMethod::default());

    // Match the same backdate-by-1-hour the credential uses for valid_from.
    let created: DateTime<Utc> = Utc::now() - chrono::Duration::hours(1);
    let created_xsd = xsd_types::DateTimeStamp::from(created);

    let proof_options = ProofOptions::new(
        created_xsd.into(),
        ssi::verification_methods::ReferenceOrOwned::Reference(vm_iri),
        ProofPurpose::Assertion,
        Default::default(),
    );

    let environment = SignatureEnvironment {
        json_ld_loader: integrity_jsonld::loader::loader(contexts)?,
        eip712_loader: (),
    };

    suite
        .sign_with(
            environment,
            unsigned,
            &resolver,
            &adapter,
            proof_options,
            Default::default(),
        )
        .await
        .map_err(|e| anyhow!("signature failed: {e}"))
}

#[cfg(test)]
mod tests {
    use integrity_signer::{Ed25519Signer, SignerType};

    use super::*;

    const CAPTURED_LEGACY_ED25519_VC: &str = include_str!("../../fixtures/legacy-vc/ed25519.json");
    /// Signed by the pre-ssi-0.16 issuer, valid 2025-01-01 to 2025-06-01.
    const LEGACY_EXPIRED_VC: &str = include_str!("../../fixtures/legacy-vc/expired.json");

    const CAPTURED_LEGACY_SECP256K1_VC: &str =
        include_str!("../../fixtures/legacy-vc/secp256k1.json");

    #[tokio::test]
    async fn test_issue_vc_with_simple_subject() {
        let _ = env_logger::builder().is_test(true).try_init();

        let signer = Ed25519Signer::create().unwrap();
        let signer_type = SignerType::ED25519(signer);

        let subject = "urn:cid:bafkr4ibthuzk3zug7ghmx63yjqaiu6rx4hhfdv3453j5bodskgw57bx2ya";
        let signed = issue_vc(subject, signer_type).await.unwrap();

        assert!(
            !signed.proofs.is_empty(),
            "SignedVc should carry at least one proof"
        );

        let vc_json = serde_json::to_string(&signed).unwrap();
        assert!(vc_json.contains(subject), "Should reference subject");
    }

    #[tokio::test]
    async fn test_issue_vc_with_did_subject() {
        let _ = env_logger::builder().is_test(true).try_init();

        let signer = Ed25519Signer::create().unwrap();
        let signer_type = SignerType::ED25519(signer);

        let subject = "did:key:z6Mkw2PvzC9DHXiYQHMDRwyxCCV9n4EDc6vqqp1uyi9nrwsP";
        let signed = issue_vc(subject, signer_type).await.unwrap();
        assert!(!signed.proofs.is_empty());

        let vc_json = serde_json::to_string(&signed).unwrap();
        assert!(
            vc_json.contains(subject),
            "Credential should contain the subject DID"
        );
    }

    #[tokio::test]
    async fn test_issue_and_verify_vc() {
        let _ = env_logger::builder().is_test(true).try_init();

        let signer = Ed25519Signer::create().unwrap();
        let signer_type = SignerType::ED25519(signer);

        let subject = "urn:cid:bafkr4ibthuzk3zug7ghmx63yjqaiu6rx4hhfdv3453j5bodskgw57bx2ya";
        let signed = issue_vc(subject, signer_type).await.unwrap();

        let vc_json = serde_json::to_string(&signed).unwrap();
        let result = verify_vc(&vc_json, None).await;
        assert!(
            result.is_ok(),
            "Credential verification should succeed: {:?}",
            result.err()
        );
    }

    #[tokio::test]
    async fn test_issue_vc_with_json_subject() {
        let _ = env_logger::builder().is_test(true).try_init();

        let signer = Ed25519Signer::create().unwrap();
        let signer_type = SignerType::ED25519(signer);

        let subject = r#"{"id": "urn:cid:bafkr4ibthuzk3zug7ghmx63yjqaiu6rx4hhfdv3453j5bodskgw57bx2ya", "name": "Test Subject"}"#;
        let signed = issue_vc(subject, signer_type).await.unwrap();
        assert!(!signed.proofs.is_empty());

        let vc_json = serde_json::to_string(&signed).unwrap();
        assert!(vc_json.contains("Test Subject"));
    }

    #[tokio::test]
    async fn test_issue_revocable_vc() {
        use wiremock::{
            matchers::{header, method, path},
            Mock, MockServer, Request, Respond, ResponseTemplate,
        };

        struct AllocateResponder;
        impl Respond for AllocateResponder {
            fn respond(&self, req: &Request) -> ResponseTemplate {
                let mut vc: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
                vc["credentialStatus"] = serde_json::json!([
                    {
                        "id": "https://status.example/status-lists/abc#42",
                        "type": "BitstringStatusListEntry",
                        "statusPurpose": "revocation",
                        "statusListIndex": "42",
                        "statusListCredential": "https://status.example/status-lists/abc"
                    },
                    {
                        "id": "https://status.example/status-lists/abc#43",
                        "type": "BitstringStatusListEntry",
                        "statusPurpose": "suspension",
                        "statusListIndex": "43",
                        "statusListCredential": "https://status.example/status-lists/abc"
                    }
                ]);
                ResponseTemplate::new(200).set_body_json(vc)
            }
        }

        let _ = env_logger::builder().is_test(true).try_init();
        let server = MockServer::start().await;

        Mock::given(method("POST"))
            .and(path("/credentials/status/allocate"))
            .and(header("Authorization", "Bearer test-jwt"))
            .respond_with(AllocateResponder)
            .mount(&server)
            .await;

        let signer = Ed25519Signer::create().unwrap();
        let signer_type = SignerType::ED25519(signer);
        let signed = issue_revocable_vc(
            "did:key:z6Mkw2PvzC9DHXiYQHMDRwyxCCV9n4EDc6vqqp1uyi9nrwsP",
            signer_type,
            &server.uri(),
            "test-jwt",
        )
        .await
        .unwrap();

        assert!(!signed.proofs.is_empty(), "SignedVc should have a proof");

        // Multi-status is now native — typed access, no JSON munging.
        let statuses = &signed.claims.credential_status;
        assert_eq!(
            statuses.len(),
            2,
            "Both revocation and suspension entries preserved"
        );
    }

    #[tokio::test]
    async fn test_issue_revocable_vc_propagates_server_error() {
        use wiremock::{
            matchers::{method, path},
            Mock, MockServer, ResponseTemplate,
        };

        let _ = env_logger::builder().is_test(true).try_init();
        let server = MockServer::start().await;

        Mock::given(method("POST"))
            .and(path("/credentials/status/allocate"))
            .respond_with(
                ResponseTemplate::new(403)
                    .set_body_string(r#"{"error":"forbidden","message":"sub mismatch"}"#),
            )
            .mount(&server)
            .await;

        let signer = Ed25519Signer::create().unwrap();
        let signer_type = SignerType::ED25519(signer);
        let err = issue_revocable_vc(
            "did:key:z6Mkw2PvzC9DHXiYQHMDRwyxCCV9n4EDc6vqqp1uyi9nrwsP",
            signer_type,
            &server.uri(),
            "test-jwt",
        )
        .await
        .unwrap_err();

        let msg = format!("{err}");
        assert!(msg.contains("403"), "error should mention status: {msg}");
        assert!(
            msg.contains("sub mismatch"),
            "error should include body: {msg}"
        );
    }

    #[tokio::test]
    async fn test_allocate_credential_status_appends_entries() {
        use wiremock::{
            matchers::{header, method, path},
            Mock, MockServer, Request, Respond, ResponseTemplate,
        };

        struct AllocateResponder;
        impl Respond for AllocateResponder {
            fn respond(&self, req: &Request) -> ResponseTemplate {
                let mut vc: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
                vc["credentialStatus"] = serde_json::json!([
                    {
                        "id": "https://status.example/status-lists/abc#42",
                        "type": "BitstringStatusListEntry",
                        "statusPurpose": "revocation",
                        "statusListIndex": "42",
                        "statusListCredential": "https://status.example/status-lists/abc"
                    },
                    {
                        "id": "https://status.example/status-lists/abc#43",
                        "type": "BitstringStatusListEntry",
                        "statusPurpose": "suspension",
                        "statusListIndex": "43",
                        "statusListCredential": "https://status.example/status-lists/abc"
                    }
                ]);
                ResponseTemplate::new(200).set_body_json(vc)
            }
        }

        let _ = env_logger::builder().is_test(true).try_init();
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/credentials/status/allocate"))
            .and(header("Authorization", "Bearer test-jwt"))
            .respond_with(AllocateResponder)
            .mount(&server)
            .await;

        let signer = Ed25519Signer::create().unwrap();
        let issuer_did = signer.did_doc.id.clone();

        // The motivating caller: a hand-assembled unsigned credential that
        // never touched `issue_revocable_vc`'s subject-string path.
        let unsigned = build_unsigned_with_eqty_contexts(
            "urn:uuid:11111111-1111-1111-1111-111111111111",
            &issuer_did,
            serde_json::json!({ "id": "did:example:holder" }),
            None,
            None,
            None,
            vec![],
        )
        .unwrap();

        let allocated = allocate_credential_status(unsigned, &server.uri(), "test-jwt")
            .await
            .unwrap();
        assert_eq!(
            allocated.credential_status.len(),
            2,
            "helper returns the augmented credential with both entries"
        );

        // And the augmented credential still signs through the existing path.
        let signed = sign_vc(allocated, SignerType::ED25519(signer), None)
            .await
            .unwrap();
        assert!(!signed.proofs.is_empty(), "SignedVc should have a proof");
    }

    #[tokio::test]
    async fn test_update_credential_status_revoke() {
        use wiremock::{
            matchers::{body_partial_json, header, method, path},
            Mock, ResponseTemplate,
        };

        // Standard topology: a revocable VC whose `credentialStatus` points
        // at `{server}/status-lists/{purpose}`, revocation index 42.
        let (server, vc_json) = setup_revocable_vc_against_mock(None).await;
        let vc_id = serde_json::from_str::<serde_json::Value>(&vc_json).unwrap()["id"]
            .as_str()
            .unwrap()
            .to_string();

        Mock::given(method("POST"))
            .and(path("/credentials/status"))
            .and(header("Authorization", "Bearer test-jwt"))
            .and(body_partial_json(serde_json::json!({
                "credentialId": vc_id,
                "credentialStatus": {
                    "type": "BitstringStatusListEntry",
                    "statusPurpose": "revocation",
                    "statusListIndex": "42",
                    "statusListCredential": format!("{}/status-lists/revocation", server.uri()),
                },
                "status": true
            })))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(serde_json::json!({ "status": true })),
            )
            .mount(&server)
            .await;

        let revoked = revoke_vc(&vc_json, &server.uri(), "test-jwt")
            .await
            .unwrap();
        assert!(revoked, "server-confirmed bit should be true");
    }

    #[tokio::test]
    async fn test_update_credential_status_propagates_server_error() {
        use wiremock::{
            matchers::{method, path},
            Mock, ResponseTemplate,
        };

        let (server, vc_json) = setup_revocable_vc_against_mock(None).await;
        Mock::given(method("POST"))
            .and(path("/credentials/status"))
            .respond_with(ResponseTemplate::new(409).set_body_string(
                r#"{"error":"revocation_irreversible","message":"revocation status cannot be cleared once set"}"#,
            ))
            .mount(&server)
            .await;

        let err = update_credential_status(
            &vc_json,
            StatusPurpose::Revocation,
            false,
            &server.uri(),
            "test-jwt",
        )
        .await
        .unwrap_err();
        let msg = format!("{err}");
        assert!(msg.contains("409"), "error should mention status: {msg}");
        assert!(
            msg.contains("revocation_irreversible"),
            "error should include body: {msg}"
        );
    }

    #[tokio::test]
    async fn test_update_credential_status_no_matching_entry() {
        let _ = env_logger::builder().is_test(true).try_init();

        // A plain (non-revocable) VC carries no `credentialStatus`.
        let signer = Ed25519Signer::create().unwrap();
        let signed = issue_vc(
            "did:key:z6Mkw2PvzC9DHXiYQHMDRwyxCCV9n4EDc6vqqp1uyi9nrwsP",
            SignerType::ED25519(signer),
        )
        .await
        .unwrap();
        let vc_json = serde_json::to_string(&signed).unwrap();

        // URL is never contacted — the error happens before any HTTP.
        let err = revoke_vc(&vc_json, "http://127.0.0.1:1", "test-jwt")
            .await
            .unwrap_err();
        assert!(
            format!("{err}").contains("no `revocation` credentialStatus entry"),
            "got: {err}"
        );
    }

    #[tokio::test]
    async fn test_suspend_vc() {
        use wiremock::{
            matchers::{body_partial_json, method, path},
            Mock, ResponseTemplate,
        };

        let (server, vc_json) = setup_revocable_vc_against_mock(None).await;
        Mock::given(method("POST"))
            .and(path("/credentials/status"))
            .and(body_partial_json(serde_json::json!({
                "credentialStatus": {
                    "statusPurpose": "suspension",
                    "statusListIndex": "43",
                    "statusListCredential": format!("{}/status-lists/suspension", server.uri()),
                },
                "status": true
            })))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(serde_json::json!({ "status": true })),
            )
            .mount(&server)
            .await;

        let suspended = suspend_vc(&vc_json, &server.uri(), "test-jwt")
            .await
            .unwrap();
        assert!(suspended, "server-confirmed suspension bit should be true");
    }

    #[tokio::test]
    async fn test_unsuspend_vc() {
        use wiremock::{
            matchers::{body_partial_json, method, path},
            Mock, ResponseTemplate,
        };

        let (server, vc_json) = setup_revocable_vc_against_mock(None).await;
        Mock::given(method("POST"))
            .and(path("/credentials/status"))
            .and(body_partial_json(serde_json::json!({
                "credentialStatus": { "statusPurpose": "suspension", "statusListIndex": "43" },
                "status": false
            })))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(serde_json::json!({ "status": false })),
            )
            .mount(&server)
            .await;

        let suspended = unsuspend_vc(&vc_json, &server.uri(), "test-jwt")
            .await
            .unwrap();
        assert!(
            !suspended,
            "server-confirmed suspension bit should be false"
        );
    }

    /// Captured from running `test_issue_and_verify_vc` on commit 82f0f2e
    /// (last pre-ssi-0.16 commit), whose verify_vc accepted this exact JSON,
    /// so the legacy path must too.
    #[tokio::test]
    async fn test_verify_captured_old_vc() {
        let _ = env_logger::builder().is_test(true).try_init();

        assert!(
            is_legacy_vc(CAPTURED_LEGACY_ED25519_VC),
            "should detect as legacy"
        );
        assert_eq!(
            verify_vc(CAPTURED_LEGACY_ED25519_VC, None)
                .await
                .expect("captured OLD-issued VC should verify via legacy path"),
            "VC verification result: ok (legacy path)"
        );
    }

    /// Captured from the same pre-ssi-0.16 implementation as the Ed25519
    /// fixture, using a deterministic secp256k1 test key. This covers the
    /// third proof suite that older Integrity releases could issue.
    #[tokio::test]
    async fn test_verify_captured_old_vc_secp256k1() {
        assert!(
            is_legacy_vc(CAPTURED_LEGACY_SECP256K1_VC),
            "should detect as legacy"
        );
        assert_eq!(
            verify_vc(CAPTURED_LEGACY_SECP256K1_VC, None)
                .await
                .expect("captured secp256k1 VC should verify via legacy path"),
            "VC verification result: ok (legacy path)"
        );
    }

    #[test]
    fn test_legacy_vc_detection_boundaries() {
        let cases = [
            (
                "legacy hybrid shape",
                serde_json::json!({
                    "@context": ["https://www.w3.org/ns/credentials/v2"],
                    "issuanceDate": "2026-05-14T13:43:44Z"
                })
                .to_string(),
                true,
            ),
            (
                "v1 context",
                serde_json::json!({
                    "@context": ["https://www.w3.org/2018/credentials/v1"],
                    "issuanceDate": "2026-05-14T13:43:44Z"
                })
                .to_string(),
                false,
            ),
            (
                "modern v2 shape",
                serde_json::json!({
                    "@context": ["https://www.w3.org/ns/credentials/v2"],
                    "validFrom": "2026-05-14T13:43:44Z"
                })
                .to_string(),
                false,
            ),
            (
                "non-array context",
                serde_json::json!({
                    "@context": "https://www.w3.org/ns/credentials/v2",
                    "issuanceDate": "2026-05-14T13:43:44Z"
                })
                .to_string(),
                false,
            ),
            ("malformed JSON", "{".to_string(), false),
        ];

        for (name, vc_json, expected) in cases {
            assert_eq!(is_legacy_vc(&vc_json), expected, "case: {name}");
        }
    }

    /// The proof requirements of [`check_legacy_proof_binding`] and
    /// [`check_signed_by_issuer`]. Each is checked before the signature, so the
    /// variant names it.
    #[tokio::test]
    async fn test_legacy_vc_proof_binding() {
        let vc: Value = serde_json::from_str(CAPTURED_LEGACY_ED25519_VC).unwrap();
        let rejection = |edit: &dyn Fn(&mut Value), at: Option<&str>| {
            let mut edited = vc.clone();
            edit(&mut edited);
            let at = at.map(|t| t.parse::<DateTime<Utc>>().unwrap());
            async move { verify_vc_with_date_time(&edited.to_string(), None, at).await }
        };
        let invalid_proof = |r: Result<String>| {
            matches!(
                r.expect_err("must not verify")
                    .downcast_ref::<VcVerificationError>(),
                Some(VcVerificationError::InvalidProof(_))
            )
        };

        // Another DID as issuer: the key that signed is not the issuer's.
        let other = "did:key:z6MkmwihXQDhgNbWpwpWZ5NHygqC9PtHjVW62MM8ZJSggRD4";
        assert_eq!(
            rejection(&|v| v["issuer"] = other.into(), None)
                .await
                .expect_err("must not verify")
                .downcast_ref::<VcVerificationError>(),
            Some(&VcVerificationError::IssuerKeyMismatch {
                issuer: other.into(),
                signers: vec![
                    key_controller(vc["proof"]["verificationMethod"].as_str().unwrap()).into()
                ],
            })
        );
        assert!(invalid_proof(
            rejection(
                &|v| v["proof"]["proofPurpose"] = "authentication".into(),
                None
            )
            .await
        ));
        assert!(invalid_proof(
            rejection(
                &|v| {
                    v["proof"].as_object_mut().unwrap().remove("created");
                },
                None
            )
            .await
        ));
        // Judged before the proof was created, but inside the validity period.
        let created = vc["proof"]["created"].as_str().unwrap().to_string();
        let before: DateTime<Utc> =
            created.parse::<DateTime<Utc>>().unwrap() - chrono::Duration::seconds(1);
        let mut unbounded = vc.clone();
        unbounded.as_object_mut().unwrap().remove("validFrom");
        assert!(invalid_proof(
            verify_vc_at(&unbounded.to_string(), None, before).await
        ));
        // The issuer as an object is the same issuer.
        let issuer = vc["issuer"].clone();
        let mut object_issuer = vc.clone();
        object_issuer["issuer"] = serde_json::json!({ "id": issuer });
        let object_issuer: SignedVc = serde_json::from_value(object_issuer).unwrap();
        assert!(check_signed_by_issuer(&object_issuer).is_ok());
    }

    #[tokio::test]
    async fn test_legacy_vc_rejects_tampered_payload() {
        let mut tampered: Value = serde_json::from_str(CAPTURED_LEGACY_ED25519_VC).unwrap();
        tampered["credentialSubject"]["id"] = Value::String(
            "urn:cid:bagb6qaq6edsd23d466wxytmkkdjqjfagkccwhtgetbfrkyqql3xdmgepe5s5k".to_string(),
        );

        let error = verify_vc(&tampered.to_string(), None)
            .await
            .expect_err("a modified legacy VC payload must not verify");
        assert!(
            matches!(
                error.downcast_ref::<VcVerificationError>(),
                Some(VcVerificationError::InvalidSignature)
            ),
            "unexpected error: {error}"
        );
    }

    #[tokio::test]
    async fn test_legacy_vc_rejects_corrupted_signature() {
        let mut corrupted: Value = serde_json::from_str(CAPTURED_LEGACY_ED25519_VC).unwrap();
        let jws = corrupted["proof"]["jws"].as_str().unwrap();
        let mut corrupted_jws = jws[..jws.len() - 1].to_string();
        corrupted_jws.push(if jws.ends_with('A') { 'B' } else { 'A' });
        corrupted["proof"]["jws"] = Value::String(corrupted_jws);

        let error = verify_vc(&corrupted.to_string(), None)
            .await
            .expect_err("a legacy VC with a corrupted signature must not verify");
        assert!(
            matches!(
                error.downcast_ref::<VcVerificationError>(),
                Some(VcVerificationError::InvalidSignature)
            ),
            "unexpected error: {error}"
        );
    }

    #[tokio::test]
    async fn test_legacy_vc_status_behavior() {
        assert_eq!(
            check_credential_status(CAPTURED_LEGACY_ED25519_VC, "did:key:not-consulted")
                .await
                .expect("legacy status checks should not perform network access"),
            CredentialStatus {
                revoked: None,
                suspended: None,
            }
        );

        let error = update_credential_status(
            CAPTURED_LEGACY_ED25519_VC,
            StatusPurpose::Revocation,
            true,
            "http://127.0.0.1:1",
            "not-consulted",
        )
        .await
        .expect_err("legacy status mutation must be rejected before network access");
        assert_eq!(
            error.to_string(),
            "legacy VCs do not carry credentialStatus; nothing to update"
        );
    }

    /// User-supplied legacy fixture with a custom `evidence` type. The
    /// `EqtyVCompCustomV1Evidence` term and `customType`/`report` properties
    /// aren't defined in any context the VC explicitly references — they
    /// rely on ssi-contexts 0.1.5's `@vocab` fallback in `credentials/v2`
    /// (`https://www.w3.org/ns/credentials/issuer-dependent#`) to expand
    /// to predictable IRIs during canonicalization. The legacy path
    /// feeds the 0.1.5 `credentials/v2` content to its loader directly via
    /// [`legacy::legacy_context_overrides`], so the canonical bytes match what the
    /// original signer hashed.
    #[tokio::test]
    async fn test_verify_legacy_vc() {
        let _ = env_logger::builder().is_test(true).try_init();

        let legacy_vc = r#"{
          "@context": [
            "https://www.w3.org/ns/credentials/v2",
            "https://w3id.org/security/v2"
          ],
          "id": "urn:uuid:9c759cce-6433-4679-a293-9f77158a831a",
          "type": ["VerifiableCredential"],
          "credentialSubject": {
            "id": "urn:cid:bagb6qaq6edsd23d466wxytmkkdjqjfagkccwhtgetbfrkyqql3xdmgepe5s5k"
          },
          "issuer": "did:key:zDnaexxwdJ1key82YfVudPYvDqcKMhvcyYdTV7WDhATqbVtVc",
          "issuanceDate": "2026-04-30T15:51:28Z",
          "proof": {
            "type": "EcdsaSecp256r1Signature2019",
            "proofPurpose": "assertionMethod",
            "verificationMethod": "did:key:zDnaexxwdJ1key82YfVudPYvDqcKMhvcyYdTV7WDhATqbVtVc#zDnaexxwdJ1key82YfVudPYvDqcKMhvcyYdTV7WDhATqbVtVc",
            "created": "2026-04-30T15:51:28Z",
            "jws": "eyJhbGciOiJFUzI1NiIsImNyaXQiOlsiYjY0Il0sImI2NCI6ZmFsc2V9..fv7jObmZYGuX6tScXOmP-umY15zn4-9zjCpLnfVP4AAln00_p7t0j1CQYrQKMcPRD2e6Z0aS6WDRDnAg9790rg"
          },
          "evidence": {
            "type": ["EqtyVCompCustomV1Evidence"],
            "value": {
              "customType": "eqty-vcomp-amd-sev-v1",
              "report": "urn:cid:bafkr4iaosvuo7es74abc4wmwmwyui6xtbmgzxhway26y262a54kjhnzaze"
            }
          },
          "validFrom": "2026-04-30T15:51:28Z"
        }"#;

        let result = verify_vc(legacy_vc, None).await;
        assert!(
            result.is_ok(),
            "legacy VC verification should succeed: {:?}",
            result.err()
        );

        // Caller contexts never reach the legacy path, which pins the exact
        // bytes these credentials were signed against. Passing a document that
        // would wreck canonicalization must make no difference at all.
        let hostile = HashMap::from([(
            "https://www.w3.org/ns/credentials/v2".to_string(),
            r#"{"@context":{"@vocab":"https://example.invalid/not-the-real-context#"}}"#
                .to_string(),
        )]);
        let result = verify_vc(legacy_vc, Some(hostile)).await;
        assert!(
            result.is_ok(),
            "caller contexts must not reach the legacy path: {:?}",
            result.err()
        );
    }

    /// A credential judged at a time outside its validity period fails
    /// without its proof being checked; `verify_vc_at` judges it at a time
    /// inside the period instead, where the proof is checked for real.
    #[tokio::test]
    async fn test_verify_vc_at_judges_validity_at_the_given_time() {
        let _ = env_logger::builder().is_test(true).try_init();

        let signer_type = SignerType::ED25519(Ed25519Signer::create().unwrap());
        let issuer_did = signer_type.get_did_doc().id;
        let now = Utc::now();
        let unsigned = build_unsigned_with_eqty_contexts(
            "urn:uuid:22222222-2222-2222-2222-222222222222",
            &issuer_did,
            serde_json::json!({"id": "urn:cid:bafkr4ibthuzk3zug7ghmx63yjqaiu6rx4hhfdv3453j5bodskgw57bx2ya"}),
            None,
            Some(now - chrono::Duration::minutes(5)),
            Some(now + chrono::Duration::minutes(5)),
            vec![],
        )
        .unwrap();
        let signed = sign_vc(unsigned, signer_type, None).await.unwrap();
        let vc_json = serde_json::to_string(&signed).unwrap();

        assert!(
            verify_vc_at(&vc_json, None, now).await.is_ok(),
            "in force at `now`"
        );
        let reason = |r: Result<String>| r.unwrap_err().downcast::<VcVerificationError>().unwrap();
        let later = now + chrono::Duration::hours(1);
        assert!(matches!(
            reason(verify_vc_at(&vc_json, None, later).await),
            VcVerificationError::Expired { at, .. } if at == later
        ));
        assert!(matches!(
            reason(verify_vc_at(&vc_json, None, now - chrono::Duration::hours(1)).await),
            VcVerificationError::NotYetValid { .. }
        ));

        // Inside the period the proof is really checked: an altered subject fails
        // on its signature, where outside the period it would read as expired.
        let mut tampered: Value = serde_json::from_str(&vc_json).unwrap();
        tampered["credentialSubject"]["id"] = Value::String(
            "urn:cid:bafkr4iaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
        );
        assert_eq!(
            reason(verify_vc_at(&tampered.to_string(), None, now).await),
            VcVerificationError::InvalidSignature
        );
        assert!(matches!(
            reason(verify_vc_at(&tampered.to_string(), None, later).await),
            VcVerificationError::Expired { .. }
        ));
        assert!(matches!(
            reason(verify_vc_at("{\"not\": \"a credential\"}", None, now).await),
            VcVerificationError::Malformed(_)
        ));
        assert!(matches!(
            reason(verify_vc_at("{\"truncated\": ", None, now).await),
            VcVerificationError::Malformed(_)
        ));
    }

    /// A proof must be made with a key of the credential's issuer: one that
    /// verifies under some other key is rejected.
    #[tokio::test]
    async fn test_verify_vc_requires_issuer_key() {
        let signer = SignerType::ED25519(Ed25519Signer::create().unwrap());
        let signer_did = signer.get_did_doc().id;
        let claimed_issuer = SignerType::ED25519(Ed25519Signer::create().unwrap())
            .get_did_doc()
            .id;
        let unsigned = |issuer: &str| {
            build_unsigned_with_eqty_contexts(
                "urn:uuid:44444444-4444-4444-4444-444444444444",
                issuer,
                serde_json::json!({"id": "urn:example:subject"}),
                None,
                None,
                None,
                vec![],
            )
            .unwrap()
        };
        let verify = |signed: SignedVc| async move {
            verify_vc(&serde_json::to_string(&signed).unwrap(), None).await
        };

        let forge = |unsigned: JsonCredential, signer: SignerType| async move {
            sign_unchecked(unsigned, IntegritySigner::new(signer), None)
                .await
                .unwrap()
        };
        // `sign_vc` refuses to make one.
        let err = sign_vc(unsigned(&claimed_issuer), signer.clone(), None)
            .await
            .unwrap_err();
        assert_eq!(
            err.downcast_ref::<IssuerNotSigner>()
                .map(|e| e.issuer.as_str()),
            Some(claimed_issuer.as_str())
        );

        let forged = forge(unsigned(&claimed_issuer), signer.clone()).await;
        let err = verify(forged.clone()).await.unwrap_err();
        let reason = err.downcast_ref::<VcVerificationError>().unwrap();
        assert_eq!(
            reason,
            &VcVerificationError::IssuerKeyMismatch {
                issuer: claimed_issuer.clone(),
                signers: vec![signer_did.clone()],
            }
        );
        assert_eq!(reason.code(), "issuer_key_mismatch");

        // With no proof by the issuer, the issuer is checked before any key
        // resolves, so a key another party controls is not fetched, and before
        // the dates.
        let mut remote_key = serde_json::to_value(&forged).unwrap();
        remote_key["proof"]["verificationMethod"] = "did:web:unresolvable.invalid#key-1".into();
        let remote_key = serde_json::to_string(&remote_key).unwrap();
        assert!(matches!(
            verify_vc(&remote_key, None)
                .await
                .unwrap_err()
                .downcast_ref(),
            Some(VcVerificationError::IssuerKeyMismatch { .. })
        ));
        let mut expired = serde_json::to_value(&forged).unwrap();
        expired["validUntil"] = "2000-01-01T00:00:00Z".into();
        let expired = serde_json::to_string(&expired).unwrap();
        let outcome = verify_vc(&expired, None).await;
        assert!(matches!(
            outcome.as_ref().unwrap_err().downcast_ref(),
            Some(VcVerificationError::IssuerKeyMismatch { .. })
        ));
        assert!(!at_applied(&expired, None, &outcome));

        // `issuer` as an object is bound by its `id`.
        let mut object_issuer = serde_json::to_value(unsigned(&signer_did)).unwrap();
        object_issuer["issuer"] = serde_json::json!({"id": signer_did, "name": "Signer"});
        let object_issuer: JsonCredential = serde_json::from_value(object_issuer).unwrap();
        let signed = sign_vc(object_issuer, signer.clone(), None).await.unwrap();
        assert!(verify(signed).await.is_ok());

        let mut object_issuer = serde_json::to_value(unsigned(&claimed_issuer)).unwrap();
        object_issuer["issuer"] = serde_json::json!({"id": claimed_issuer});
        let object_issuer: JsonCredential = serde_json::from_value(object_issuer).unwrap();
        let forged = forge(object_issuer, signer).await;
        assert!(matches!(
            verify(forged).await.unwrap_err().downcast_ref(),
            Some(VcVerificationError::IssuerKeyMismatch { .. })
        ));
    }

    /// Each way a proof can fail reads as the right variant: a corrupted
    /// signature is a verdict, never "could not be checked".
    #[tokio::test]
    async fn test_vc_verification_error_variants() {
        let _ = env_logger::builder().is_test(true).try_init();

        let signer_type = SignerType::ED25519(Ed25519Signer::create().unwrap());
        let issuer_did = signer_type.get_did_doc().id;
        let now = Utc::now();
        let unsigned = build_unsigned_with_eqty_contexts(
            "urn:uuid:33333333-3333-3333-3333-333333333333",
            &issuer_did,
            serde_json::json!({"id": "urn:cid:bafkr4ibthuzk3zug7ghmx63yjqaiu6rx4hhfdv3453j5bodskgw57bx2ya"}),
            None,
            Some(now - chrono::Duration::minutes(5)),
            Some(now + chrono::Duration::minutes(5)),
            vec![],
        )
        .unwrap();
        let signed = sign_vc(unsigned, signer_type, None).await.unwrap();
        let vc: Value = serde_json::to_value(&signed).unwrap();
        let jws = vc["proof"]["jws"].as_str().unwrap().to_string();
        let with = |edit: &dyn Fn(&mut Value)| {
            let mut v = vc.clone();
            edit(&mut v);
            v.to_string()
        };
        let reason = |r: Result<String>| r.unwrap_err().downcast::<VcVerificationError>().unwrap();

        let truncated =
            with(&|v| v["proof"]["jws"] = Value::String(jws[..jws.len() - 10].to_string()));
        assert_eq!(
            reason(verify_vc_at(&truncated, None, now).await),
            VcVerificationError::InvalidSignature
        );
        // A signature that is not even a JWS does not parse as a credential.
        let garbage = with(&|v| v["proof"]["jws"] = Value::String("not-a-jws".into()));
        assert!(matches!(
            reason(verify_vc_at(&garbage, None, now).await),
            VcVerificationError::Malformed(_)
        ));
        let unknown_suite =
            with(&|v| v["proof"]["type"] = Value::String("NoSuchSignature2099".into()));
        assert!(matches!(
            reason(verify_vc_at(&unknown_suite, None, now).await),
            VcVerificationError::UnsupportedSuite(_)
        ));
        let no_proof = with(&|v| {
            v.as_object_mut().unwrap().remove("proof");
        });
        assert_eq!(
            reason(verify_vc_at(&no_proof, None, now).await),
            VcVerificationError::MissingProof
        );
        let unknown_context = with(&|v| {
            v["@context"]
                .as_array_mut()
                .unwrap()
                .push(Value::String("https://example.invalid/ctx".into()))
        });
        assert!(matches!(
            reason(verify_vc_at(&unknown_context, None, now).await),
            VcVerificationError::UnresolvedContext(_)
        ));
        // JSON-LD that does not expand is the credential's own fault, not a
        // context that did not load.
        let bad_type = with(&|v| v["credentialSubject"]["@type"] = serde_json::json!({"x": 1}));
        assert!(matches!(
            reason(verify_vc_at(&bad_type, None, now).await),
            VcVerificationError::Malformed(_)
        ));
        // An issuer whose DID method this library does not resolve, and a key
        // the issuer's document does not hold, are both an unresolved key.
        let unknown_method = with(&|v| {
            v["issuer"] = Value::String("did:nosuchmethod:abc".into());
            v["proof"]["verificationMethod"] = Value::String("did:nosuchmethod:abc#k".into())
        });
        assert!(matches!(
            reason(verify_vc_at(&unknown_method, None, now).await),
            VcVerificationError::UnresolvedKey(_)
        ));
        let missing_key = with(&|v| {
            let did = v["proof"]["verificationMethod"]
                .as_str()
                .unwrap()
                .split('#')
                .next()
                .unwrap()
                .to_string();
            v["proof"]["verificationMethod"] = Value::String(format!("{did}#no-such-key"));
        });
        assert!(matches!(
            reason(verify_vc_at(&missing_key, None, now).await),
            VcVerificationError::UnresolvedKey(_)
        ));
        // A key or algorithm the proof names that does not fit it is an invalid
        // proof, and an ssi message not recognised below stays `Unverifiable`.
        assert!(matches!(
            VcVerificationError::from(ProofValidationError::InvalidKey),
            VcVerificationError::InvalidProof(_)
        ));
        // What ssi reports that is not recognised stays `Unverifiable`.
        assert_eq!(
            VcVerificationError::from_unchecked_reason("something else".into()),
            VcVerificationError::Unverifiable("something else".into())
        );

        // A legacy credential that does not parse is malformed too.
        let mut malformed: Value = serde_json::from_str(CAPTURED_LEGACY_ED25519_VC).unwrap();
        malformed["proof"]["jws"] = Value::from(123);
        assert!(matches!(
            reason(verify_vc(&malformed.to_string(), None).await),
            VcVerificationError::Malformed(_)
        ));

        assert!(is_legacy_vc(CAPTURED_LEGACY_ED25519_VC));
        assert!(!is_legacy_vc(&vc.to_string()));

        // `at_applied`: judged at `at` unless never checked.
        let legacy_vc = CAPTURED_LEGACY_ED25519_VC;
        let current_vc = vc.to_string();
        for (vc_json, at, expected) in [
            (legacy_vc, Some(now), true),
            (legacy_vc, None, true),
            (current_vc.as_str(), Some(now), true),
            (
                current_vc.as_str(),
                Some(now + chrono::Duration::hours(1)),
                true,
            ),
            ("{\"truncated\": ", Some(now), false),
        ] {
            let outcome = verify_vc_with_date_time(vc_json, None, at).await;
            assert_eq!(
                at_applied(vc_json, at, &outcome),
                expected,
                "{vc_json:.40} at {at:?}"
            );
        }
        // A legacy credential's dates are judged at `at` too: an expired one
        // (valid 2025-01-01 to 2025-06-01) verifies inside its validity period.
        let at = |t: &str| t.parse::<DateTime<Utc>>().unwrap();
        assert!(matches!(
            reason(verify_vc(LEGACY_EXPIRED_VC, None).await),
            VcVerificationError::Expired { .. }
        ));
        verify_vc_at(LEGACY_EXPIRED_VC, None, at("2025-03-01T00:00:00Z"))
            .await
            .unwrap();
        assert!(matches!(
            reason(verify_vc_at(LEGACY_EXPIRED_VC, None, at("2024-06-01T00:00:00Z")).await),
            VcVerificationError::NotYetValid { .. }
        ));
        assert!(matches!(
            reason(verify_vc_at(LEGACY_EXPIRED_VC, None, at("2025-06-01T00:00:00Z")).await),
            VcVerificationError::Expired { .. }
        ));
        // A legacy `expirationDate` counts like `validUntil`.
        let mut v1_expiry: Value = serde_json::from_str(LEGACY_EXPIRED_VC).unwrap();
        let until = v1_expiry
            .as_object_mut()
            .unwrap()
            .remove("validUntil")
            .unwrap();
        v1_expiry["expirationDate"] = until;
        assert!(matches!(
            check_legacy_validity(&v1_expiry.to_string(), at("2025-07-01T00:00:00Z")),
            Err(VcVerificationError::Expired { .. })
        ));
        // A date that does not parse is malformed.
        let mut bad_date: Value = serde_json::from_str(LEGACY_EXPIRED_VC).unwrap();
        bad_date["validUntil"] = Value::String("soon".into());
        assert!(matches!(
            reason(verify_vc(&bad_date.to_string(), None).await),
            VcVerificationError::Malformed(_)
        ));
        assert_eq!(
            VcVerificationError::InvalidSignature.code(),
            "invalid_signature"
        );
    }

    /// User-supplied VC carrying a custom JSON-LD context by `urn:cid:` link
    /// and custom evidence terms (`EqtyVCompNvidiaCcV0Evidence`, `report`,
    /// `certificateChain`) that are only defined in that context. We sign with
    /// a fresh signer — rewriting `issuer` to match (the original fixture's DID
    /// is unowned) — and otherwise leave the VC as supplied. The context is
    /// content-addressed and embedded here, so it resolves without the caller
    /// supplying anything.
    #[tokio::test]
    async fn test_verify_vc_with_custom_context() {
        let _ = env_logger::builder().is_test(true).try_init();

        let signer = Ed25519Signer::create().unwrap();
        let signer_type = SignerType::ED25519(signer);
        let issuer_did = signer_type.get_did_doc().id;

        let mut unsigned_value: Value = serde_json::from_str(
            r#"{
              "@context": [
                "https://www.w3.org/ns/credentials/v2",
                "https://w3id.org/security/v2",
                "urn:cid:bafkr4ic7ydwk3rtoltyzx4zn3vvu3r7hpzxtmbzmnksotx7k5nbnwclf6m"
              ],
              "type": ["VerifiableCredential"],
              "id": "urn:uuid:11111111-1111-1111-1111-111111111111",
              "issuer": "did:key:z6Mkw2PvzC9DHXiYQHMDRwyxCCV9n4EDc6vqqp1uyi9nrwsP",
              "validFrom": "2024-03-26T12:34:56Z",
              "credentialSubject": {
                "id": "urn:cid:bafkr4ibthuzk3zug7ghmx63yjqaiu6rx4hhfdv3453j5bodskgw57bx2ya"
              },
              "evidence": [
                {
                  "type": ["EqtyVCompNvidiaCcV0Evidence"],
                  "report": "the report",
                  "certificateChain": "certificate chain"
                }
              ]
            }"#,
        )
        .unwrap();
        unsigned_value["issuer"] = Value::String(issuer_did);

        let unsigned: JsonCredential = serde_json::from_value(unsigned_value).unwrap();
        let signed = sign_vc(unsigned, signer_type, None).await.unwrap();

        let vc_json = serde_json::to_string(&signed).unwrap();
        let result = verify_vc(&vc_json, None).await;
        assert!(
            result.is_ok(),
            "VC verification should succeed: {:?}",
            result.err()
        );
    }

    /// Backward-compat guard: credentials issued against the published
    /// `https://eqtylab.io/contexts/*.jsonld` URLs must keep verifying with **no
    /// caller-supplied contexts**, because whoever holds one has no way to know
    /// it should pass anything. Those two documents stay embedded in
    /// integrity-jsonld for exactly this reason; this test is what makes their
    /// removal a visible failure rather than a silent one.
    #[tokio::test]
    async fn test_verify_vc_with_legacy_eqtylab_url_context() {
        let _ = env_logger::builder().is_test(true).try_init();

        let signer = Ed25519Signer::create().unwrap();
        let signer_type = SignerType::ED25519(signer);
        let issuer_did = signer_type.get_did_doc().id;

        let unsigned: JsonCredential = serde_json::from_value(serde_json::json!({
            "@context": [
                "https://www.w3.org/ns/credentials/v2",
                "https://w3id.org/security/v2",
                "https://eqtylab.io/contexts/identity-attestation.jsonld"
            ],
            "type": ["VerifiableCredential", "IdentityAttestation"],
            "id": "urn:uuid:22222222-2222-2222-2222-222222222222",
            "issuer": issuer_did,
            "validFrom": "2026-07-01T00:00:00Z",
            "credentialSubject": {
                "id": "did:key:z6MkpRdf4P2f3EaEhx3iKxJWLN8LeF3NfJ1hV4uLci3xV8j2",
                "identity": {
                    "type": "ProjectMembershipV1",
                    "project": "urn:uuid:a7e9f0d2-6e42-4f8b-9f83-9ad3bb7f92e4",
                    "role": ["automation-agent"]
                }
            }
        }))
        .unwrap();

        // `None` throughout: the whole point is that these resolve from the
        // embedded set without the caller knowing they exist.
        let signed = sign_vc(unsigned, signer_type, None).await.unwrap();
        let vc_json = serde_json::to_string(&signed).unwrap();

        let result = verify_vc(&vc_json, None).await;
        assert!(
            result.is_ok(),
            "a credential on the legacy eqtylab.io context URL must still verify \
             without caller-supplied contexts: {:?}",
            result.err()
        );
    }

    /// Backward-compat guard: VCs issued *before* the switch to an inline
    /// `@vocab` carry the IG-common context as a `urn:cid:` link — exactly
    /// what `build_unsigned_with_eqty_contexts` used to attach. The JSON-LD
    /// loader still ships that context document, so `verify_vc` must keep
    /// verifying such credentials. Build one the old way (CID context plus
    /// EQTY subject terms `policy`/`statements`), sign, and verify.
    #[tokio::test]
    async fn test_verify_vc_with_ig_common_cid_context() {
        let _ = env_logger::builder().is_test(true).try_init();

        let signer = Ed25519Signer::create().unwrap();
        let signer_type = SignerType::ED25519(signer);
        let issuer_did = signer_type.get_did_doc().id;

        let cid_context = integrity_jsonld::ig_common_context_link();
        let mut unsigned_value: Value = serde_json::json!({
            "@context": [
                "https://www.w3.org/ns/credentials/v2",
                "https://w3id.org/security/v2",
                cid_context.clone(),
            ],
            "type": ["VerifiableCredential"],
            "id": "urn:uuid:44444444-4444-4444-4444-444444444444",
            "issuer": "placeholder",
            "validFrom": "2024-03-26T12:34:56Z",
            "credentialSubject": {
                "id": "urn:cid:bafkr4ibthuzk3zug7ghmx63yjqaiu6rx4hhfdv3453j5bodskgw57bx2ya",
                "policy": "urn:cid:bafkr4ibthuzk3zug7ghmx63yjqaiu6rx4hhfdv3453j5bodskgw57bx2ya",
                "statements": ["urn:cid:bagb6qaq6ebv5rcenbhret6apdolkskuht43bdyke4d2lzkldnvqqnizbpsjvu"],
            },
        });
        unsigned_value["issuer"] = Value::String(issuer_did);

        let unsigned: JsonCredential = serde_json::from_value(unsigned_value).unwrap();
        let signed = sign_vc(unsigned, signer_type, None).await.unwrap();
        let vc_json = serde_json::to_string(&signed).unwrap();

        // Precondition: the VC really carries the urn:cid: context, not @vocab.
        assert!(
            vc_json.contains(&cid_context),
            "test VC must carry the IG-common urn:cid: context: {vc_json}"
        );

        verify_vc(&vc_json, None)
            .await
            .expect("VC carrying the IG-common urn:cid: context must still verify");
    }

    /// Second user-supplied legacy fixture: Ed25519-signed, no evidence,
    /// minimal v2-with-issuanceDate shape. Confirms the legacy path also
    /// handles the simpler proof-suite-without-evidence variant.
    #[tokio::test]
    async fn test_verify_legacy_vc_ed25519_no_evidence() {
        let _ = env_logger::builder().is_test(true).try_init();

        let legacy_vc = r#"{
          "@context": [
            "https://www.w3.org/ns/credentials/v2",
            "https://w3id.org/security/v2"
          ],
          "id": "urn:uuid:a77f4f8f-0ab1-4611-bd51-6090ebdefc8d",
          "type": ["VerifiableCredential"],
          "credentialSubject": {
            "id": "urn:cid:bagb6qaq6edqk2q2vksxblheqmhcfp6lfmwk5f6qqy7fkuzykaebfzyccfmsh4"
          },
          "issuer": "did:key:z6MkmwihXQDhgNbWpwpWZ5NHygqC9PtHjVW62MM8ZJSggRD4",
          "issuanceDate": "2025-05-22T16:25:37Z",
          "proof": {
            "type": "Ed25519Signature2018",
            "proofPurpose": "assertionMethod",
            "verificationMethod": "did:key:z6MkmwihXQDhgNbWpwpWZ5NHygqC9PtHjVW62MM8ZJSggRD4#z6MkmwihXQDhgNbWpwpWZ5NHygqC9PtHjVW62MM8ZJSggRD4",
            "created": "2025-05-22T16:25:37Z",
            "jws": "eyJhbGciOiJFZERTQSIsImNyaXQiOlsiYjY0Il0sImI2NCI6ZmFsc2V9..gHHpLIaNbMKQFHoyaOQEGu_HLgLwnwgBNSc6yRaWjoOBLGBj7x_FrX7nTBaiWcl_tcd9D-ir8QtFUh8n29WLAw"
          },
          "validFrom": "2025-05-22T16:25:37Z"
        }"#;

        let result = verify_vc(legacy_vc, None).await;
        assert!(
            result.is_ok(),
            "legacy VC verification should succeed: {:?}",
            result.err()
        );
    }

    /// Exercise `build_unsigned_with_eqty_contexts` end-to-end: build a
    /// VComp-shaped VC (subject + custom EQTY evidence terms), sign it
    /// with a fresh Ed25519 key, and verify. Verification going green
    /// proves the EQTY context bundle covers everything in the signed
    /// payload — i.e. the helper attaches the right contexts so callers
    /// don't have to.
    #[tokio::test]
    async fn test_build_unsigned_with_eqty_contexts_vcomp_shape() {
        let _ = env_logger::builder().is_test(true).try_init();

        let signer = Ed25519Signer::create().unwrap();
        let issuer_did = signer.did_doc.id.clone();
        let signer_type = SignerType::ED25519(signer);

        let unsigned = build_unsigned_with_eqty_contexts(
            "urn:uuid:11111111-1111-1111-1111-111111111111",
            &issuer_did,
            serde_json::json!({ "id": "urn:cid:subject" }),
            Some("EqtyVCompCredential"),
            Some(
                chrono::DateTime::parse_from_rfc3339("2024-03-26T12:34:56Z")
                    .unwrap()
                    .with_timezone(&Utc),
            ),
            None,
            vec![serde_json::json!({
                "type": ["EqtyVCompNvidiaCcV0Evidence"],
                "report": "the report",
                "certificateChain": "certificate chain",
            })],
        )
        .expect("helper must build vcomp-shaped credential");

        // Sanity-check the typed builder produced the fields we asked for
        // before going to the signer (which would fail-loud if anything's
        // off anyway).
        assert_eq!(
            unsigned.id.as_ref().map(|u| u.as_str()),
            Some("urn:uuid:11111111-1111-1111-1111-111111111111")
        );
        assert_eq!(unsigned.evidence.len(), 1);
        assert_eq!(
            serde_json::to_value(&unsigned).unwrap()["type"],
            serde_json::json!(["VerifiableCredential", "EqtyVCompCredential"])
        );

        // EQTY terms are carried by an inline `@vocab`, not a urn:cid:
        // context document.
        let ctx = serde_json::to_value(&unsigned.context).unwrap();
        assert_eq!(
            ctx,
            serde_json::json!([
                "https://www.w3.org/ns/credentials/v2",
                "https://w3id.org/security/v2",
                { "@vocab": "https://eqtylab.io/terms/" }
            ]),
            "EQTY context must be an inline @vocab with no urn:cid: entry"
        );

        let signed = sign_vc(unsigned, signer_type, None).await.unwrap();
        let signed_json = serde_json::to_string(&signed).unwrap();
        verify_vc(&signed_json, None)
            .await
            .expect("vcomp-shape VC must verify with attached contexts");
    }

    /// Mirror the policy-compliance shape: subject is a struct-derived
    /// JSON object with EQTY-namespaced keys (`policy`, `statements`),
    /// `valid_until` set instead of `valid_from`, no evidence. Sign and
    /// verify to prove the same context bundle covers this shape too.
    #[tokio::test]
    async fn test_build_unsigned_with_eqty_contexts_compliance_shape() {
        let _ = env_logger::builder().is_test(true).try_init();

        let signer = Ed25519Signer::create().unwrap();
        let issuer_did = signer.did_doc.id.clone();
        let signer_type = SignerType::ED25519(signer);

        let subject = serde_json::json!({
            "id": "urn:uuid:11111111-1111-1111-1111-111111111111",
            "policy": "urn:cid:bafkr4ibthuzk3zug7ghmx63yjqaiu6rx4hhfdv3453j5bodskgw57bx2ya",
            "statements": ["urn:cid:bagb6qaq6ebv5rcenbhret6apdolkskuht43bdyke4d2lzkldnvqqnizbpsjvu"],
        });

        let unsigned = build_unsigned_with_eqty_contexts(
            "urn:uuid:22222222-2222-2222-2222-222222222222",
            &issuer_did,
            subject,
            None,
            None,
            Some(
                chrono::DateTime::parse_from_rfc3339("2030-07-04T23:59:59Z")
                    .unwrap()
                    .with_timezone(&Utc),
            ),
            vec![],
        )
        .expect("helper must build compliance-shaped credential");

        assert!(unsigned.valid_from.is_none());
        assert!(unsigned.valid_until.is_some());
        assert!(unsigned.evidence.is_empty());

        let signed = sign_vc(unsigned, signer_type, None).await.unwrap();
        let signed_json = serde_json::to_string(&signed).unwrap();
        verify_vc(&signed_json, None)
            .await
            .expect("compliance-shape VC must verify with attached contexts");
    }

    /// A non-object subject (here a JSON string) is a programmer error;
    /// the helper should surface that as a clear error rather than panic
    /// or silently corrupt the credential.
    #[test]
    fn test_build_unsigned_with_eqty_contexts_rejects_non_object_subject() {
        let result = build_unsigned_with_eqty_contexts(
            "urn:uuid:33333333-3333-3333-3333-333333333333",
            "did:key:z6MkmwihXQDhgNbWpwpWZ5NHygqC9PtHjVW62MM8ZJSggRD4",
            serde_json::Value::String("urn:cid:not-an-object".to_string()),
            None,
            None,
            None,
            vec![],
        );
        assert!(
            result.is_err(),
            "non-object subject must be rejected, got: {result:?}"
        );
    }

    /// A VC with no `credentialStatus` field — the plain `issue_vc` path —
    /// reports no statement about either purpose. The signer pin is
    /// irrelevant here because no list is ever fetched; we pass a
    /// placeholder DID to satisfy the required parameter.
    #[tokio::test]
    async fn test_check_credential_status_no_status_list() {
        let _ = env_logger::builder().is_test(true).try_init();

        let signer = Ed25519Signer::create().unwrap();
        let signed = issue_vc(
            "urn:cid:bafkr4ibthuzk3zug7ghmx63yjqaiu6rx4hhfdv3453j5bodskgw57bx2ya",
            SignerType::ED25519(signer),
        )
        .await
        .unwrap();
        let vc_json = serde_json::to_string(&signed).unwrap();

        let status = check_credential_status(&vc_json, "did:key:irrelevant-no-fetch-occurs")
            .await
            .unwrap();
        assert_eq!(
            status,
            CredentialStatus {
                revoked: None,
                suspended: None
            }
        );
    }

    /// End-to-end: issue a revocable VC against a mocked status server,
    /// serve unsigned all-zero status lists, and verify both bits read as
    /// clear. Goes through the test-only inner helper so the in-test
    /// status lists don't need a Data-Integrity proof or signer pin.
    #[tokio::test]
    async fn test_check_credential_status_clear_bits() {
        let status = run_revocable_status_check(None).await.unwrap();
        assert_eq!(
            status,
            CredentialStatus {
                revoked: Some(false),
                suspended: Some(false)
            }
        );
    }

    /// Same setup as the clear-bits test, but with the revocation list's
    /// bit at the credential's `statusListIndex` flipped to 1.
    #[tokio::test]
    async fn test_check_credential_status_revoked() {
        let status = run_revocable_status_check(Some(StatusBitToSet::Revocation))
            .await
            .unwrap();
        assert_eq!(
            status,
            CredentialStatus {
                revoked: Some(true),
                suspended: Some(false)
            }
        );
    }

    /// And the symmetric case for suspension.
    #[tokio::test]
    async fn test_check_credential_status_suspended() {
        let status = run_revocable_status_check(Some(StatusBitToSet::Suspension))
            .await
            .unwrap();
        assert_eq!(
            status,
            CredentialStatus {
                revoked: Some(false),
                suspended: Some(true)
            }
        );
    }

    /// The public entrypoint must REJECT a status list with no proof —
    /// otherwise an attacker who can intercept the GET could serve a
    /// fresh, unsigned bitstring with the revocation bit cleared. Drive
    /// the same wiremock topology, then call the public function (which
    /// requires `allow_unsecured = false`) and expect an error.
    #[tokio::test]
    async fn test_check_credential_status_rejects_unsigned_status_list() {
        let err = run_revocable_status_check_public(None, "did:key:irrelevant-will-fail-first")
            .await
            .unwrap_err();
        let msg = format!("{err}");
        assert!(
            msg.contains("unsigned"),
            "error should explain the rejection: {msg}"
        );
    }

    #[derive(Clone, Copy)]
    enum StatusBitToSet {
        Revocation,
        Suspension,
    }

    /// Drives the revocable-status flow against the test-only inner
    /// helper (no signer pin, accepts unsigned lists).
    async fn run_revocable_status_check(set: Option<StatusBitToSet>) -> Result<CredentialStatus> {
        let (_server, vc_json) = setup_revocable_vc_against_mock(set).await;
        check_credential_status_inner(&vc_json, None, true).await
    }

    /// Same setup, but call the PUBLIC entrypoint — i.e. the one that
    /// requires a signed status list and a pinned signer. Used to assert
    /// rejection of unsigned lists.
    async fn run_revocable_status_check_public(
        set: Option<StatusBitToSet>,
        signer_did: &str,
    ) -> Result<CredentialStatus> {
        let (_server, vc_json) = setup_revocable_vc_against_mock(set).await;
        check_credential_status(&vc_json, signer_did).await
    }

    /// Stands up the wiremock topology used by every status-check test:
    /// (1) mock POST /credentials/status/allocate → returns the VC with
    /// `credentialStatus` pointing back at the mock for two lists; (2)
    /// mock GET /status-lists/{revocation,suspension} → returns unsigned
    /// `BitstringStatusListCredential` JSON whose encoded list is either
    /// all zeros or has the entry's bit set. Returns the running server
    /// (kept alive by the caller's binding) and the serialized signed VC.
    async fn setup_revocable_vc_against_mock(
        set: Option<StatusBitToSet>,
    ) -> (wiremock::MockServer, String) {
        use ssi_status::bitstring_status_list::{SizedBitString, StatusSize};
        use wiremock::{
            matchers::{header, method, path},
            Mock, MockServer, Request, Respond, ResponseTemplate,
        };

        const REVOCATION_INDEX: usize = 42;
        const SUSPENSION_INDEX: usize = 43;

        struct AllocateResponder {
            server_uri: String,
        }
        impl Respond for AllocateResponder {
            fn respond(&self, req: &Request) -> ResponseTemplate {
                let mut vc: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
                vc["credentialStatus"] = serde_json::json!([
                    {
                        "id": format!("{}/status-lists/revocation#{REVOCATION_INDEX}", self.server_uri),
                        "type": "BitstringStatusListEntry",
                        "statusPurpose": "revocation",
                        "statusListIndex": REVOCATION_INDEX.to_string(),
                        "statusListCredential": format!("{}/status-lists/revocation", self.server_uri),
                    },
                    {
                        "id": format!("{}/status-lists/suspension#{SUSPENSION_INDEX}", self.server_uri),
                        "type": "BitstringStatusListEntry",
                        "statusPurpose": "suspension",
                        "statusListIndex": SUSPENSION_INDEX.to_string(),
                        "statusListCredential": format!("{}/status-lists/suspension", self.server_uri),
                    }
                ]);
                ResponseTemplate::new(200).set_body_json(vc)
            }
        }

        fn status_list_body(server_uri: &str, purpose: &str, set_index: Option<usize>) -> String {
            let status_size = StatusSize::try_from(1u8).unwrap();
            let mut bs = SizedBitString::new_zeroed(status_size, 16_384);
            if let Some(i) = set_index {
                bs.set(i, 1).unwrap();
            }
            let encoded = bs.encode();
            serde_json::json!({
                "@context": ["https://www.w3.org/ns/credentials/v2"],
                "id": format!("{server_uri}/status-lists/{purpose}"),
                "type": ["VerifiableCredential", "BitstringStatusListCredential"],
                "credentialSubject": {
                    "type": "BitstringStatusList",
                    "statusPurpose": purpose,
                    "encodedList": encoded,
                }
            })
            .to_string()
        }

        let _ = env_logger::builder().is_test(true).try_init();
        let server = MockServer::start().await;
        let server_uri = server.uri();

        Mock::given(method("POST"))
            .and(path("/credentials/status/allocate"))
            .and(header("Authorization", "Bearer test-jwt"))
            .respond_with(AllocateResponder {
                server_uri: server_uri.clone(),
            })
            .mount(&server)
            .await;

        let revocation_set =
            matches!(set, Some(StatusBitToSet::Revocation)).then_some(REVOCATION_INDEX);
        let suspension_set =
            matches!(set, Some(StatusBitToSet::Suspension)).then_some(SUSPENSION_INDEX);

        Mock::given(method("GET"))
            .and(path("/status-lists/revocation"))
            .respond_with(ResponseTemplate::new(200).set_body_raw(
                status_list_body(&server_uri, "revocation", revocation_set),
                "application/vc+ld+json",
            ))
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path("/status-lists/suspension"))
            .respond_with(ResponseTemplate::new(200).set_body_raw(
                status_list_body(&server_uri, "suspension", suspension_set),
                "application/vc+ld+json",
            ))
            .mount(&server)
            .await;

        let signer = Ed25519Signer::create().unwrap();
        let signed = issue_revocable_vc(
            "did:key:z6Mkw2PvzC9DHXiYQHMDRwyxCCV9n4EDc6vqqp1uyi9nrwsP",
            SignerType::ED25519(signer),
            &server_uri,
            "test-jwt",
        )
        .await
        .unwrap();
        let vc_json = serde_json::to_string(&signed).unwrap();
        (server, vc_json)
    }
}
