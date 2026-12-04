use std::collections::HashMap;

use anyhow::Result;
use json_ld::{expansion::Policy, rdf::RdfQuads, ExpandedDocument};
use json_syntax::Parse;
use rdf_types::generator;

use crate::loader::IntegrityLoader;

/// Trait for types that can be converted to JSON-LD input strings.
///
/// Enables flexible input types for JSON-LD processing, supporting both
/// string and JSON value representations.
pub trait Input {
    /// Converts the input type to a JSON-LD string representation.
    fn convert_input(self) -> Result<String>;
}

impl Input for String {
    fn convert_input(self) -> Result<String> {
        Ok(self)
    }
}

impl Input for serde_json::Value {
    fn convert_input(self) -> Result<String> {
        Ok(serde_json::to_string(&self)?)
    }
}

/// Convert JSON-LD to N-Quads (non-canonical).
///
/// Optionally provide additional runtime contexts. These take precedence over our embedded
/// static contexts, but not over ssi's built-in W3C contexts; see [`crate::loader::loader`].
pub async fn jsonld_to_nquads<I>(
    input: I,
    additional_contexts: Option<HashMap<String, String>>,
) -> Result<String>
where
    I: Input,
{
    jsonld_to_nquads_with_overrides(input, additional_contexts, None).await
}

/// [`jsonld_to_nquads`], with `overrides` that take precedence over every other
/// context source, ssi's built-in W3C contexts included; see
/// [`crate::loader::loader_with_overrides`].
pub async fn jsonld_to_nquads_with_overrides<I>(
    input: I,
    additional_contexts: Option<HashMap<String, String>>,
    overrides: Option<HashMap<String, String>>,
) -> Result<String>
where
    I: Input,
{
    let loader = crate::loader::loader_with_overrides(additional_contexts, overrides)?;
    let mut expanded = expand_jsonld(input, &loader, Policy::default()).await?;

    // The rest of `JsonLdProcessor::to_rdf`.
    let mut generator = generator::Blank::new();
    expanded.relabel_and_canonicalize_with(&mut (), &mut generator);
    let nquads = expanded
        .rdf_quads_full(&mut (), &mut generator, None, false)
        .cloned()
        .map(|q| format!("{q} ."))
        .collect::<Vec<_>>()
        .join("\n");

    Ok(nquads)
}

/// Expands JSON-LD the way [`jsonld_to_nquads`] does, with a loader the caller
/// already built and the given expansion `policy`.
pub async fn expand_jsonld<I>(
    input: I,
    loader: &IntegrityLoader,
    policy: Policy,
) -> Result<ExpandedDocument>
where
    I: Input,
{
    let input = input.convert_input()?;
    let (json, _) = json_syntax::Value::parse_str(&input)
        .map_err(|e| anyhow::anyhow!("failed to parse input JSON-LD: {e}"))?;

    crate::top_level_context::expand(json, loader, policy)
        .await
        .map_err(|e| anyhow::anyhow!("failed to convert JSON-LD to RDF: {e}"))
}

#[cfg(test)]
#[cfg(feature = "tokio-tests")]
mod tests {
    use nquads_syntax::parsing::Parse;

    use super::*;

    macro_rules! tests {
        ($($name:ident: $fixture:literal),* $(,)?) => {
            $(
                #[tokio::test]
                async fn $name() {
                    let json_ld = serde_json::from_str::<serde_json::Value>(
                        include_str!(concat!("../../fixtures/", $fixture, ".jsonld"))
                    ).unwrap();

                    let expected = nquads_syntax::Document::parse_str(
                        include_str!(concat!("../../fixtures/", $fixture, ".nquads")),
                    ).unwrap();
                    let expected = expected
                        .0
                        .into_iter()
                        .map(|q| q.strip_all_but_predicate())
                        .collect::<Vec<_>>();

                    let computed = jsonld_to_nquads(json_ld, None).await.unwrap();
                    let computed = nquads_syntax::Document::parse_str(&computed).unwrap();
                    let computed = computed
                        .0
                        .into_iter()
                        .map(|q| q.strip_all_but_predicate())
                        .collect::<Vec<_>>();

                    assert_eq!(computed, expected);
                }
            )*
        };
    }

    tests! {
        blank_nodes: "blank-nodes",
        foobar: "foobar",
        simple_compute: "simple-compute",
        simple_registration: "simple-registration",
    }

    #[tokio::test]
    async fn with_additional_context() {
        let json_ld = serde_json::from_str::<serde_json::Value>(include_str!(
            "../../fixtures/additional-context.jsonld"
        ))
        .unwrap();

        let context = include_str!("../../fixtures/additional-context.context.json");

        let mut additional_contexts = HashMap::new();
        additional_contexts.insert(
            "https://example.com/custom-context".to_string(),
            context.to_string(),
        );

        let expected = nquads_syntax::Document::parse_str(include_str!(
            "../../fixtures/additional-context.nquads"
        ))
        .unwrap();
        let expected = expected
            .0
            .into_iter()
            .map(|q| q.strip_all_but_predicate())
            .collect::<Vec<_>>();

        let computed = jsonld_to_nquads(json_ld, Some(additional_contexts))
            .await
            .unwrap();
        let computed = nquads_syntax::Document::parse_str(&computed).unwrap();
        let computed = computed
            .0
            .into_iter()
            .map(|q| q.strip_all_but_predicate())
            .collect::<Vec<_>>();

        assert_eq!(computed, expected);
    }
}
