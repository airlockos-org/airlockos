//! Decode one Nix derivation batch and recognize only the explicit application marker.
use crate::{state, store_path::StorePath};
use anyhow::{Result, ensure};
use serde::Deserialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

#[derive(Deserialize)]
#[serde(untagged)]
enum Derivations {
    Versioned {
        // Nix serialization format version.
        version: u64,
        // Responses indexed by derivation store path.
        derivations: BTreeMap<String, Recipe>,
    },
    Legacy(
        // Earlier Nix versions return the path map directly.
        BTreeMap<String, Recipe>,
    ),
}

#[derive(Deserialize)]
struct Recipe {
    // Environment of a traditional derivation.
    env: Option<RecipeMarker>,
    // Attributes of a structured derivation.
    #[serde(rename = "structuredAttrs")]
    structured_attrs: Option<RecipeMarker>,
}

#[derive(Deserialize)]
struct RecipeMarker {
    // Marker emitted only by Airlock's reusable application recipes.
    #[serde(rename = "AIRLOCK_BUILD_ARTIFACT")]
    selected: Option<MarkerValue>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum MarkerValue {
    Text(
        // The exact string "1" opts in to publication.
        String,
    ),
    // Other JSON forms do not opt in.
    Other(serde::de::IgnoredAny),
}

impl Recipe {
    fn reusable(self) -> bool {
        [self.env, self.structured_attrs]
            .into_iter()
            .flatten()
            .any(|marker| matches!(marker.selected, Some(MarkerValue::Text(value)) if value == "1"))
    }
}

/// Check both the JSON keys and the normalized store identities before accepting any selection.
pub(super) fn selected(expected: &[&StorePath], bytes: &[u8]) -> Result<Vec<StorePath>> {
    let raw: Derivations = state::parse_json(bytes, Path::new("nix derivation show"))?;
    let graph = match raw {
        Derivations::Versioned {
            version,
            derivations,
        } => {
            ensure!(version == 4, "unsupported Nix derivation JSON version");
            derivations
        }
        Derivations::Legacy(derivations) => derivations,
    };
    let mut remaining: BTreeSet<_> = expected.iter().copied().collect();
    let mut selected = Vec::new();
    for (name, recipe) in graph {
        let path = store_path(&name)?;
        ensure!(
            remaining.remove(&path),
            "unexpected Nix derivation response"
        );
        if recipe.reusable() {
            selected.push(path);
        }
    }
    ensure!(remaining.is_empty(), "incomplete Nix derivation response");
    Ok(selected)
}

/// Nix JSON v4 uses store basenames; earlier supported output uses absolute store paths.
fn store_path(value: &str) -> Result<StorePath> {
    Ok(if value.starts_with("/nix/store/") {
        value.to_owned()
    } else {
        format!("/nix/store/{value}")
    }
    .parse()?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn require_exact_batch_and_an_explicit_text_marker() -> Result<()> {
        let name = format!("{hash}-app.drv", hash = "a".repeat(32));
        let path = store_path(&name)?;
        let full = path.as_str();
        let expected = [&path];
        for field in ["structuredAttrs", "env"] {
            let recipe = json!({(field): {"AIRLOCK_BUILD_ARTIFACT":"1"}});
            let legacy = json!({(full):recipe});
            let current = json!({"version":4,"derivations":{(name.clone()):recipe}});
            for response in [legacy, current] {
                assert_eq!(
                    selected(&expected, &serde_json::to_vec(&response)?)?,
                    std::slice::from_ref(&path)
                );
            }
        }
        for marker in [json!(1), json!(true), json!("true"), json!(null)] {
            let response = json!({(full):{"env":{"AIRLOCK_BUILD_ARTIFACT":marker}}});
            assert!(selected(&expected, &serde_json::to_vec(&response)?)?.is_empty());
        }
        for response in [
            json!({}),
            json!({"version":5,"derivations":{(full):{}}}),
            json!({(full):{},(name):{}}),
            json!({(format!("{full}.other")):{}}),
        ] {
            assert!(selected(&expected, &serde_json::to_vec(&response)?).is_err());
        }
        let repeated = format!(r#"{{"{full}":{{}},"{full}":{{}}}}"#);
        assert!(selected(&expected, repeated.as_bytes()).is_err());
        Ok(())
    }
}
