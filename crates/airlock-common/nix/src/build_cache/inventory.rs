//! A worker measures the completed build once. Dom0 independently queries the imported
//! recipe closure before accepting any requested objects for pool admission.
use super::{MAX_PATHS, Request, SCHEMA, recipes, registration_hash};
use crate::{identity::ReviewId, job::submission::Header, runtime::process, store_path::StorePath};
use anyhow::{Context, Result, ensure};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
    process::Command,
    time::Duration,
};

// Derivation JSON includes full build environments. Keep its batches smaller
// than path, registration and size queries, even for the same inventory.
const RECIPE_BATCH: usize = 256;
const PATH_BATCH: usize = 512;

/// Split only oversized read-only queries. A batch must finish capture before
/// consuming any results, so retrying its halves preserves registration order.
fn batches<T>(items: &[T], size: usize, mut query: impl FnMut(&[T]) -> Result<()>) -> Result<()> {
    fn visit<T>(chunk: &[T], query: &mut impl FnMut(&[T]) -> Result<()>) -> Result<()> {
        match query(chunk) {
            Err(error)
                if chunk.len() > 1
                    && matches!(
                        error.downcast_ref::<crate::runtime::Error>(),
                        Some(crate::runtime::Error::CaptureLimit)
                    ) =>
            {
                let (left, right) = chunk.split_at(chunk.len() / 2);
                visit(left, query)?;
                visit(right, query)
            }
            result => result,
        }
    }
    items
        .chunks(size)
        .try_for_each(|chunk| visit(chunk, &mut query))
}

/// Installed Nix adapters; callers choose the existing worker overlay or host store.
pub struct Tools<'a> {
    /// Nix command for reading derivations and path metadata.
    pub nix: &'a str,
    /// Nix store command for querying registered closures and exporting registrations.
    pub nix_store: &'a str,
}

/// Completed-build observations split by their two transfer destinations.
pub struct Inventory {
    /// Full reference-complete compilation input closure, admitted directly into the shared pool.
    pub paths: BTreeMap<StorePath, u64>,
    /// Original derivation and its source closure, authenticated in dom0 before pool admission.
    pub metadata: BTreeMap<StorePath, u64>,
}

impl Tools<'_> {
    /// Query a completed result's derivation without evaluating or building anything.
    /// Image registrations may omit the recorded deriver; Nix then locates a retained recipe.
    /// Ambiguous recipes fail closed before the inventory checks its declared output.
    pub fn deriver(&self, result: &StorePath) -> Result<StorePath> {
        let raw = self.run(self.nix_store, &["--query", "--deriver", result.as_str()])?;
        let recorded = std::str::from_utf8(&raw)?.trim();
        if recorded != "unknown-deriver" && !recorded.is_empty() {
            return Ok(recorded.parse()?);
        }

        let raw = self.run(
            self.nix_store,
            &["--query", "--valid-derivers", result.as_str()],
        )?;
        let mut recipes = std::str::from_utf8(&raw)?.lines();
        let derivation = recipes
            .next()
            .context("seeded result has no retained recipe")?;
        ensure!(
            recipes.next().is_none(),
            "seeded result has ambiguous retained recipes"
        );
        Ok(derivation.parse()?)
    }

    fn run(&self, program: &str, args: &[&str]) -> Result<Vec<u8>> {
        Ok(process::run(
            Command::new(program).args(args),
            None,
            Some(Duration::from_secs(120)),
        )?
        .checked("query completed build inputs")?)
    }

    fn query(&self, roots: &[StorePath], options: &[&str]) -> Result<BTreeSet<StorePath>> {
        let mut result = BTreeSet::new();
        batches(roots, PATH_BATCH, |chunk| {
            let mut args = vec!["--query"];
            args.extend_from_slice(options);
            args.extend(chunk.iter().map(|path| path.as_str()));
            for line in std::str::from_utf8(&self.run(self.nix_store, &args)?)?.lines() {
                result.insert(line.parse()?);
                ensure!(
                    result.len() <= MAX_PATHS,
                    "build closure exceeds object limit"
                );
            }
            Ok(())
        })?;
        Ok(result)
    }

    /// Read bounded batches of recipes; Nix computes the complete dependency traversal.
    fn recipes(&self, derivation: &StorePath, result: &StorePath) -> Result<Recipes> {
        ensure!(
            self.query(std::slice::from_ref(derivation), &["--outputs"])?
                .contains(result),
            "completed result differs from original derivation"
        );
        let metadata = self.query(std::slice::from_ref(derivation), &["--requisites"])?;
        let derivations: Vec<_> = metadata
            .iter()
            .filter(|p| p.as_str().ends_with(".drv"))
            .collect();
        let mut selected = Vec::new();
        batches(&derivations, RECIPE_BATCH, |chunk| {
            let mut args = vec![
                "--extra-experimental-features",
                "nix-command",
                "derivation",
                "show",
                "--no-pretty",
            ];
            args.extend(chunk.iter().map(|path| path.as_str()));
            selected.extend(recipes::selected(chunk, &self.run(self.nix, &args)?)?);
            Ok(())
        })?;
        ensure!(
            !selected.is_empty(),
            "build has no reusable Airlock application recipes"
        );
        Ok(Recipes { metadata, selected })
    }

    /// Read actual NAR sizes from Nix, accepting its supported array/map response forms.
    pub fn metadata(&self, paths: &BTreeSet<StorePath>) -> Result<BTreeMap<StorePath, u64>> {
        self.measure(&paths.iter().collect::<Vec<_>>())
    }

    /// Both callers supply unique, sorted paths. An exact batch match rules out
    /// substitutions, omissions and extras without collecting another set of keys.
    fn measure(&self, ordered: &[&StorePath]) -> Result<BTreeMap<StorePath, u64>> {
        let mut result = BTreeMap::new();
        batches(ordered, PATH_BATCH, |chunk| {
            let mut args = vec![
                "--extra-experimental-features",
                "nix-command",
                "path-info",
                "--json",
            ];
            args.extend(chunk.iter().map(|path| path.as_str()));
            let raw: crate::path_info::PathInfo<crate::path_info::NarSize> =
                crate::state::parse_json(&self.run(self.nix, &args)?, Path::new("nix path-info"))?;
            let batch = raw.into_paths()?;
            ensure!(
                batch.keys().eq(chunk.iter().copied()),
                "Nix metadata differs from requested paths"
            );
            result.extend(
                batch
                    .into_iter()
                    .map(|(path, value)| (path, value.nar_size)),
            );
            Ok(())
        })?;
        Ok(result)
    }

    /// Inventory registered objects of the completed build and its selected application recipes.
    pub fn inventory(&self, derivation: &StorePath, result: &StorePath) -> Result<Inventory> {
        let recipes = self.recipes(derivation, result)?;
        let outputs = self.query(&recipes.selected, &["--requisites", "--include-outputs"])?;
        let union: Vec<_> = recipes.metadata.union(&outputs).collect();
        ensure!(
            union.len() <= MAX_PATHS,
            "build closure exceeds object limit"
        );

        // Both transfers must use the same observation of each shared object's size.
        let paths = self.measure(&union)?;
        let metadata = recipes
            .metadata
            .into_iter()
            .map(|path| {
                let size = *paths.get(&path).context("missing derivation metadata")?;
                Ok((path, size))
            })
            .collect::<Result<_>>()?;
        Ok(Inventory { paths, metadata })
    }

    /// Freeze one measured inventory and its exact Nix registration for a completed build.
    /// The caller still validates the request before transfer. The review ID is a claim
    /// that dom0 must authenticate independently.
    pub fn publication_request(
        &self,
        header: &Header,
        review: &ReviewId,
        result: &StorePath,
    ) -> Result<(Request, String)> {
        let derivation = self.deriver(result)?;
        let inventory = self.inventory(&derivation, result)?;
        let registration = self
            .registration(&inventory.paths)
            .context("Nix registration failed")?;
        let request = Request {
            schema: SCHEMA.into(),
            review_authorization: review.clone(),
            revision: header.revision.clone(),
            lock_hash: header.lock_hash.clone(),
            target: header.target.clone(),
            result: result.clone(),
            derivation,
            paths: inventory.paths,
            metadata: inventory.metadata,
            registration_sha256: registration_hash(&registration)?,
        };
        Ok((request, registration))
    }

    /// Verify the first transfer without requiring compiled objects in dom0's own Nix store.
    /// Allowed package identities come from the original recipes, including target/feature variants.
    pub fn prepare(&self, request: &Request) -> Result<()> {
        request.validate()?;
        let recipes = self.recipes(&request.derivation, &request.result)?;
        ensure!(
            self.metadata(&recipes.metadata)? == request.metadata,
            "imported build recipe metadata differs"
        );
        let inputs = self.query(&recipes.selected, &["--requisites"])?;
        let derivations: Vec<_> = inputs
            .iter()
            .filter(|path| path.as_str().ends_with(".drv"))
            .cloned()
            .collect();
        let mut allowed = recipes.metadata;
        // Nix resolves fixed-output identities even when derivation JSON omits their paths.
        // This queries declarations; it neither builds nor imports compiled outputs in dom0.
        allowed.extend(self.query(&derivations, &["--outputs"])?);
        allowed.extend(inputs);
        ensure!(
            request.paths.keys().all(|path| allowed.contains(path)),
            "publication includes unrelated build objects"
        );
        Ok(())
    }

    /// Preserve Nix's own dump/load representation rather than inventing a registration encoder.
    pub fn registration(&self, paths: &BTreeMap<StorePath, u64>) -> Result<String> {
        let ordered: Vec<_> = paths.keys().collect();
        let mut registration = String::new();
        batches(&ordered, PATH_BATCH, |chunk| {
            let mut args = vec!["--dump-db"];
            args.extend(chunk.iter().map(|path| path.as_str()));
            registration.push_str(std::str::from_utf8(&self.run(self.nix_store, &args)?)?);
            ensure!(
                registration.len() <= 64 * 1024 * 1024,
                "build registration exceeds limit"
            );
            Ok(())
        })?;
        Ok(registration)
    }
}

/// Recipe observations, not authority to publish their declared outputs.
struct Recipes {
    // Complete registered derivation/source closure returned by Nix.
    metadata: BTreeSet<StorePath>,
    // Actual marked application recipes inside that closure.
    selected: Vec<StorePath>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::job::submission::{Action, RequestSchema};

    #[test]
    fn oversized_batches_preserve_order_and_other_errors_stop_immediately() -> Result<()> {
        let paths = [1, 2, 3, 4, 5, 6, 7];
        let mut captured = Vec::new();
        batches(&paths, 5, |chunk| {
            if chunk.len() > 2 {
                return Err(crate::runtime::Error::CaptureLimit.into());
            }
            captured.extend_from_slice(chunk);
            Ok(())
        })?;
        assert_eq!(captured, paths);
        let mut calls = 0;
        let failed = batches(&paths, 5, |_| {
            calls += 1;
            anyhow::bail!("query failed")
        });
        assert!(failed.is_err());
        assert_eq!(calls, 1);
        assert!(
            batches(&paths[..1], 5, |_| Err(
                crate::runtime::Error::CaptureLimit.into()
            ))
            .is_err()
        );
        Ok(())
    }

    /// Exercise the sender and independent receiver against an existing completed application.
    #[test]
    #[ignore = "requires an explicitly selected Nix store and AIRLOCK_TEST_BUILD_RESULT"]
    fn completed_build_inventory_matches_independent_recipe_queries() -> Result<()> {
        let result = std::env::var("AIRLOCK_TEST_BUILD_RESULT")?.parse()?;
        let tools = Tools {
            nix: "nix",
            nix_store: "nix-store",
        };
        let header = Header {
            action: Action::MachineBuild,
            schema: RequestSchema::V1,
            target: None,
            revision: "a".repeat(40).parse()?,
            lock_hash: "b".repeat(64).parse()?,
            archive_bytes: 1,
        };
        let (mut request, registration) =
            tools.publication_request(&header, &"c".repeat(64).parse()?, &result)?;
        request.validate()?;
        request.check_registration(&registration)?;
        tools.prepare(&request)?;

        // A self-consistent size substitution must fail the independent store query.
        let path = &request.derivation;
        *request.paths.get_mut(path).unwrap() += 1;
        *request.metadata.get_mut(path).unwrap() += 1;
        request.validate()?;
        assert!(
            tools
                .prepare(&request)
                .unwrap_err()
                .to_string()
                .contains("recipe metadata differs")
        );
        Ok(())
    }
}
