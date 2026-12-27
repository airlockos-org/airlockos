//! Run bounded Nix operations and validate the identities of the resulting store objects.
use super::{Recipe, Root, Scope, link};
use airlock_machine_planning::component_build::completed;
use airlock_nix_core::{identity::LockHash, runtime::process, store_path::StorePath};
use anyhow::{Context, Result, ensure};
use rusix::interop::raw::NixValue;
use serde::{Deserialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    process::Command,
    time::Duration,
};

const EVALUATION_LIMIT: Duration = Duration::from_secs(900);
const BUILD_LIMIT: Duration = Duration::from_secs(14400);
const QUERY_LIMIT: Duration = Duration::from_secs(120);

/// One Nix CLI build reply. Timing and other upstream diagnostic fields are irrelevant.
#[derive(Deserialize)]
struct Realization {
    /// Recipe actually selected by Nix.
    #[serde(rename = "drvPath")]
    derivation: StorePath,
    /// Immutable path of each requested output.
    outputs: BTreeMap<String, StorePath>,
}

/// A fixed evaluator/store selection for this operation. Nix owns store registration,
/// derivation semantics and the build budget configured for the private worker.
pub(super) struct Nix<'a> {
    /// Absolute executable or installed private-store wrapper.
    pub(super) program: &'a Path,
    /// Physical store root used when the evaluator opens a flake source.
    pub(super) store: &'a Path,
    /// Digest of the effective evaluator configuration; raw settings can contain secrets.
    pub(super) configuration: LockHash,
    /// Reviewed input names and immutable references from disposable preflight.
    pinned: Vec<(String, String)>,
}

/// Use the same executable and feature set for preparation and evaluation.
pub(super) fn command(program: &Path) -> Command {
    let mut command = Command::new(program);
    command.args(["--extra-experimental-features", "nix-command flakes"]);
    command
}

/// Decode one bounded Nix reply using the existing duplicate-key-free reader.
fn reply<T: DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    Ok(airlock_nix_core::state::parse_json(
        bytes,
        Path::new("Nix response"),
    )?)
}

/// Bound each child independently; no VM module graph stays resident between stages.
fn run(command: &mut Command, limit: Duration, label: &str) -> Result<Vec<u8>> {
    Ok(process::run_forwarded(command, None, Some(limit))?.checked(label)?)
}

impl<'a> Nix<'a> {
    /// Bind reuse to the full effective configuration without persisting tokens or settings.
    pub(super) fn open(program: &'a Path, store: &'a Path) -> Result<Self> {
        ensure!(
            program.is_absolute() && store.is_absolute(),
            "component evaluator and store must be absolute"
        );
        let config = process::run(
            command(program).args(["config", "show", "--json"]),
            None,
            Some(QUERY_LIMIT),
        )?;
        ensure!(
            config.status.success(),
            "cannot identify effective Nix configuration"
        );
        let pinned: Vec<(String, String)> = match std::env::var("AIRLOCK_COMPONENT_PINNED_INPUTS") {
            Ok(value) => serde_json::from_str(&value)?,
            Err(std::env::VarError::NotPresent) => Vec::new(),
            Err(error) => return Err(error.into()),
        };
        let mut digest = Sha256::new();
        digest.update(config.stdout);
        digest.update(serde_json::to_vec(&pinned)?);
        let configuration = format!("{:x}", digest.finalize()).parse()?;
        Ok(Self {
            program,
            store,
            configuration,
            pinned,
        })
    }

    /// A prefixed private store has logical identities and separate filesystem paths.
    pub(super) fn physical(&self, path: &StorePath) -> PathBuf {
        self.store.join(path.as_str().trim_start_matches('/'))
    }

    /// Only the installed worker provides reviewed, immutable input overrides.
    pub(super) fn has_pinned_inputs(&self) -> bool {
        !self.pinned.is_empty()
    }

    /// Check all runtime roots in one local transaction. Never substitute an
    /// absent cache object from an external cache on behalf of a hint.
    pub(super) fn check_runtime<'b>(
        &self,
        seed: &'b StorePath,
        release: &'b StorePath,
        guests: impl Iterator<Item = &'b StorePath>,
    ) -> Result<()> {
        let paths = [seed, release]
            .into_iter()
            .chain(guests)
            .collect::<Vec<_>>();
        ensure!(
            paths
                .iter()
                .all(|p| !p.as_str().ends_with(".drv") && self.physical(p).exists()),
            "missing evaluation output"
        );
        let result = process::run(
            command(self.program)
                .args(["path-info", "--offline"])
                .args(paths.iter().map(|p| p.as_str())),
            None,
            Some(QUERY_LIMIT),
        )?;
        ensure!(result.status.success(), "unregistered evaluation output");
        Ok(())
    }

    /// Query the existing store before treating a recipe as replayable.
    pub(super) fn registered(&self, path: &StorePath) -> Result<bool> {
        if !path.as_str().ends_with(".drv") || !self.physical(path).is_file() {
            return Ok(false);
        }
        Ok(process::run(
            command(self.program).args(["path-info", "--json", path.as_str()]),
            None,
            Some(QUERY_LIMIT),
        )?
        .status
        .success())
    }

    /// Evaluate named selections from one pure flake output under a single captured lock.
    pub(super) fn evaluate(
        &self,
        root: &Root,
        attribute: &str,
        selectors: &BTreeMap<String, NixValue>,
    ) -> Result<BTreeMap<String, Recipe>> {
        let apply = selection(selectors)?;
        let source = format!(
            "path:{path}#{attribute}",
            path = self.physical(&root.source).display()
        );
        let mut eval = command(self.program);
        eval.arg("eval");
        // Projected native roots have a separate reduced lock. Only the full
        // machine snapshot uses the original preflight's complete input set.
        if matches!(root.scope, Scope::FullSnapshot) {
            for (name, reference) in &self.pinned {
                eval.args(["--override-input", name, reference]);
            }
        }
        let result = reply(&run(
            eval.args([
                "--json",
                "--no-update-lock-file",
                "--no-write-lock-file",
                "--option",
                "pure-eval",
                "true",
                "--apply",
                &apply,
                &source,
            ]),
            EVALUATION_LIMIT,
            "evaluate component recipe",
        )?)?;
        validate(selectors, &result)?;
        Ok(result)
    }

    /// Root the recipe object itself, then realize exactly its `out` and root that output.
    /// This also handles a collected output without evaluating the source again.
    pub(super) fn realize(&self, recipe: &Recipe, directory: &Path, slot: usize) -> Result<()> {
        let expression =
            expression(NixValue::builtin("storePath").call(recipe.derivation.as_str()))?;
        let rooted = run(
            command(self.program)
                .args([
                    "build",
                    "--impure",
                    "--expr",
                    &expression,
                    "--print-out-paths",
                    "--out-link",
                ])
                .arg(link(directory, slot, "drv")),
            QUERY_LIMIT,
            "retain component recipe",
        )?;
        ensure!(
            std::str::from_utf8(&rooted)?.trim() == recipe.derivation.as_str(),
            "Nix rooted a different recipe"
        );

        let installable = format!("{derivation}^out", derivation = recipe.derivation);
        let response: Vec<Realization> = reply(&run(
            command(self.program)
                .args(["build", "--json", &installable, "--out-link"])
                .arg(link(directory, slot, "out")),
            BUILD_LIMIT,
            "realize component output",
        )?)?;
        self.check_realization(recipe, &response)
    }

    // A successful command is only evidence for the exact recipe and single output requested.
    fn check_realization(&self, recipe: &Recipe, response: &[Realization]) -> Result<()> {
        let [result] = response else {
            anyhow::bail!("expected exactly one realized component")
        };
        let actual = result
            .outputs
            .get("out")
            .context("realization is missing its out output")?;
        ensure!(
            result.outputs.len() == 1
                && completed(
                    recipe.derivation.as_str(),
                    recipe.output.as_str(),
                    result.derivation.as_str(),
                    actual.as_str(),
                )
                && self.physical(actual).try_exists()?,
            "realized component differs from evaluated recipe"
        );
        Ok(())
    }
}

fn selection(selectors: &BTreeMap<String, NixValue>) -> Result<String> {
    expression(NixValue::function(|entry| {
        NixValue::record(
            selectors
                .iter()
                .map(|(key, select)| (key.clone(), select.clone().call(entry.clone()))),
        )
    }))
}

/// Reject the entire response before rooting any of its recipes.
fn validate(
    selectors: &BTreeMap<String, NixValue>,
    recipes: &BTreeMap<String, Recipe>,
) -> Result<()> {
    ensure!(
        recipes.keys().eq(selectors.keys()),
        "evaluated component names differ from request"
    );
    for recipe in recipes.values() {
        ensure!(
            recipe.derivation.as_str().ends_with(".drv"),
            "Nix did not return a component derivation"
        );
    }
    Ok(())
}

/// Render trusted authoring code with request values embedded only as serialized data.
pub(super) fn expression(value: NixValue) -> Result<String> {
    Ok(rusix::compile_value(value)
        .map_err(|error| anyhow::Error::msg(error.render(Path::new("."))))?
        .source)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Exercise the generated selectors with Nix, independent of the machine store.
    #[test]
    #[ignore = "requires an explicit Nix evaluator run"]
    fn grouped_selectors_bind_each_guest_to_its_own_output() -> Result<()> {
        use super::super::Stage;
        use rusix::nix_record;
        let mut selectors = BTreeMap::new();
        for guest in ["usr-work", "usr-home"] {
            let name = guest.parse()?;
            let request = Stage::Guest {
                profile: "qemu-lab",
                name: &name,
                native: None,
            };
            selectors.insert(request.target().0, request.selector()?);
        }
        let factory = expression(NixValue::function(|guest| {
            nix_record! {
                "drvPath": guest.clone().select("profile"),
                "outPath": guest.select("name"),
            }
        }))?;
        let output = run(
            command(Path::new("nix")).args([
                "eval",
                "--store",
                "dummy://",
                "--offline",
                "--json",
                "--expr",
                &factory,
                "--apply",
                &selection(&selectors)?,
            ]),
            QUERY_LIMIT,
            "check guest selections",
        )?;
        let results: serde_json::Value = reply(&output)?;
        for guest in ["usr-work", "usr-home"] {
            assert_eq!(
                results[format!("guest-{guest}")],
                serde_json::json!({"derivation":"qemu-lab","output":guest})
            );
        }
        Ok(())
    }

    #[test]
    fn batch_requires_the_exact_names_and_all_derivations() -> Result<()> {
        let selectors = BTreeMap::from([
            ("usr-work".into(), NixValue::function(|x| x)),
            ("usr-home".into(), NixValue::function(|x| x)),
        ]);
        let recipe = Recipe {
            derivation: "/nix/store/00000000000000000000000000000000-guest.drv".parse()?,
            output: "/nix/store/00000000000000000000000000000000-guest".parse()?,
        };
        let mut recipes = BTreeMap::from([("usr-home".to_owned(), recipe.clone())]);
        assert!(validate(&selectors, &recipes).is_err());
        recipes.insert("usr-work".into(), recipe.clone());
        validate(&selectors, &recipes)?;
        recipes.insert("sys-net".into(), recipe.clone());
        assert!(validate(&selectors, &recipes).is_err());
        recipes.remove("usr-home");
        assert!(validate(&selectors, &recipes).is_err());
        recipes.remove("sys-net");
        recipes.insert(
            "usr-home".into(),
            Recipe {
                derivation: recipe.output.clone(),
                ..recipe
            },
        );
        assert!(validate(&selectors, &recipes).is_err());
        Ok(())
    }

    /// A successful build reply alone cannot stand in for its selected output.
    #[test]
    fn completion_requires_one_matching_recipe_and_present_output() -> Result<()> {
        let store = tempfile::tempdir()?;
        let nix = Nix {
            program: Path::new("/unused"),
            store: store.path(),
            configuration: "a".repeat(64).parse()?,
            pinned: Vec::new(),
        };
        let recipe = Recipe {
            derivation: "/nix/store/00000000000000000000000000000000-guest.drv".parse()?,
            output: "/nix/store/00000000000000000000000000000000-guest".parse()?,
        };
        let response = || Realization {
            derivation: recipe.derivation.clone(),
            outputs: BTreeMap::from([("out".into(), recipe.output.clone())]),
        };
        assert!(nix.check_realization(&recipe, &[response()]).is_err());
        std::fs::create_dir_all(nix.physical(&recipe.output))?;
        nix.check_realization(&recipe, &[response()])?;
        assert!(
            nix.check_realization(&recipe, &[response(), response()])
                .is_err()
        );

        let mut wrong = response();
        wrong.derivation = "/nix/store/00000000000000000000000000000000-other.drv".parse()?;
        assert!(nix.check_realization(&recipe, &[wrong]).is_err());
        let mut extra = response();
        extra.outputs.insert("dev".into(), recipe.output.clone());
        assert!(nix.check_realization(&recipe, &[extra]).is_err());
        Ok(())
    }
}
