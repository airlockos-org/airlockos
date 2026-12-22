//! Resolve only the declared configuration outputs and retain relative sources beyond checkout cleanup.

use super::io::{self, Operation};
use airlock_machine_core::model::StoreMode;
use airlock_nix_core::{
    admission::CheckStatus,
    configuration::{
        DomainMaterializations, MaterializedDomain, ResolvedConfiguration, SourceBuildSchema,
        SourceLocation, SourceUpdate, ValidatedConfiguration,
        system::{Dom0, Profile, SourceDescriptor, activation_path, direct_path},
        topology::TopologySources,
    },
    identity::GitRevision,
};
use anyhow::{Context, Result, bail, ensure};
use clap::Args;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};

/// Source resolution inputs supplied by the existing validated-candidate pipeline.
#[derive(Args)]
pub(crate) struct Request {
    /// Evaluated topology whose declared references may be built.
    #[arg(long)]
    pub(super) topology: PathBuf,
    /// Evaluated host contract containing declared host source references.
    #[arg(long)]
    pub(super) system: PathBuf,
    /// Exact checked-out or prepared candidate source directory.
    #[arg(long)]
    pub(super) worktree: PathBuf,
    /// Validated source revision used to retain direct source artifacts.
    #[arg(long)]
    pub(super) commit: GitRevision,
}

/// Keep logical Nix identities distinct from paths inside the explicitly selected private store.
pub(super) fn physical(source: &Path) -> PathBuf {
    let root = std::env::var_os("AIRLOCK_NIX_ROOT").map(PathBuf::from);
    if std::env::var("AIRLOCK_USE_HOST_NIX_STORE").as_deref() != Ok("1")
        && source.starts_with("/nix/store")
        && let Some(root) = root
        && root != Path::new("/")
        && !root.as_os_str().is_empty()
    {
        return root.join(source.strip_prefix("/").unwrap());
    }
    source.to_owned()
}

/// Replace only unsafe filename characters in informational artifact names.
pub(super) fn safe(value: &str) -> String {
    value
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || "_.-".contains(ch) {
                ch
            } else {
                '_'
            }
        })
        .collect()
}

/// Source-specific settings read once before the artifact is checked.
enum Requirements {
    /// General artifact checks depend only on the component kind.
    Component,
    /// A direct host profile may supply its own activation command.
    Profile(Profile),
}

impl Requirements {
    fn read(kind: &str, descriptor: &Value) -> Result<Self> {
        match kind {
            "store" => {
                #[derive(Deserialize)]
                struct StoreContract {
                    /// Sharing protocol, defaulting to the shared closure when omitted.
                    mode: Option<StoreMode>,
                }

                let StoreContract { mode } = StoreContract::deserialize(descriptor)
                    .context("unsupported Nix-native domain store mode")?;
                match mode {
                    None | Some(StoreMode::SharedClosure) => Ok(Self::Component),
                }
            }
            "dom0.profile" => Ok(Self::Profile(Profile::deserialize(descriptor)?)),
            _ => Ok(Self::Component),
        }
    }
}

/// Validate the kind-specific files required by existing setup and activation adapters.
fn validate(kind: &str, source: &Path, requirements: &Requirements) -> Result<()> {
    ensure!(
        source.exists(),
        "source is missing: {source}",
        source = source.display()
    );
    let executable = |name: &str| {
        source
            .join(name)
            .metadata()
            .is_ok_and(|metadata| metadata.is_file() && metadata.permissions().mode() & 0o111 != 0)
    };
    match kind {
        "template" => ensure!(
            source.is_dir()
                && source.join("root.img").is_file()
                && source.join("template.conf").is_file(),
            "built template source is missing root.img or template.conf"
        ),
        "system" => ensure!(
            source.is_dir() && source.join("init").exists(),
            "Nix-native domain system source is missing init"
        ),
        "kernel" => ensure!(
            source.is_dir() && source.join("vmlinuz").is_file(),
            "Nix-native domain kernel source is missing vmlinuz"
        ),
        "initrd" | "modules" => {}
        "root" => ensure!(
            source.is_file() || (source.is_dir() && source.join("root.img").is_file()),
            "Nix-native domain root image directory is missing root.img"
        ),
        "store" => {
            ensure!(
                source.is_dir()
                    && source.join("store-paths").is_file()
                    && source.join("manifest.json").is_file(),
                "Nix-native domain shared closure source is missing store-paths or manifest.json"
            );
        }
        "dom0.profile" => {
            let Requirements::Profile(declaration) = requirements else {
                bail!("activation command requirements are missing");
            };
            let activation = activation_path(source, declaration.activation_command.as_deref())?;
            ensure!(
                source.is_dir()
                    && activation
                        .metadata()
                        .is_ok_and(|metadata| metadata.is_file()
                            && metadata.permissions().mode() & 0o111 != 0),
                "direct dom0 profile activation command is missing or not executable"
            );
        }
        "dom0.nixos.system" => ensure!(
            source.is_dir() && executable("bin/switch-to-configuration"),
            "dom0 NixOS system source is missing bin/switch-to-configuration"
        ),
        "dom0.nixos.kernel" | "dom0.nixos.xen" | "dom0.nixos.bootloader" | "dom0.nixos.qubes" => {}
        _ => bail!("unsupported source component: {kind}"),
    }
    Ok(())
}

/// Resolve one selected source; failed builds leave explicit evidence before propagating failure.
struct Resolver<'a> {
    // Incrementally published evidence for this invocation, one report per source family.
    reports: [BuildReport; 3],
    /// Shared command evidence for source-resolution helpers.
    operation: &'a mut Operation,
    /// Selected candidate checkout or generated prepared tree.
    worktree: &'a Path,
    /// Retention namespace fixed to the validated source revision.
    retained: PathBuf,
}

#[derive(Deserialize, Serialize)]
pub(super) struct BuildReport {
    /// Schema corresponding to the template, Linux domain or host artifact report.
    schema: SourceBuildSchema,
    /// Completed and failed builds in the order the resolver attempted them.
    builds: Vec<BuildObservation>,
}

#[derive(Deserialize, Serialize)]
struct BuildObservation {
    /// Nix attribute selected from the typed source declaration.
    attr: String,
    /// Optional child path within the build output, with empty meaning the output itself.
    subpath: String,
    /// Result of building and inspecting the requested source.
    status: CheckStatus,
    /// Store path printed by Nix, or an empty string when the build had no output.
    output_path: String,
    /// Requested source within the reported build output.
    source_path: PathBuf,
    /// Durable command output path for this build attempt.
    log: PathBuf,
    /// Template name for the template report.
    #[serde(skip_serializing_if = "Option::is_none")]
    template: Option<String>,
    /// Qubes domain name for the Linux domain report.
    #[serde(skip_serializing_if = "Option::is_none")]
    domain: Option<String>,
    /// Artifact name for the domain or host report.
    #[serde(skip_serializing_if = "Option::is_none")]
    component: Option<String>,
}

mod flake;
mod retention;

/// The location determines the family, owner, validation and retention name together.
struct Source<'a> {
    // Original coordinate in the checked configuration.
    location: SourceLocation,
    // Component-specific checks fixed before launching a builder.
    requirements: Requirements,
    // Only one acquisition path can supply an update.
    input: Input<'a>,
}

enum Input<'a> {
    Flake {
        // Validated output selector in the checked flake.
        attr: &'a str,
        // Optional descendant of the single resulting output.
        subpath: &'a str,
    },
    Checkout(
        // Canonical input confined to this checkout.
        PathBuf,
    ),
    Absolute(
        // Logical path outside the temporary checkout.
        PathBuf,
    ),
}

impl<'a> Source<'a> {
    fn component(location: &SourceLocation) -> &'static str {
        match location {
            SourceLocation::Template(_) => "template",
            SourceLocation::Linux { component, .. } | SourceLocation::Host(component) => component,
        }
    }

    fn identity(&self) -> (&'static str, &str, SourceBuildSchema) {
        let (owner, schema) = match &self.location {
            SourceLocation::Template(name) => (name.as_str(), SourceBuildSchema::Template),
            SourceLocation::Linux { domain, .. } => {
                (domain.as_str(), SourceBuildSchema::LinuxDomain)
            }
            SourceLocation::Host(_) => ("dom0", SourceBuildSchema::System),
        };
        (Self::component(&self.location), owner, schema)
    }

    fn plan(
        location: SourceLocation,
        declared: &'a SourceDescriptor,
        document: &Value,
        worktree: &Path,
    ) -> Result<Option<Self>> {
        let direct = declared.direct()?;
        let input = if let Some(reference) = &declared.source_ref {
            let (attr, subpath) = reference.selection()?;
            Input::Flake { attr, subpath }
        } else if let Some(path) = direct {
            // Direct templates are preserved by the configuration binding contract.
            if matches!(location, SourceLocation::Template(_)) {
                return Ok(None);
            }
            let source = direct_path(worktree, path)?;
            if Path::new(path).is_absolute() {
                Input::Absolute(source)
            } else {
                Input::Checkout(
                    retention::checkout_source(&physical(worktree), &physical(&source))
                        .with_context(|| format!("direct source is missing or invalid: {path}"))?,
                )
            }
        } else {
            return Ok(None);
        };
        let descriptor = location
            .descriptor(document)
            .context("missing declared source")?;
        let requirements = Requirements::read(Self::component(&location), descriptor)?;
        Ok(Some(Self {
            location,
            requirements,
            input,
        }))
    }

    fn check(&self, path: &Path) -> Result<()> {
        validate(Self::component(&self.location), path, &self.requirements)
    }

    fn materialize(self, resolver: &mut Resolver<'_>) -> Result<SourceUpdate> {
        let source = match &self.input {
            Input::Flake { attr, subpath } => resolver.build(&self, attr, subpath)?,
            Input::Checkout(path) => resolver.retain(&self, path)?,
            Input::Absolute(path) => {
                self.check(&physical(path))?;
                path.clone()
            }
        };
        Ok(SourceUpdate {
            location: self.location,
            source,
        })
    }
}

/// Resolve template, native VM and host descriptors while preserving their independent contracts.
pub(super) fn execute(request: Request) -> Result<()> {
    #[derive(Deserialize)]
    struct HostSources {
        /// Host declaration is optional for the administrative resolution command.
        dom0: Option<Dom0>,
    }

    let mut topology: Value = crate::state::configuration(&request.topology)?;
    let mut system: Value = crate::state::configuration(&request.system)?;
    let sources = TopologySources::deserialize(&topology)?;
    let host = HostSources::deserialize(&system)?;
    let mut operation = Operation::new("config-resolve")?;
    let updates = resolve(
        &mut operation,
        &request.worktree,
        &request.commit,
        &topology,
        &system,
        &sources,
        host.dom0.as_ref(),
    )?;
    SourceUpdate::apply_all(&updates, &mut topology, &mut system)?;
    io::save(&operation.file("config-apply-topology.json"), &topology)?;
    io::save(&operation.file("config-apply-system.json"), &system)?;
    finish_resolution(&operation, &topology, sources.linux_domains())?;
    Ok(())
}

/// Resolve immutable checked documents directly, without reopening their diagnostic JSON files.
pub(super) fn validated(
    candidate: ValidatedConfiguration,
    worktree: &Path,
) -> Result<ResolvedConfiguration> {
    let operation = &mut Operation::new("config-resolve")?;
    let updates = resolve(
        operation,
        worktree,
        &candidate.identity().source.commit,
        candidate.topology(),
        candidate.system(),
        candidate.topology_sources(),
        Some(candidate.host_declaration()),
    )?;
    let operation = Operation::new("config-resolution-binding")?;
    crate::store::replace_record(
        &operation.file("config-apply-topology-validated.json"),
        candidate.topology_bytes(),
        0o600,
    )?;
    crate::store::replace_record(
        &operation.file("config-apply-system-validated.json"),
        candidate.system_bytes(),
        0o600,
    )?;
    let domains = candidate
        .topology_sources()
        .linux_domains()
        .map(str::to_owned)
        .collect::<Vec<_>>();
    let resolved = candidate.resolved(&updates)?;
    crate::store::replace_record(
        &operation.file("config-apply-topology.json"),
        resolved.topology_bytes(),
        0o600,
    )?;
    crate::store::replace_record(
        &operation.file("config-apply-system.json"),
        resolved.system_bytes(),
        0o600,
    )?;
    let topology = serde_json::from_slice(resolved.topology_bytes())?;
    finish_resolution(&operation, &topology, domains.iter().map(String::as_str))?;
    io::save(
        &operation.file("config-apply-resolution.json"),
        &serde_json::to_value(resolved.record())?,
    )?;
    Ok(resolved)
}

/// Run the existing source resolver; the administrative CLI retains its separate explicit unvalidated entry point.
fn resolve(
    operation: &mut Operation,
    worktree: &Path,
    commit: &GitRevision,
    topology: &Value,
    system: &Value,
    sources: &TopologySources,
    host: Option<&Dom0>,
) -> Result<Vec<SourceUpdate>> {
    io::save(
        &operation.file("config-apply-topology-validated.json"),
        topology,
    )?;
    io::save(
        &operation.file("config-apply-system-validated.json"),
        system,
    )?;
    let reports = [
        SourceBuildSchema::Template,
        SourceBuildSchema::LinuxDomain,
        SourceBuildSchema::System,
    ]
    .map(|schema| BuildReport {
        schema,
        builds: Vec::new(),
    });
    for report in &reports {
        let family = report.schema.family();
        io::save(
            &operation.file(&format!("config-apply-{family}-builds.json")),
            report,
        )?;
        fs::write(
            operation.file(&format!("config-apply-{family}-builds.log")),
            [],
        )?;
    }
    let state = io::path("AIRLOCK_SYSTEM_STATE_DIR", "/var/lib/airlock/system");
    let mut resolver = Resolver {
        reports,
        operation,
        worktree,
        retained: state.join("sources").join(commit.as_str()),
    };
    let mut plan = Vec::new();
    let guests = sources
        .source_locations()
        .map(|(location, source)| (location, source, topology));
    let hosts = host
        .into_iter()
        .flat_map(Dom0::sources)
        .map(|(key, source)| (SourceLocation::Host(key), source, system));
    for (location, declared, document) in guests.chain(hosts) {
        if let Some(item) = Source::plan(location, declared, document, worktree)? {
            plan.push(item);
        }
    }
    plan.into_iter()
        .map(|source| source.materialize(&mut resolver))
        .collect()
}

fn finish_resolution<'a>(
    operation: &Operation,
    topology: &Value,
    domains: impl Iterator<Item = &'a str>,
) -> Result<()> {
    let domains = domains
        .map(|name| -> Result<_> {
            Ok(MaterializedDomain::from_domain(
                name.parse()?,
                &topology["domains"][name],
            )?)
        })
        .collect::<Result<Vec<_>>>()?;
    io::save(
        &operation.file("config-apply-nix-domain-materializations.json"),
        &DomainMaterializations {
            schema: Some("airlock.nix-domain-materializations.v1".into()),
            domains,
        },
    )?;
    super::references::validate(
        &operation.file("config-apply-topology.json"),
        &operation.file("config-apply-domain-references.json"),
    )?;
    Ok(())
}
