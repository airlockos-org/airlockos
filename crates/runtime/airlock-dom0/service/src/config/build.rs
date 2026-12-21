//! Resolve only the declared configuration outputs and retain relative sources beyond checkout cleanup.

use super::io::Tool;
use super::io::{self, Operation};
use crate::process::Files;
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

impl Resolver<'_> {
    /// Resolve a build reference or retain a direct source, updating only that descriptor.
    fn resolve(
        &mut self,
        descriptor: &Value,
        declared: &SourceDescriptor,
        kind: &str,
        owner: &str,
        schema: SourceBuildSchema,
    ) -> Result<Option<PathBuf>> {
        let direct = declared.direct()?;
        let reference = declared.source_ref.as_ref();
        if reference.is_none() && (direct.is_none() || schema == SourceBuildSchema::Template) {
            return Ok(None);
        }
        let requirements = Requirements::read(kind, descriptor)?;
        let family = schema.family();
        let retained_name = if schema == SourceBuildSchema::LinuxDomain {
            format!("nix-domain-{owner}-{kind}")
        } else {
            kind.into()
        };
        let source = if let Some(reference) = reference {
            let (attr, subpath) = reference.selection()?;
            let label = match schema {
                SourceBuildSchema::Template => owner.to_owned(),
                SourceBuildSchema::LinuxDomain => format!("{owner}-{kind}"),
                SourceBuildSchema::System => kind.to_owned(),
            };
            let stem = format!("config-apply-{family}-build-{label}", label = safe(&label));
            let log = self.operation.file(&format!("{stem}.log"));
            let output = self.operation.file(&format!("{stem}.stdout"));
            let mut args = [
                "--extra-experimental-features",
                "nix-command",
                "--extra-experimental-features",
                "flakes",
                "build",
                "--impure",
                "--no-write-lock-file",
                "--no-link",
                "--print-out-paths",
                "--show-trace",
            ]
            .map(Into::into)
            .to_vec();
            match io::setting("AIRLOCK_CONFIG_APPLY_NIX_OFFLINE", "1").as_str() {
                "1" | "true" | "yes" => args.push("--offline".into()),
                "0" | "false" | "no" => {}
                _ => bail!("unsupported AIRLOCK_CONFIG_APPLY_NIX_OFFLINE value"),
            }
            args.push(format!("path:{worktree}#{attr}", worktree = self.worktree.display()).into());
            let result = self.operation.transfer(
                Tool::Nix,
                &args,
                Files {
                    input: None,
                    output: &output,
                    errors: &log,
                    limit: 16 * 1024 * 1024,
                },
                &[],
            );
            let output_path = fs::read_to_string(&output)
                .unwrap_or_default()
                .lines()
                .rfind(|line| !line.trim().is_empty())
                .unwrap_or("")
                .to_owned();
            let source = if subpath.is_empty() {
                PathBuf::from(&output_path)
            } else {
                PathBuf::from(&output_path).join(subpath)
            };
            let result = result.and_then(|()| {
                ensure!(
                    !output_path.is_empty(),
                    "build did not print an output path for {kind}"
                );
                validate(kind, &physical(&source), &requirements)
            });
            let record = BuildObservation {
                attr: attr.into(),
                subpath: subpath.into(),
                status: if result.is_ok() {
                    CheckStatus::Passed
                } else {
                    CheckStatus::Failed
                },
                output_path: output_path.clone(),
                source_path: source.clone(),
                log: log.clone(),
                template: (schema == SourceBuildSchema::Template).then(|| owner.into()),
                domain: (schema == SourceBuildSchema::LinuxDomain).then(|| owner.into()),
                component: (schema != SourceBuildSchema::Template).then(|| kind.into()),
            };
            let receipt = self
                .operation
                .file(&format!("config-apply-{family}-builds.json"));
            let builds = self
                .reports
                .iter_mut()
                .find(|report| report.schema == schema)
                .context("unknown source build family")?;
            builds.builds.push(record);
            io::save(&receipt, builds)?;
            let mut combined = fs::OpenOptions::new().append(true).open(
                self.operation
                    .file(&format!("config-apply-{family}-builds.log")),
            )?;
            use std::io::Write;
            combined.write_all(&fs::read(&log)?)?;
            combined.write_all(output_path.as_bytes())?;
            result?;
            source
        } else {
            let declared = direct.context("missing direct source")?;
            let source = direct_path(self.worktree, declared)?;
            let source_path = physical(&source);
            ensure!(
                source_path.exists(),
                "direct source is missing for {owner}.{kind}: {declared}"
            );
            let resolved = if Path::new(declared).is_absolute() {
                source
            } else {
                let retained = self.retained.join(safe(&retained_name));
                crate::store::mkdir_all(&self.retained)?;
                let metadata = source_path.symlink_metadata()?;
                if metadata.is_file() {
                    validate(kind, &source_path, &requirements)?;
                    crate::store::copy_record(&source_path, &retained)?;
                } else if metadata.is_symlink() {
                    airlock_fs::replace_symlink(
                        &retained,
                        &fs::read_link(&source_path)?,
                        airlock_fs::ParentSymlinks::Follow,
                    )?;
                } else {
                    ensure!(metadata.is_dir(), "unsupported direct source type");
                    let staging = tempfile::tempdir_in(&self.retained)?;
                    let tree = staging.path().join("tree");
                    self.operation.text(
                        Tool::Copy,
                        &[
                            "-a",
                            source_path.to_str().context("direct source path")?,
                            tree.to_str().context("retained source path")?,
                        ],
                    )?;
                    validate(kind, &tree, &requirements)?;
                    sync_source_tree(&tree)?;
                    if retained.try_exists()? {
                        use rustix::fs::{CWD, RenameFlags, renameat_with};
                        ensure!(
                            retained.symlink_metadata()?.is_dir(),
                            "retained source type changed"
                        );
                        renameat_with(CWD, &tree, CWD, &retained, RenameFlags::EXCHANGE)?;
                    } else {
                        fs::rename(&tree, &retained)?;
                    }
                    fs::File::open(&self.retained)
                        .and_then(|dir| dir.sync_all())
                        .and_then(|()| fs::File::open(staging.path())?.sync_all())
                        .context(
                            "retained source directory replaced but durability is unconfirmed",
                        )?;
                }
                retained
            };
            validate(kind, &physical(&resolved), &requirements)?;
            resolved
        };
        Ok(Some(source))
    }
}

/// Sync a private copy from the leaves up without following checkout links.
fn sync_source_tree(root: &Path) -> Result<()> {
    let mut directories = vec![root.to_owned()];
    let mut next = 0;
    while next < directories.len() {
        for entry in fs::read_dir(&directories[next])? {
            let entry = entry?;
            let kind = entry.file_type()?;
            if kind.is_dir() {
                directories.push(entry.path());
            } else if kind.is_file() {
                fs::File::open(entry.path())?.sync_all()?;
            } else {
                ensure!(kind.is_symlink(), "unsupported direct source entry");
            }
        }
        next += 1;
    }
    for directory in directories.into_iter().rev() {
        fs::File::open(directory)?.sync_all()?;
    }
    Ok(())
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
    let mut updates = Vec::new();
    for (location, declared) in sources.source_locations() {
        let (component, owner, schema) = match &location {
            SourceLocation::Template(name) => {
                ("template", name.as_str(), SourceBuildSchema::Template)
            }
            SourceLocation::Linux { domain, component } => {
                (*component, domain.as_str(), SourceBuildSchema::LinuxDomain)
            }
            SourceLocation::Host(_) => {
                unreachable!("topology sources describe guests and templates")
            }
        };
        let descriptor = location
            .descriptor(topology)
            .context("missing declared topology source")?;
        if let Some(source) = resolver.resolve(descriptor, declared, component, owner, schema)? {
            updates.push(SourceUpdate { location, source });
        }
    }
    for (component, declared) in host.into_iter().flat_map(Dom0::sources) {
        let location = SourceLocation::Host(component);
        let descriptor = location
            .descriptor(system)
            .context("missing declared host source")?;
        if let Some(source) = resolver.resolve(
            descriptor,
            declared,
            component,
            "dom0",
            SourceBuildSchema::System,
        )? {
            updates.push(SourceUpdate { location, source });
        }
    }
    Ok(updates)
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
