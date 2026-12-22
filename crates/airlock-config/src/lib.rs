//! Author, validate and compile connected Airlock machines through Rusix.
//!
//! Declare VMs with [`model::Vm`], register their dependencies with [`model::Machine::add`]
//! and call [`model::Machine::finish`] to validate the graph and freeze permissions.
//! Changes to handles after that point apply only to later snapshots.
//!
//! [`generate`] produces deferred VM factories and host composition from the snapshot.
//! [`export_snapshot`] also writes diagnostic maps for inspection. Use [`export_installation`]
//! for the smaller set of expressions consumed by a system build.
//!
//! [`preparation::prepare_leased`] checks the checkout again after emission and protects the
//! published tree from cleanup. Building components is a separate operation. A prepared
//! tree or a successful build does not authorize deployment.

#![warn(missing_docs)]
#![forbid(unsafe_code)]

pub mod components;

pub mod inspection;

pub mod model;

pub mod preparation;

pub mod profiles;

pub mod review;

pub mod runtime;

mod assembly;

mod boot_units;

mod commands;

mod dev_terminal;

mod displays;

mod export;

mod firewall;

mod flakes;

mod hermit_build;

mod host;

mod image;

mod input;

mod inputs;

mod lowering;

mod network_routes;

mod nixos;

mod packages;

mod qrexec_routes;

mod release;

mod system_plan;

mod topology;

mod vm;

mod vm_build;

mod vm_modules;

pub use export::{export, export_installation, export_machine, export_snapshot};
use rusix::{IntoConfig, interop::PackageFunction};
use std::path::Path;

/// Keep build artifacts small while retaining Rusix diagnostics and exact source spans.
#[track_caller]
pub(crate) fn compile(config: impl IntoConfig) -> Result<rusix::Generated, Box<rusix::Diagnostic>> {
    rusix::compile_with_options(config, build_rendering())
}

/// Compile NixOS contributions with the same artifact layout as standalone expressions.
#[track_caller]
pub(crate) fn compile_module(
    module: &rusix::nixos::NixosModule,
) -> Result<rusix::nixos::NixosArtifact, Box<rusix::Diagnostic>> {
    rusix::nixos::compile_module_with_options(module, build_rendering())
}

/// Select compiler layout before rendering so diagnostic offsets match the emitted source.
fn build_rendering() -> rusix::RenderOptions {
    rusix::RenderOptions {
        layout: rusix::RenderLayout::Compact,
        ..Default::default()
    }
}

/// The generated Nix entry point, exposing VM factories and dom0 module composition.
#[derive(IntoConfig)]
struct CompiledMachine {
    /// Nix function accepting the caller's library, machine source and Qubes builder factory.
    builders: PackageFunction,
    /// Host composition for the selected platform, applied after VM descriptors are evaluated.
    host_modules: Option<PackageFunction>,
    /// Machine artifact and system constructors sharing one deferred build scope.
    assembly: Option<PackageFunction>,
}

/// Compiles a finalized snapshot into VM factories and dom0 composition.
/// The caller can reuse that exact snapshot for module export and review.
/// Compilation failures are returned as rendered Rusix diagnostics.
pub fn generate(machine: &model::MachineSnapshot) -> Result<rusix::Generated, String> {
    let host = machine.host().ok_or("snapshot has no host configuration")?;

    let (host_modules, assembly) = match host.platform {
        model::HostPlatform::Bootstrap => (Some(host::modules(host, machine)), None),
        model::HostPlatform::UsbLab => (None, Some(assembly::entry_points(machine)?)),
    };

    crate::compile(CompiledMachine {
        builders: lowering::builders(machine),
        host_modules,
        assembly,
    })
    .map_err(|diagnostic| diagnostic.render(Path::new(".")))
}

/// Compiles GNOME configuration for Nix machine compositions that supply their own VM builders.
/// The emitted module requires the machine source as its `airlockSupport` special argument.
/// Configuration and behavior are authored in `components::desktop`.
pub fn desktop_module() -> Result<rusix::nixos::NixosArtifact, String> {
    crate::compile_module(&components::desktop::module())
        .map_err(|diagnostic| diagnostic.render(Path::new(".")))
}

/// Compile the nested bootstrap machine with factories indexed by VM identity.
pub fn bootstrap_configuration() -> Result<rusix::Generated, Box<dyn std::error::Error>> {
    Ok(generate(&profiles::bootstrap::machine()?)?)
}

/// Compiles service-owned package constructors for standalone and machine Nix consumers.
pub fn gui_service_packages() -> Result<rusix::Generated, String> {
    crate::compile(airlock_sys_gui_service::authoring::packages())
        .map_err(|diagnostic| diagnostic.render(Path::new(".")))
}

/// Compiles native application recipes for standalone builds and machine components.
pub fn application_packages() -> Result<rusix::Generated, String> {
    crate::compile(packages::configuration())
        .map_err(|diagnostic| diagnostic.render(Path::new(".")))
}

/// Compile VM system, boot-filesystem and store-manifest constructors for Nix entry points.
pub fn vm_builders() -> Result<rusix::Generated, String> {
    crate::compile(rusix::Config::new().set_dynamic("builders", vm_build::constructors()))
        .map_err(|diagnostic| diagnostic.render(Path::new(".")))
}

/// Compile VM module entry points for machine integrations outside the typed authoring API.
pub fn machine_modules() -> Result<rusix::Generated, String> {
    crate::compile(vm::modules()).map_err(|diagnostic| diagnostic.render(Path::new(".")))
}

/// Compile graphical validation environments and descriptor materialization at the flake boundary.
pub fn display_builders() -> Result<rusix::Generated, String> {
    let configuration = rusix::Config::new()
        .set_dynamic("displays", displays::builders())
        .set_dynamic("release", release::constructor())
        .set_dynamic(
            "materialize",
            rusix::interop::raw::NixValue::function(|entry| {
                assembly::materialize(entry, &rusix::nix_record! {}, "")
            }),
        );

    crate::compile(configuration).map_err(|diagnostic| diagnostic.render(Path::new(".")))
}

/// Compile an application or development flake entry point.
/// Unknown kinds and Rusix compilation diagnostics are returned without writing files.
pub fn flake(kind: &str) -> Result<rusix::Generated, String> {
    crate::compile(flakes::configuration(kind)?)
        .map_err(|diagnostic| diagnostic.render(Path::new(".")))
}

/// Rusix authoring primitives used for additional machine and VM contributions.
pub use rusix;

/// Compile the topology and deployment-plan schema entry points for protocol integration checks.
pub fn schemas() -> Result<rusix::Generated, String> {
    crate::compile(
        rusix::Config::new()
            .set_dynamic("topology", topology::library())
            .set_dynamic("system", system_plan::library()),
    )
    .map_err(|diagnostic| diagnostic.render(Path::new(".")))
}
