//! Write generated expressions into the staging tree. Publication belongs to preparation.
use crate::{flakes, generate, host, model, preparation, profiles, schemas};
use std::path::Path;

/// Writes the USB lab VM profile, its diagnostics variant and the regression fixture
/// with source metadata.
/// Extra VM contributions are composed in order and emitted as separate NixOS
/// modules before their enclosing machine factories. Existing artifact files
/// are overwritten; filesystem and compilation errors are returned to the caller.
pub fn export(directory: &Path) -> Result<(), Box<dyn std::error::Error>> {
    std::fs::create_dir_all(directory)?;

    for (name, machine) in [
        ("bootstrap", profiles::bootstrap::machine()?),
        ("complete", profiles::usb_lab::machine(false)?),
        ("firewall-diagnostics", profiles::usb_lab::machine(true)?),
    ] {
        export_snapshot(&machine, &directory.join(name))?;
    }

    Ok(())
}

/// Writes one validated machine's modules, source metadata and resolved connections.
/// Export into a dedicated directory; matching files are overwritten. No build or
/// deployment occurs. The snapshot must have host bindings for its machine entry point.
pub fn export_snapshot(
    machine: &model::MachineSnapshot,
    output: &Path,
) -> Result<(), Box<dyn std::error::Error>> {
    write_snapshot(machine, output, Export::Inspection)
}

/// Writes the Nix entry points consumed by the machine flake.
/// Diagnostic metadata remains available through `export_snapshot`; it is not needed
/// in the application source shipped to the controller's builder.
pub fn export_installation(
    machine: &model::MachineSnapshot,
    output: &Path,
) -> Result<(), Box<dyn std::error::Error>> {
    write_snapshot(machine, output, Export::Installation)
}

#[derive(Clone, Copy)]
enum Export {
    /// Include source maps and connection data for inspection.
    Inspection,
    /// Emit only the expressions needed during system construction.
    Installation,
}

impl Export {
    fn module(
        self,
        output: &Path,
        name: &str,
        module: &rusix::nixos::NixosModule,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let artifact = crate::compile_module(module)
            .map_err(|diagnostic| diagnostic.render(Path::new(".")))?;
        std::fs::write(output.join(format!("{name}.nix")), &artifact.module.source)?;
        if matches!(self, Self::Inspection) {
            write_metadata(&output.join(format!("{name}.json")), &artifact)?;
        }
        Ok(())
    }
}

/// Emits one snapshot, optionally retaining diagnostic maps and connection inspection data.
fn write_snapshot(
    machine: &model::MachineSnapshot,
    output: &Path,
    mode: Export,
) -> Result<(), Box<dyn std::error::Error>> {
    std::fs::create_dir_all(output)?;

    if let Some(host) = machine.host()
        && matches!(host.platform, model::HostPlatform::UsbLab)
    {
        mode.module(output, "hardware", &host::physical::hardware())?;
    }

    for vm in machine.vms() {
        if vm.modules.is_empty() {
            continue;
        }

        let mut combined = rusix::nixos::NixosModule::empty();
        for module in &vm.modules {
            combined = combined.module(module.clone());
        }

        mode.module(output, vm.name.as_str(), &combined)?;
    }

    let generated = generate(machine)?;
    std::fs::write(output.join("default.nix"), &generated.source)?;
    if matches!(mode, Export::Inspection) {
        #[derive(serde::Serialize)]
        struct Connections<'a> {
            /// Provider and consumer pairs authorized to capture display output.
            #[serde(rename = "screenCapture")]
            screen_capture: &'a [airlock_machine_core::services::CaptureConnection],
        }

        write_metadata(
            &output.join("connections.json"),
            &Connections {
                screen_capture: machine.capture_connections(),
            },
        )?;
        write_metadata(&output.join("default.json"), &generated)?;
    }

    Ok(())
}

/// Emit a prepared machine build tree from its physical and nested source declarations.
/// This writes generated Nix artifacts and performs no evaluation, build or deployment.
pub fn export_machine(
    physical: &model::MachineSnapshot,
    bootstrap: &model::MachineSnapshot,
    application_revision: &str,
    directory: &Path,
) -> Result<(), Box<dyn std::error::Error>> {
    export_installation(physical, &directory.join("generated/machine"))?;
    export_installation(bootstrap, &directory.join("generated/bootstrap"))?;
    let firewall_settings = physical
        .vms()
        .find(|vm| {
            vm.name.as_str() == "sys-firewall"
                && vm
                    .features
                    .get(model::FIREWALL_SETTINGS_SOURCE)
                    .is_some_and(|source| source == model::FIREWALL_SETTINGS_FILE)
        })
        .and_then(|vm| vm.features.get(airlock_firewall_parameters::FEATURE));
    let qemu = profiles::qemu_lab::with_firewall_settings(firewall_settings.map(String::as_str))?;
    export_installation(&qemu, &directory.join("generated/qemu-lab"))?;
    let flake = crate::compile(flakes::machine_configuration(application_revision))
        .map_err(|diagnostic| diagnostic.render(directory))?;
    std::fs::write(directory.join("flake.nix"), flake.source)?;
    std::fs::write(directory.join("generated/schemas.nix"), schemas()?.source)?;
    // Both profiles consume the same builders. Only their input catalogues differ.
    std::fs::write(
        directory.join("generated/component-builders.nix"),
        crate::vm_builders()?.source,
    )?;
    preparation::components::export(physical, directory, "usb-lab")?;
    preparation::components::export(&qemu, directory, "qemu-lab")?;

    Ok(())
}

/// Diagnostic source maps can exceed a gigabyte. Stream them into the staging directory
/// and surface the final buffered write error before returning a successful export.
fn write_metadata(
    path: &Path,
    value: &impl serde::Serialize,
) -> Result<(), Box<dyn std::error::Error>> {
    use std::io::{BufWriter, Write};

    let mut writer = BufWriter::new(std::fs::File::create(path)?);
    serde_json::to_writer_pretty(&mut writer, value)?;
    writer.flush()?;
    Ok(())
}
