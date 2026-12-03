//! Evaluate the production Hermit constructor with explicit, pinned development inputs.
//! This fixture emits build artifacts only and cannot authorize a physical deployment.

use super::*;

/// Resolve the archived Hermit input with the revision from the machine's lock.
pub(super) fn archived_input(machine: NixValue, source: NixValue) -> NixValue {
    let lock = NixValue::builtin("fromJSON")
        .call(NixValue::builtin("readFile").call(add(machine, "/flake.lock".into())));
    let nodes = lock.clone().select("nodes");
    let root = NixValue::builtin("getAttr")
        .call(lock.select("root"))
        .call(nodes.clone());
    let pinned = NixValue::builtin("getAttr")
        .call(root.select("inputs.hermit-xen"))
        .call(nodes);
    NixValue::builtin("getFlake")
        .call(NixValue::concat_text(["path:".into(), source.to_text()]))
        .merge_attrs(field(["rev"], pinned.select("locked.rev")))
}

/// Supply metadata for evaluation-only tests that inspect a release without building guest ELFs.
/// Keep the constructor's actual domain and executable identities for topology and plan comparisons.
pub(super) fn evaluation_entry(entry: NixValue, revision: NixValue) -> NixValue {
    let domain = entry.clone().select("domain");
    let backend = domain.clone().select("backend");
    let executable = entry.clone().select("executable");
    let artifact = rusix::nix_record! {
        "schema": "airlock.hermit-pvh.v1",
        "executable": rusix::nix_text!("{image}/kernel.elf", image = executable),
        "bytes": 64_i64, "sha256": "0".repeat(64),
        "source_revision": revision,
        "integration_revision": "0".repeat(40), "build_lock": "0".repeat(64),
        "authority": NixValue::if_else(
            domain.clone().select("features").has_attr("airlock-clipboard-authority"),
            "normal", "disconnected",
        ),
        "application": NixValue::if_else(
            domain.clone().select("prefs.provides_network"), "firewall", "clipboard",
        ),
    };
    entry.merge_attrs(field(
        ["domain"],
        domain.merge_attrs(field(
            ["backend"],
            backend.merge_attrs(field(["artifact"], artifact)),
        )),
    ))
}

/// Generate a flake that exposes both the immutable executable and its machine descriptor.
pub(super) fn build(settings: &serde_json::Value) -> Result<NixValue, String> {
    let required = |key: &str| {
        settings[key]
            .as_str()
            .map(str::to_owned)
            .ok_or_else(|| format!("missing Hermit fixture input: {key}"))
    };
    let directory = required("output")?;
    std::fs::create_dir_all(&directory).map_err(|error| error.to_string())?;
    std::fs::write(
        std::path::Path::new(&directory).join("builders.nix"),
        airlock_config::vm_builders()?.source,
    )
    .map_err(|error| error.to_string())?;
    let integration = required("integration")?;
    let nixpkgs = required("nixpkgs")?;
    let applications = required("applications")?;
    let qubes = required("qubes")?;
    let libvirt = required("libvirt")?;
    let revision = required("revision")?;
    let application = settings["application"]
        .as_str()
        .unwrap_or("clipboard")
        .to_owned();
    Ok(rusix::nix_record! {
        "inputs": rusix::nix_record! {
            "hermit-xen": rusix::nix_record! { "url": integration },
            "nixpkgs": rusix::nix_record! { "url": nixpkgs },
            "applications": rusix::nix_record! { "url": format!("path:{applications}"), "flake": false },
            "qubes": rusix::nix_record! { "url": format!("path:{qubes}"), "flake": false },
            "libvirt": rusix::nix_record! { "url": format!("path:{libvirt}"), "flake": false },
        },
        "outputs": NixValue::function_attrs(["self", "hermit-xen", "nixpkgs", "applications", "qubes", "libvirt"], |inputs| {
            let builders = NixValue::builtin("import").call(NixPath::from_expression(inputs.clone().select("self")).join_relative("builders.nix").unwrap());
            let entry = NixValue::function(|revision| builders.clone().select("builders").call(rusix::nix_record! {
                "nixpkgs": inputs.clone().select("nixpkgs"), "hermitXen": inputs.clone().select("hermit-xen"),
                "airlockAppsSource": inputs.clone().select("applications").to_text(), "applicationRevision": revision,
                "nixosQubesSource": inputs.clone().select("qubes").to_text(), "nixpkgsLibvirt105Source": inputs.clone().select("libvirt").to_text(),
                "airlockSupport": inputs.clone().select("self"),
            }).select("mkHermitDomain").call(rusix::nix_record! { "name": "sys-clipboard", "application": application.clone(), "upstream": if application == "firewall" { NixValue::from("sys-net") } else { NixValue::null() }, "memory": if application == "firewall" { 256_i64 } else { 32_i64 }, "vcpus": 1_i64 }));
            (Vec::<(&str, NixValue)>::new(), entry.bind(|factory| {
                let entry = factory.clone().call(revision.clone());
                let updated = factory.call("d".repeat(40));
                rusix::nix_record! {
                    "packages": rusix::nix_record! { "x86_64-linux": rusix::nix_record! {
                        "default": entry.clone().select("executable"),
                        "revision-update": updated.clone().select("executable"),
                        "compilation": entry.clone().select("compiledApplication"),
                    } },
                    "airlock": rusix::nix_record! {
                        "domain": entry.clone().select("domain"),
                        "provenance": rusix::nix_record! {
                            "compilation": entry.clone().select("compiledApplication.drvPath"),
                            "updatedCompilation": updated.clone().select("compiledApplication.drvPath"),
                            "descriptor": entry.clone().select("executable.drvPath"),
                            "updatedDescriptor": updated.select("executable.drvPath"),
                            "source": entry.select("compiledApplication.src.drvPath"),
                        },
                    },
                }
            }))
        }),
    })
}
