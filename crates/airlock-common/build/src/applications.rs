//! Package the native applications with their build dependencies and runtime executables.

use crate::Workspace;
use rusix::{
    interop::{
        Package,
        raw::{NixRepresentation, NixValue},
    },
    nix_record, nix_text,
};

/// A supported application build, including the installation-media executables built separately.
#[derive(Clone, Copy, Debug)]
pub enum Application {
    /// Build-directory VM boot filesystems and closure manifests.
    PrepareBoot,
    /// Common EROFS indexes used only during image builds.
    StoreCache,
    /// Pack a planned group of fragments independently of the planner and index builder.
    StoreSegment,
    /// Canonical package packing with its own workspace and lockfile, independent of runtime policy.
    StorePacker,
    /// Read-only host observation with no Qubes control implementation.
    Observation,
    /// Scoped diagnostic evidence endpoint without deployment authority.
    Diagnostics,
    /// Durable file replacement for activation scripts.
    CopyRecord,
    /// Fixed native argument and environment adapters.
    Launcher,
    /// Disposable NixOS test-VM systemd/udev regression, never installed in production VMs.
    UplinkTest,
    /// Disposable VM input protocol regression; never installed in production guests.
    InputTest,
    /// Explicit smoke-test orchestration and read-only structured evidence helpers.
    TestReport,
    /// Development-only probes of upstream Qubes Python interfaces and event ordering.
    QubesProbe,
    /// User-facing command dispatcher.
    Cli,
    /// Workstation-only build and deployment operations.
    Development,
    /// Native host service and its early-boot journal reader.
    Dom0,
    /// Host command service with embedded access to upstream Qubes Python objects.
    Dom0Qubes,
    /// Controller's configuration and review service.
    ControllerService,
    /// Controller's graphical review interface.
    ControllerGui,
    /// Per-VM desktop integration and screen-capture receiver.
    VmService,
    /// Single-job RPC server for the isolated build worker.
    DisposableWorker,
    /// Static bootstrap init that makes the VM's read-only store available before NixOS starts.
    VmInit,
    /// First-login setup window.
    GuiSetup,
    /// USB provisioning and image validation tools together.
    Image,
    /// USB provisioning executable without the image validator.
    Usb,
    /// Image-store preparation executable used inside the image builder.
    PrepareRuntime,
}

/// Executables requiring runtime tools own their wrapper and binary name together.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Target {
    /// Installed without a per-executable wrapper, under this Cargo binary name.
    Plain(&'static str),
    Development,
    ControllerGui,
    VmService,
    Usb,
    ImageCheck,
    PrepareRuntime,
}

impl Target {
    fn name(self) -> &'static str {
        match self {
            Self::Plain(name) => name,
            Self::Usb => "airlock-usb",
            Self::ImageCheck => "airlock-image-check",
            Self::PrepareRuntime => "airlock-prepare-runtime",
            Self::ControllerGui => "airlock-sys-ctrl-gui",
            Self::VmService => "airlock-vm-service",
            Self::Development => "airlock-dev",
        }
    }
    /// Wrap each selected executable with its own PATH so that single-purpose
    /// USB packages never inherit the image validator's build tools.
    fn wrapper(self, pkgs: &NixValue) -> Option<NixValue> {
        let binary = self.name();
        let lib = pkgs.clone().select("lib");
        let packages =
            |names: &[&str]| NixValue::list(names.iter().map(|name| pkgs.clone().select(name)));
        let tools: &[&str] = match self {
            Self::Development => &[
                "git",
                "nix",
                "openssh",
                "coreutils",
                "gzip",
                "bash",
                "systemd",
            ],
            Self::ControllerGui => &["git", "dbus", "glib", "fontconfig"],
            Self::VmService => &["xdg-user-dirs", "glib", "systemd", "xdpyinfo", "fontconfig"],
            Self::Usb => &[
                "coreutils",
                "util-linux",
                "e2fsprogs",
                "systemd",
                "git",
                "openssh",
                "openssl",
            ],
            Self::ImageCheck => &["coreutils", "git", "nix", "bubblewrap"],
            Self::PrepareRuntime => &["coreutils", "e2fsprogs"],
            Self::Plain(_) => return None,
        };
        let path = lib.clone().select("makeBinPath").call(packages(tools));
        Some(if matches!(self, Self::ControllerGui) {
            nix_text!(
                r#"
                    wrapProgram "$out/bin/{binary}" \
                      --prefix PATH : {path} \
                      --prefix LD_LIBRARY_PATH : {libraries}
                "#,
                binary = binary,
                path = path,
                libraries = lib.clone().select("makeLibraryPath").call(packages(&[
                    "libGL",
                    "libxkbcommon",
                    "wayland",
                    "libx11",
                    "libxcursor",
                    "libxi",
                    "libxrandr",
                ]))
            )
            .into()
        } else if matches!(self, Self::VmService) {
            nix_text!(
                r#"
                    wrapProgram "$out/bin/{binary}" --prefix PATH : {path} \
                      --set AIRLOCK_XSETTINGSD {provider}/bin/xsettingsd
                "#,
                binary = binary,
                path = path,
                provider = crate::desktop::settings_provider(pkgs),
            )
            .into()
        } else {
            nix_text!(
                r#"
                    wrapProgram "$out/bin/{binary}" --prefix PATH : {path}
                "#,
                binary = binary,
                path = path
            )
            .into()
        })
    }
}

/// The independent packer has its own workspace. Every other application
/// selects its exact production targets and Cargo features in one place.
struct Recipe {
    /// Cargo workspace member containing the selected executables.
    member: &'static str,
    /// Nix package identity, which can differ from the executable name.
    name: &'static str,
    /// Human-readable Nix package metadata.
    description: &'static str,
    /// Installed executables in order, with the main program first.
    binaries: &'static [Target],
    /// Production feature selection. Include default only when explicitly wanted.
    features: &'static [&'static str],
}

impl Application {
    /// Construct the application with the target's packages, preserving lazy build dependencies.
    /// This describes a derivation; Rust neither invokes Cargo nor realizes its output.
    /// Reuse relies on upstream Nix's lazy selection and source-path equality over
    /// the captured inputs; it grants no source approval or deployment authority.
    pub fn build(self, pkgs: &NixValue, workspace: &Workspace) -> Package {
        let catalogue = pkgs
            .clone()
            .attr_or("airlockApplicationPackages", nix_record! {});
        let key = format!("{self:?}");
        let compatible = catalogue
            .clone()
            .attr_or("source", "")
            .equals(workspace.root().as_expression().to_text())
            .and(
                catalogue
                    .clone()
                    .attr_or("packages", nix_record! {})
                    .has_attr(key.clone()),
            );
        Package::from_expression(NixValue::if_else(
            compatible,
            catalogue.select("packages").select(&key),
            self.build_uncached(pkgs, workspace).as_expression(),
        ))
    }

    /// Share lazy application values inside one Nixpkgs fixed point. Source matching
    /// keeps explicit alternative workspaces on their own recipes. Nixpkgs extensions
    /// reapply this overlay with the extended package set, retaining override variants.
    pub fn overlay(workspace: &Workspace) -> NixValue {
        NixValue::function(|pkgs| {
            NixValue::function(|_| {
                let applications = [
                    Self::PrepareBoot,
                    Self::StoreCache,
                    Self::StoreSegment,
                    Self::StorePacker,
                    Self::Observation,
                    Self::Diagnostics,
                    Self::CopyRecord,
                    Self::Launcher,
                    Self::UplinkTest,
                    Self::InputTest,
                    Self::TestReport,
                    Self::QubesProbe,
                    Self::Cli,
                    Self::Development,
                    Self::Dom0,
                    Self::Dom0Qubes,
                    Self::ControllerService,
                    Self::ControllerGui,
                    Self::VmService,
                    Self::DisposableWorker,
                    Self::VmInit,
                    Self::GuiSetup,
                    Self::Image,
                    Self::Usb,
                    Self::PrepareRuntime,
                ];
                nix_record! {
                    "airlockApplicationPackages": nix_record! {
                        "source": workspace.root().as_expression().to_text(),
                        "packages": NixValue::record(applications.map(|application| (
                            format!("{application:?}"),
                            application.build_uncached(&pkgs, workspace).as_expression(),
                        ))),
                    },
                }
            })
        })
    }

    fn recipe(self) -> Option<Recipe> {
        Some(match self {
            Self::StorePacker => return None,
            Self::StoreCache => Recipe {
                member: "airlock-nix-core",
                name: "airlock-store-cache",
                description: "Cacheable immutable store preparation",
                binaries: &[Target::Plain("airlock-store-cache")],
                features: &["default", "artifacts"],
            },
            Self::StoreSegment => Recipe {
                member: "airlock-store-segment",
                name: "airlock-store-segment",
                description: "Aligned store segment packing",
                binaries: &[Target::Plain("airlock-store-segment")],
                features: &["default"],
            },
            Self::PrepareBoot => Recipe {
                member: "airlock-image",
                name: "airlock-prepare-boot",
                description: "VM boot filesystem preparation",
                binaries: &[Target::Plain("airlock-prepare-boot")],
                features: &[],
            },
            Self::Observation => Recipe {
                member: "airlock-nix-core",
                name: "airlock-observe-dom0",
                description: "Read-only dom0 observations",
                binaries: &[Target::Plain("airlock-observe-dom0")],
                features: &["default"],
            },
            Self::Diagnostics => Recipe {
                member: "airlock-diagnostics",
                name: "airlock-diagnostics",
                description: "Scoped read-only diagnostic evidence",
                binaries: &[
                    Target::Plain("airlock-diagnostics"),
                    Target::Plain("airlock-diagnostics-relay"),
                ],
                features: &["default", "runtime"],
            },
            Self::CopyRecord => Recipe {
                member: "airlock-fs",
                name: "airlock-copy-record",
                description: "Durable file replacement",
                binaries: &[Target::Plain("airlock-copy-record")],
                features: &["default"],
            },
            Self::Launcher => Recipe {
                member: "airlock-nix-core",
                name: "airlock-exec",
                description: "Native fixed command launchers",
                binaries: &[Target::Plain("airlock-exec")],
                features: &["default"],
            },
            Self::TestReport => Recipe {
                member: "airlock-tests",
                name: "airlock-test-report",
                description: "Airlock native smoke-test evidence",
                binaries: &[
                    Target::Plain("airlock-test-report"),
                    Target::Plain("airlock-smoke"),
                ],
                features: &[],
            },
            Self::QubesProbe => Recipe {
                member: "airlock-tests",
                name: "airlock-qubes-probe",
                description: "Airlock upstream Qubes interface probes",
                binaries: &[Target::Plain("airlock-qubes-probe")],
                features: &["default"],
            },
            Self::InputTest => Recipe {
                member: "airlock-tests",
                name: "airlock-input-test",
                description: "Airlock installed input RPC regression",
                binaries: &[Target::Plain("airlock-input-probe")],
                features: &[],
            },
            Self::UplinkTest => Recipe {
                member: "airlock-tests",
                name: "airlock-uplink-probe",
                description: "Airlock disposable uplink regression",
                binaries: &[Target::Plain("airlock-uplink-probe")],
                features: &[],
            },
            Self::Cli => Recipe {
                member: "airlock-cli",
                name: "airlock-cli",
                description: "Airlock command line interface",
                binaries: &[Target::Plain("airlock"), Target::Plain("airlock-internal")],
                features: &["default"],
            },
            Self::Development => Recipe {
                member: "airlock-dev",
                name: "airlock-dev",
                description: "Airlock development workstation operations",
                binaries: &[Target::Development],
                features: &["default"],
            },
            Self::Dom0 | Self::Dom0Qubes => Recipe {
                member: "airlock-dom0-service",
                name: "airlock-dom0-service",
                description: "Airlock system services for dom0",
                binaries: &[
                    Target::Plain("airlock-dom0-service"),
                    Target::Plain("airlock-boot-journal"),
                ],
                features: if matches!(self, Self::Dom0Qubes) {
                    &["default"]
                } else {
                    &[]
                },
            },
            Self::ControllerService => Recipe {
                member: "airlock-sys-ctrl-service",
                name: "airlock-sys-ctrl-service",
                description: "Airlock system services for sys-ctrl",
                binaries: &[Target::Plain("airlock-sys-ctrl-service")],
                features: &["default"],
            },
            Self::ControllerGui => Recipe {
                member: "airlock-sys-ctrl-gui",
                name: "airlock-sys-ctrl-gui",
                description: "Airlock graphical interface for sys-ctrl",
                binaries: &[Target::ControllerGui],
                features: &["default"],
            },
            Self::VmService => Recipe {
                member: "airlock-vm-service",
                name: "airlock-vm-service",
                description: "Airlock desktop integration inside individual VMs",
                binaries: &[Target::VmService],
                features: &["default"],
            },
            Self::DisposableWorker => Recipe {
                member: "airlock-vm-service",
                name: "airlock-disposable-worker",
                description: "Disposable build worker",
                binaries: &[Target::Plain("airlock-vm-service")],
                features: &["disposable"],
            },
            Self::VmInit => Recipe {
                member: "airlock-vm-init",
                name: "airlock-vm-init",
                description: "Static Airlock VM bootstrap init",
                binaries: &[Target::Plain("airlock-vm-init")],
                features: &["default"],
            },
            Self::GuiSetup => Recipe {
                member: "airlock-sys-gui-setup",
                name: "airlock-sys-gui-setup",
                description: "Airlock first-run welcome interface",
                binaries: &[Target::Plain("airlock-sys-gui-setup")],
                features: &["default"],
            },
            Self::Image => Recipe {
                member: "airlock-image",
                name: "airlock-image",
                description: "Airlock installation media preparation and provisioning",
                binaries: &[Target::Usb, Target::ImageCheck],
                features: &[],
            },
            Self::Usb => Recipe {
                member: "airlock-image",
                name: "airlock-usb",
                description: "Airlock installation media preparation and provisioning",
                binaries: &[Target::Usb],
                features: &[],
            },
            Self::PrepareRuntime => Recipe {
                member: "airlock-image",
                name: "airlock-prepare-runtime",
                description: "Airlock installation media preparation and provisioning",
                binaries: &[Target::PrepareRuntime],
                features: &["default"],
            },
        })
    }

    /// Describe the original recipe without looking up its own catalogue entry.
    fn build_uncached(self, pkgs: &NixValue, workspace: &Workspace) -> Package {
        let Some(recipe) = self.recipe() else {
            return crate::store::packer(pkgs, workspace);
        };
        let package_set = if matches!(self, Self::VmInit) {
            pkgs.clone().select("pkgsStatic")
        } else {
            pkgs.clone()
        };
        let pkgs = &package_set;

        let native = crate::crate_graph::package(
            pkgs,
            workspace,
            crate::crate_graph::Build {
                member: Some(recipe.member),
                features: recipe.features,
                binaries: &recipe
                    .binaries
                    .iter()
                    .map(|target| target.name())
                    .collect::<Vec<_>>(),
                attributes: self.attributes(pkgs, &recipe),
            },
        );
        let build_artifacts = native.clone().select("buildArtifacts");
        let package = self.install(pkgs, workspace, recipe.name, native);
        Package::from_expression(
            package.merge_attrs(nix_record! { "buildArtifacts": build_artifacts }),
        )
    }

    /// Keep the crate graph independent of installation-only dependencies.
    fn attributes(self, pkgs: &NixValue, recipe: &Recipe) -> NixValue {
        let lib = pkgs.clone().select("lib");
        let mut attributes = vec![
            ("pname", recipe.name.into()),
            ("version", env!("CARGO_PKG_VERSION").into()),
            // Behavioral checks run through Cargo against explicitly prepared binaries.
            ("doCheck", false.into()),
            (
                "meta",
                nix_record! {
                    "description": recipe.description,
                    "mainProgram": recipe.binaries[0].name(),
                    "license": lib.clone().select("licenses.mit"),
                    "platforms": lib.clone().select("platforms.linux"),
                },
            ),
        ];
        let packages =
            |names: &[&str]| NixValue::list(names.iter().map(|name| pkgs.clone().select(name)));
        match self {
            Self::Dom0 | Self::Dom0Qubes | Self::QubesProbe => {
                attributes.extend([
                    ("nativeBuildInputs", packages(&["pkg-config"])),
                    (
                        "buildInputs",
                        packages(if matches!(self, Self::Dom0Qubes | Self::QubesProbe) {
                            &["udev", "python3"]
                        } else {
                            &["udev"]
                        }),
                    ),
                ]);
            }
            Self::GuiSetup => {
                attributes.extend([
                    (
                        "nativeBuildInputs",
                        packages(&["pkg-config", "wrapGAppsHook4", "makeWrapper"]),
                    ),
                    ("buildInputs", packages(&["gtk4", "libadwaita"])),
                    (
                        "preFixup",
                        nix_text!(
                            r#"
                        gappsWrapperArgs+=(--set AIRLOCK_GNOME_TOUR_EXEC {tour}/bin/gnome-tour)
                    "#,
                            tour = pkgs.clone().select("gnome-tour")
                        )
                        .into(),
                    ),
                ]);
            }
            Self::VmService => attributes.push(("buildInputs", packages(&["glib", "pango"]))),
            _ => {}
        }

        let scripts: Vec<_> = recipe
            .binaries
            .iter()
            .filter_map(|target| target.wrapper(pkgs))
            .collect();
        if !scripts.is_empty() {
            attributes.extend([
                (
                    "nativeBuildInputs",
                    packages(if matches!(self, Self::VmService) {
                        &["makeWrapper", "pkg-config"]
                    } else {
                        &["makeWrapper"]
                    }),
                ),
                (
                    "postInstall",
                    NixValue::join_text("\n", NixValue::list(scripts)),
                ),
            ]);
        }
        if matches!(self, Self::PrepareRuntime) {
            attributes.push(("buildInputs", packages(&["python3"])));
        }
        if matches!(
            self,
            Self::PrepareRuntime | Self::Dom0Qubes | Self::QubesProbe
        ) {
            attributes.extend([(
                "PYO3_PYTHON",
                nix_text!(
                    "{python}/bin/python3",
                    python = pkgs.clone().select("python3")
                )
                .into(),
            )]);
        }

        NixValue::record(attributes)
    }

    /// Only the outer package gains runtime paths or desktop metadata.
    /// Early boot still has access to the unwrapped service.
    fn install(
        self,
        pkgs: &NixValue,
        workspace: &Workspace,
        name: &str,
        native: NixValue,
    ) -> NixValue {
        let lib = pkgs.clone().select("lib");
        let packages =
            |names: &[&str]| NixValue::list(names.iter().map(|name| pkgs.clone().select(name)));
        if matches!(self, Self::QubesProbe) {
            let python = pkgs
                .clone()
                .select("python3.withPackages")
                .call(NixValue::function(|packages| {
                    NixValue::list([
                        packages.clone().select("qubes-core-admin"),
                        packages.select("qubes-core-admin-client"),
                        crate::adapters::qubes(pkgs, workspace).as_expression(),
                        crate::adapters::gpu(pkgs, workspace).as_expression(),
                    ])
                }));
            return pkgs
                .clone()
                .select("writeShellScriptBin")
                .call("airlock-qubes-probe")
                .call(nix_text!(
                    r#"
                    export PYTHONPATH={python}/{site_packages}
                    export PYTHONNOUSERSITE=1
                    export PYTHONSAFEPATH=1
                    exec {native}/bin/airlock-qubes-probe "$@"
                "#,
                    python = python,
                    site_packages = pkgs.clone().select("python3.sitePackages"),
                    native = native
                ));
        }

        if matches!(self, Self::Dom0 | Self::Dom0Qubes) {
            let tools = lib.select("makeBinPath").call(packages(&[
                "nix",
                "erofs-utils",
                "gnutar",
                "lvm2",
                "util-linux",
                "coreutils",
                "systemd",
            ]));
            return pkgs.clone().select("symlinkJoin").call(nix_record! {
                "name": name,
                "paths": NixValue::list([native.clone()]),
                "nativeBuildInputs": packages(&["makeWrapper"]),
                "postBuild": nix_text!(r#"
                    wrapProgram "$out/bin/airlock-dom0-service" \
                      --prefix PATH : {tools}
                "#, tools = tools),
                // Initramfs supplies only its required helpers, avoiding the full tool closure.
                "passthru": nix_record! { "unwrapped": native.clone() },
                "meta": native.select("meta"),
            });
        }

        if matches!(self, Self::ControllerGui | Self::GuiSetup) {
            let mut paths = vec![native.clone(), crate::desktop::icons(pkgs).as_expression()];
            if matches!(self, Self::ControllerGui) {
                paths.push(crate::desktop::identity(
                    pkgs,
                    crate::desktop::CONTROL_ID,
                    "Airlock Control",
                    crate::desktop::CONTROL_ID,
                ));
            }

            pkgs.clone().select("symlinkJoin").call(nix_record! {
                "name": name,
                "paths": NixValue::list(paths),
                "meta": native.select("meta"),
            })
        } else {
            native
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reduced_packages_select_only_their_own_targets_and_features() {
        let image = Application::Image.recipe().unwrap();
        let usb = Application::Usb.recipe().unwrap();
        assert_eq!(usb.binaries, &image.binaries[..1]);
        assert_eq!(usb.features, image.features);
        let host = Application::Dom0.recipe().unwrap();
        let qubes = Application::Dom0Qubes.recipe().unwrap();
        assert_eq!(host.binaries, qubes.binaries);
        assert!(host.features.is_empty());
        assert_eq!(qubes.features, ["default"]);
    }
}
