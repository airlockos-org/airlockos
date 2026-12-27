//! Construct NixOS VM systems and their Qubes storage descriptors from explicit build inputs.
//! Package and module evaluation stays lazy so one VM can be built without evaluating the host.

use airlock_build::{Workspace, overlays, vm::Images};
use airlock_machine_core::model::guest_store_layout;
use rusix::{
    interop::{
        NixExpression, NixPath, PackageFunction,
        raw::{NixRepresentation, NixValue},
    },
    nix_record, nix_text,
    nixos::{ContextualModule, ModuleBody},
};

/// Pinned source trees and target platform used by every artifact in a VM build.
struct Sources {
    /// Nixpkgs flake value, providing both its source path and extended NixOS library.
    nixpkgs: NixValue,
    /// Pinned older nixpkgs tree supplying the Qubes-compatible libvirt release.
    libvirt: NixPath,
    /// Upstream Qubes NixOS modules and package overlays.
    qubes: NixPath,
    /// Machine-owned modules, protocol patches and runtime assets.
    machine: NixPath,
    /// Native application package sources.
    apps: Workspace,
    /// Nix system identifier selected by the caller.
    system: NixValue,
}

impl Sources {
    /// Capture symbolic inputs; existing source strings become paths before fileset selection.
    fn from_arguments(arguments: &NixValue) -> Self {
        let source = |name| {
            NixPath::from_source_text(
                arguments
                    .clone()
                    .select(name)
                    .to_text()
                    .into_expr::<String>(),
            )
        };

        Self {
            nixpkgs: arguments.clone().select("nixpkgs"),
            libvirt: source("nixpkgsLibvirt105Source"),
            qubes: source("nixosQubesSource"),
            machine: source("airlockSupport"),
            apps: Workspace::new(source("airlockAppsSource")),
            system: arguments.clone().select("system"),
        }
    }

    /// Assemble upstream and Airlock overlays in their dependency order.
    fn overlays(&self) -> NixValue {
        let import = NixValue::builtin("import");
        let qubes = |relative| self.qubes.join_relative(relative).unwrap().as_expression();
        let libvirt = NixValue::function(|pkgs| {
            NixValue::function(|_| {
                nix_record! {
                    "libvirt_10_5": pkgs
                        .clone()
                        .select("callPackage")
                        .call(
                            self.libvirt
                                .join_relative("pkgs/development/libraries/libvirt")
                                .unwrap(),
                        )
                        .call(nix_record! {
                            "substituteAll": NixValue::function(|arguments| {
                                pkgs.clone()
                                    .select("replaceVars")
                                    .call(arguments.clone().select("src"))
                                    .call(
                                        NixValue::builtin("removeAttrs")
                                            .call(arguments)
                                            .call(NixValue::list(["src".into()])),
                                    )
                            }),
                            "xhtml1": NixValue::null(),
                            "AppKit": NixValue::null(),
                            "Carbon": NixValue::null(),
                        }),
                }
            })
        });
        let xwayland =
            NixValue::function(|pkgs| {
                NixValue::function(|previous| {
                    // Mutter embeds Xwayland's path, so changing the top-level package is insufficient.
                    let xwayland =
                    pkgs.select("qubes-gui-daemon.xwayland")
                        .override_attrs(NixValue::function(|old| nix_record! {
                            "meta": old.attr_or("meta", nix_record! {}).merge_attrs(nix_record! {
                                "mainProgram": "Xwayland",
                            }),
                        }));

                    nix_record! {
                        "mutter": previous.select("mutter").override_args(nix_record! {
                            "xwayland": xwayland,
                        }),
                    }
                })
            });
        let image_tools = NixValue::function(|_| {
            NixValue::function(|previous| {
                nix_record! {
                    "lkl": previous.select("lkl").override_attrs(NixValue::function(|old| nix_record! {
                        "postPatch": NixValue::concat_text([
                            old.attr_or("postPatch", ""),
                            nix_text!(r#"
                                    substituteInPlace tools/lkl/cptofs.c \
                          --replace-fail 'lkl_start_kernel("mem=100M")' 'lkl_start_kernel("mem=1024M")'
                    "#)
                            .into(),
                        ]),
                    })),
                }
            })
        });
        // Only network providers need the patched xl devd. Leave the host toolstack
        // and libraries used by other guests on the upstream package.
        let driver_domain = NixValue::function(|_| {
            NixValue::function(|previous| {
                nix_record! {
                    "airlockXenDriverDomain": previous.select("qubes-vmm-xen").override_attrs(
                        NixValue::function(|old| nix_record! {
                            "patches": NixValue::concat_lists([
                                old.attr_or("patches", NixValue::list([])),
                                NixValue::list([self.apps.file(
                                    "patches/qubes-vmm-xen/0001-use-local-vif-path-in-driver-domain.patch",
                                ).snapshot().as_expression()]),
                            ]),
                        }),
                    ),
                }
            })
        });
        let by_name = nix_text!(
            "{nixpkgs}/pkgs/top-level/by-name-overlay.nix",
            nixpkgs = self.nixpkgs.clone(),
        );

        NixValue::list([
            NixValue::function(|_| {
                NixValue::function(|_| {
                    nix_record! {
                        "airlockAppsSource": self.apps.root().as_expression().to_text(),
                    }
                })
            }),
            airlock_build::Application::overlay(&self.apps),
            image_tools,
            import.clone().call(qubes("pkgs/top-level/overlay.nix")),
            import.clone().call(by_name).call(qubes("pkgs/by-name")),
            libvirt,
            import.call(qubes("nix/overlay.nix")),
            overlays::gui_window_state(&self.apps),
            overlays::codex(),
            overlays::memory_accounting(&self.apps),
            overlays::template_tools(),
            driver_domain,
            xwayland,
        ])
    }

    /// Import target packages with Qubes' required proprietary artwork and stub domain allowed.
    fn packages(&self, overlays: NixValue) -> NixValue {
        let lib = self.nixpkgs.clone().select("lib");
        let unfree = NixValue::function(|package| {
            NixValue::builtin("elem")
                .call(
                    package
                        .clone()
                        .attr_or("pname", lib.select("getName").call(package)),
                )
                .call(NixValue::list([
                    "qubes-artwork".into(),
                    "qubes-vmm-stubdom-linux".into(),
                ]))
        });

        NixValue::builtin("import")
            .call(self.nixpkgs.clone())
            .call(nix_record! {
                "system": self.system.clone(),
                "overlays": overlays,
                "config": nix_record! {
                    "allowUnfreePredicate": unfree,
                },
            })
    }
}

/// Export build constructors for the flake boundary and bootstrap configuration compiler.
pub(crate) fn constructors() -> PackageFunction {
    PackageFunction::from_function_attrs(
        [
            "nixpkgs",
            "nixpkgsLibvirt105Source",
            "nixosQubesSource",
            "airlockSupport",
            "airlockAppsSource",
            "system",
            "hermitXen",
            "applicationRevision",
        ],
        |arguments| {
            let sources = Sources::from_arguments(&arguments);
            let result = sources.overlays().bind(|overlays| {
                sources.packages(overlays.clone()).bind(|pkgs| {
                    let images = Images {
                        pkgs: &pkgs,
                        workspace: &sources.apps,
                    };
                    nix_record! {
                        "pkgs": pkgs.clone(),
                        "qubesOverlays": overlays,
                        "qubesModule": sources
                            .qubes
                            .join_relative("nixos/modules/virtualisation/qubes")
                            .unwrap(),
                        "mkQubeKernelOpts": NixValue::function(base_kernel_options),
                        "mkNixClosureKernelOpts": NixValue::function(|configuration| {
                            NixValue::function_attrs(
                                ["storeDevice", "storeFormat", "storeBlobDevice"],
                                |store| {
                                    (
                                        vec![
                                            ("storeDevice", guest_store_layout::DEVICE.into()),
                                            ("storeFormat", "ext4".into()),
                                            ("storeBlobDevice", NixValue::null()),
                                        ],
                                        kernel_options(configuration, &store),
                                    )
                                },
                            )
                        }),
                        "mkNixClosureRootImage": NixValue::function_attrs(
                            ["imageName", "rootImageSizeMiB"],
                            |request| {
                                (
                                    vec![("rootImageSizeMiB", 512_i64.into())],
                                    images
                                        .root(request.select("rootImageSizeMiB"))
                                        .as_expression(),
                                )
                            },
                        ),
                        "mkNixStoreClosureManifest": NixValue::function_attrs(
                            ["name", "rootPaths", "device", "mountpoint"],
                            |request| {
                                (
                                    vec![
                                        ("device", guest_store_layout::DEVICE.into()),
                                        ("mountpoint", guest_store_layout::MOUNTPOINT.into()),
                                    ],
                                    images
                                        .manifest(
                                            request.clone().select("name"),
                                            request.clone().select("rootPaths"),
                                            request.clone().select("device"),
                                            request.select("mountpoint"),
                                        )
                                        .as_expression(),
                                )
                            },
                        ),
                        "mkNixNativeDomain": domain_constructor(&sources, &pkgs),
                        "mkHermitApplication": crate::hermit_build::compilation(&pkgs, &sources.apps,
                            &arguments.clone().select("hermitXen")),
                        "mkHermitDomain": crate::hermit_build::constructor(&pkgs, &sources.apps,
                            arguments.clone().select("hermitXen"), arguments.clone().select("applicationRevision")),
                    }
                })
            });

            (
                vec![
                    ("system", "x86_64-linux".into()),
                    ("hermitXen", NixValue::null()),
                    ("applicationRevision", NixValue::null()),
                ],
                result,
            )
        },
    )
}

/// Remove NixOS's root parameter because Qubes mounts the boot filesystem independently.
fn base_kernel_options(configuration: NixValue) -> NixValue {
    let parameters = configuration.select("config.boot.kernelParams");
    let keep = NixValue::function(|parameter| {
        NixValue::builtin("substring")
            .call(0_i64)
            .call(5_i64)
            .call(parameter)
            .equals("root=")
            .equals(false)
    });

    NixValue::join_text(
        " ",
        NixValue::concat_lists([
            NixValue::builtin("filter").call(keep).call(parameters),
            NixValue::list(["init=/sbin/init".into()]),
        ]),
    )
}

/// Bind the booted NixOS system to its read-only store and optional EROFS blob device.
fn kernel_options(configuration: NixValue, store: &NixValue) -> NixValue {
    let blob = store.clone().select("storeBlobDevice");
    NixValue::join_text(
        " ",
        NixValue::concat_lists([
            NixValue::list([
                base_kernel_options(configuration.clone()),
                nix_text!(
                    "airlock.system={system}",
                    system = configuration.select("config.system.build.toplevel"),
                )
                .into(),
                nix_text!(
                    "airlock.storedev={device}",
                    device = store.clone().select("storeDevice"),
                )
                .into(),
                nix_text!(
                    "airlock.storefmt={format}",
                    format = store.clone().select("storeFormat"),
                )
                .into(),
            ]),
            NixValue::if_else(
                blob.clone().equals(NixValue::null()),
                NixValue::list([]),
                NixValue::list([nix_text!("airlock.storeblobdev={blob}", blob = blob).into()]),
            ),
        ]),
    )
}

/// Accept the deferred module boundary while supplying all VM defaults in one place.
fn domain_constructor(sources: &Sources, pkgs: &NixValue) -> NixValue {
    NixValue::function_attrs(
        [
            "name",
            "modules",
            "guestRole",
            "minimal",
            "airlockConfigInputs",
            "airlockPrebuiltTemplateSources",
            "extraSpecialArgs",
            "additionalRootSpace",
            "configurationName",
            "rootImageName",
            "storeArtifactName",
            "kernelName",
            "label",
            "netvm",
            "prefs",
            "features",
            "services",
            "devices",
            "state",
            "rootImageSizeMiB",
            "storeDevice",
            "storeBlobDevice",
        ],
        |request| {
            let name = request.clone().select("configurationName");
            let defaults = vec![
                ("guestRole", "base".into()),
                ("minimal", true.into()),
                ("airlockConfigInputs", NixValue::null()),
                ("airlockPrebuiltTemplateSources", nix_record! {}),
                ("extraSpecialArgs", nix_record! {}),
                ("additionalRootSpace", NixValue::null()),
                (
                    "configurationName",
                    nix_text!(
                        "airlock-domain-{name}",
                        name = NixValue::builtin("replaceStrings")
                            .call(NixValue::list([".".into()]))
                            .call(NixValue::list(["-".into()]))
                            .call(request.clone().select("name")),
                    )
                    .into(),
                ),
                (
                    "rootImageName",
                    nix_text!("{name}-root-image", name = name.clone()).into(),
                ),
                (
                    "storeArtifactName",
                    nix_text!("{name}-store-closure", name = name).into(),
                ),
                ("kernelName", kernel_name(&kernel(pkgs))),
                ("label", "green".into()),
                ("netvm", NixValue::null()),
                ("prefs", nix_record! {}),
                ("features", nix_record! {}),
                ("services", nix_record! {}),
                ("devices", nix_record! {}),
                ("state", nix_record! {}),
                ("rootImageSizeMiB", 512_i64.into()),
                ("storeDevice", guest_store_layout::DEVICE.into()),
                ("storeBlobDevice", guest_store_layout::BLOB_DEVICE.into()),
            ];
            let result = guest_system(sources, pkgs, &request)
                .bind(|configuration| domain_outputs(sources, pkgs, &request, configuration));

            (defaults, result)
        },
    )
}

/// Compose the module list lazily. The user's contributions follow the platform defaults.
fn guest_system(sources: &Sources, pkgs: &NixValue, request: &NixValue) -> NixValue {
    sources.nixpkgs.clone().select("lib.nixosSystem").call(nix_record! {
        "system": sources.system.clone(),
        "specialArgs": nix_record! {
            "airlockAppsSource": sources.apps.root(),
            "airlockConfigInputs": request.clone().select("airlockConfigInputs"),
            "airlockPrebuiltTemplateSources": request.clone().select("airlockPrebuiltTemplateSources"),
        }
        .merge_attrs(request.clone().select("extraSpecialArgs")),
        "modules": NixValue::concat_lists([
            NixValue::list([
                crate::vm::minimal(
                    request.clone().select("minimal"),
                    request.clone().select("guestRole"),
                ),
                sources
                    .qubes
                    .join_relative("nixos/modules/virtualisation/qubes")
                    .unwrap()
                    .as_expression(),
                crate::vm::system(&sources.machine, &sources.apps),
                crate::boot_units::guest(&sources.apps, request.clone().select("guestRole")),
                crate::qrexec_routes::guest(&sources.apps, request.clone().select("name")),
                guest_artifacts(sources, pkgs, request),
                nix_record! {
                    "nixpkgs": nix_record! {
                        "pkgs": pkgs.clone(),
                    },
                    "airlock": nix_record! {
                        "qubeGuest": nix_record! {
                            "enable": true,
                            "role": request.clone().select("guestRole"),
                        },
                    },
                    "system": nix_record! {
                        "nixos": nix_record! {
                            "versionSuffix": sources.nixpkgs.clone().select("lib.mkForce").call(""),
                        },
                    },
                },
            ]),
            request.clone().select("modules"),
        ]),
    })
}

/// Select the kernel options, image references and Qubes descriptor from one evaluated guest.
fn domain_outputs(
    sources: &Sources,
    pkgs: &NixValue,
    request: &NixValue,
    configuration: NixValue,
) -> NixValue {
    let options = kernel_options(
        configuration.clone(),
        &request.clone().merge_attrs(nix_record! {
            "storeFormat": guest_store_layout::FILESYSTEM,
        }),
    );

    options.bind(|options| {
        let BootImages { root, manifest } = boot_images(
            sources,
            pkgs,
            request,
            configuration.clone().select("config.system.build"),
        );
        let artifacts = airlock_build::crate_graph::artifacts(
            pkgs,
            NixValue::concat_lists([
                configuration
                    .clone()
                    .select("config.environment.systemPackages"),
                NixValue::list([root.clone(), manifest.clone()]),
            ]),
        );
        nix_record! {
            "configuration": configuration.clone(),
            "configurationName": request.clone().select("configurationName"),
            "rootImageName": request.clone().select("rootImageName"),
            "storeArtifactName": request.clone().select("storeArtifactName"),
            "rootImage": root,
            "storeArtifact": manifest,
            "buildArtifacts": artifacts,
            "kernelopts": options.clone(),
            "domain": descriptor(sources, request, configuration, options),
        }
    })
}

/// Both the domain descriptor and the system build manifest describe this same boot pair.
struct BootImages {
    /// Empty-store root with a separate metadata output.
    root: NixValue,
    /// External store closure required by this system.
    manifest: NixValue,
}

fn boot_images(
    sources: &Sources,
    pkgs: &NixValue,
    request: &NixValue,
    build: NixValue,
) -> BootImages {
    let images = Images {
        pkgs,
        workspace: &sources.apps,
    };
    let root = images.root(root_capacity(sources, request)).as_expression();
    let manifest = images
        .boot_manifest(
            request.clone().select("storeArtifactName"),
            NixValue::list([build.clone().select("toplevel")]),
            build.attr_or("airlockApplicationRoots", NixValue::list([])),
            request.clone().select("storeDevice"),
            "/nix/store".into(),
        )
        .as_expression();
    BootImages { root, manifest }
}

/// Build one deployable guest bundle from the same configuration used by its boot closure.
/// Keeping this outside the runtime closure avoids a dependency cycle through the system itself.
fn guest_artifacts(sources: &Sources, pkgs: &NixValue, request: &NixValue) -> NixValue {
    ContextualModule::new(|context| {
        let build = context.config.select("system.build");
        let system = build.clone().select("toplevel");
        let BootImages {root, manifest:closure} = boot_images(sources,pkgs,request,build);
        let manifest = |with_disk: bool| {
            let source = nix_text!("{root}/root.img", root = root.clone());
            // Evaluate the exact immutable identity without realizing the raw disk.
            // The worker and controller must both match it to the dom0 lease.
            let (source, metadata) = if with_disk {
                (source.into(), nix_text!("{metadata}/root.json", metadata = root.clone().select("metadata")).into())
            } else {
                (NixValue::builtin("unsafeDiscardStringContext").call(source), NixValue::null())
            };
            pkgs.clone().select("writeText").call("airlock-guest-artifacts.json")
                .call(NixValue::builtin("toJSON").call(nix_record! {
                    "domain": request.clone().select("name"),
                    "system": system.clone().to_text(),
                    "root_source": source,
                    "root_metadata": metadata,
                    "closure_source": closure.clone().to_text(),
                    "kernel_name": request.clone().select("kernelName"),
                }))
        };

        ModuleBody::new(nix_record! {
            "system": nix_record! { "build": nix_record! { "airlockGuestArtifacts": manifest(true), "airlockGuestStore": manifest(false) } },
        }).key("airlock.vm.guest-artifacts")
    }).into_expression()
}

/// Interpret the bootstrap input's optional MiB/GiB capacity without changing stored definitions.
fn root_capacity(sources: &Sources, request: &NixValue) -> NixValue {
    let space = request.clone().select("additionalRootSpace");
    let lib = sources.nixpkgs.clone().select("lib");
    let suffix = |unit| {
        lib.clone()
            .select("hasSuffix")
            .call(unit)
            .call(space.clone())
    };
    let amount = |unit| {
        NixValue::builtin("fromJSON").call(
            lib.clone()
                .select("removeSuffix")
                .call(unit)
                .call(space.clone()),
        )
    };
    let invalid = NixValue::builtin("throw")
        .call("VM root capacity must be an integer MiB value or a string ending in M/G");
    let string = NixValue::if_else(
        suffix("M"),
        amount("M"),
        NixValue::if_else(
            suffix("G"),
            NixValue::builtin("mul").call(amount("G")).call(1024_i64),
            invalid.clone(),
        ),
    );

    NixValue::if_else(
        space.clone().equals(NixValue::null()),
        request.clone().select("rootImageSizeMiB"),
        NixValue::if_else(
            NixValue::builtin("isInt").call(space.clone()),
            space.clone(),
            NixValue::if_else(NixValue::builtin("isString").call(space), string, invalid),
        ),
    )
}

/// Describe the VM for Qubes while retaining build references until machine materialization.
fn descriptor(
    sources: &Sources,
    request: &NixValue,
    configuration: NixValue,
    options: NixValue,
) -> NixValue {
    let get = |name| request.clone().select(name);
    let system = &sources.system;
    let app_session = configuration
        .clone()
        .select("config.environment.etc")
        .has_attr("qubes-rpc/airlock.AppSessionReady");
    // Materialize even inherited layouts. Removing an override in either deployment
    // direction then sets the previous concrete value instead of dropping a property.
    let keyboard = NixValue::if_else(
        app_session.clone().or(get("guestRole").equals("sys-gui")),
        nix_record! {
            "keyboard_layout": nix_text!("{layout}++", layout = crate::vm_modules::keyboard_layout(configuration.clone().select("config"))),
        },
        nix_record! {},
    );
    let preferences = nix_record! {
        "autostart": false,
        "default_user": configuration.clone().select("config.airlock.qubeGuest.user"),
        "include_in_backups": true,
        "kernel": get("kernelName"),
        "kernelopts": options,
        "memory": 1024_i64,
        "maxmem": 2048_i64,
        "qrexec_timeout": 120_i64,
        "vcpus": 1_i64,
        "virt_mode": "pvh",
    }
    .merge_attrs(get("prefs"))
    .merge_attrs(keyboard);
    let features = nix_record! {
        "airlock-backend": "nix-closure",
        "airlock-managed": "1",
        "airlock-role": "nix-native",
        "os": "Linux",
        "qrexec": "1",
        "menu-items": "*",
        "supported-rpc.airlock.AppSessionReady": NixValue::if_else(
            app_session,
            "1",
            "0",
        ),
    }
    .merge_attrs(get("features"));

    nix_record! {
        "label": get("label"),
        "netvm": get("netvm"),
        "services": get("services"),
        "devices": get("devices"),
        "class": "StandaloneVM",
        "template": NixValue::null(),
        "prefs": preferences,
        "features": features,
        "backend": nix_record! {
            "type": "nix-closure",
            "system": nix_record! {
                "sourceRef": nix_record! {
                    "build": nix_text!(
                        "nixosConfigurations.{name}.config.system.build.toplevel",
                        name = get("configurationName"),
                    ),
                },
            },
            "kernel": nix_record! {
                "name": get("kernelName"),
            },
            "root": nix_record! {
                "mode": "qubes-root-image",
                "sourceRef": nix_record! {
                    "build": nix_text!(
                        "packages.{system}.{name}",
                        system = system.clone(),
                        name = get("rootImageName"),
                    ),
                    "subpath": "root.img",
                },
            },
            "store": nix_record! {
                "mode": guest_store_layout::MODE,
                "sourceRef": nix_record! {
                    "build": nix_text!(
                        "packages.{system}.{name}",
                        system = system.clone(),
                        name = get("storeArtifactName"),
                    ),
                    "subpath": "",
                },
                "mountpoint": guest_store_layout::MOUNTPOINT,
                "device": get("storeDevice"),
                "blobDevice": get("storeBlobDevice"),
                "viewBackend": guest_store_layout::BACKEND,
                "readOnly": true,
            },
            "state": nix_record! {
                "persistent": nix_text!("{name}-private", name = get("name")),
                "volatile": NixValue::null(),
            }
            .merge_attrs(get("state")),
        },
    }
}

/// Bind the Qubes directory name to the complete Nix output, including its modules dependency.
/// The source field carries the store dependency. Attribute keys must be context-free.
pub(crate) fn kernel_name(package: &NixValue) -> NixValue {
    NixValue::builtin("baseNameOf")
        .call(NixValue::builtin("unsafeDiscardStringContext").call(package.clone().to_text()))
}

/// Repack the pinned Qubes VM kernel and modules using the caller's upstream package recipe.
pub(crate) fn kernel(pkgs: &NixValue) -> NixValue {
    let fetch = |file: &str, hash: &str| {
        pkgs.clone().select("fetchurl").call(nix_record! {
            "url": format!("https://ftp.qubes-os.org/repo/yum/r4.3/current/dom0/fc41/rpm/{file}"),
            "hash": hash,
        })
    };

    pkgs.clone().select("repackRpmKernel").call(nix_record! {
        "kernelSrc": fetch(
            "kernel-qubes-vm-6.12.64-1.qubes.fc41.x86_64.rpm",
            "sha256-nK0KbnT8hUwIZPhUgW8nSRNAbZDgjexHWfeeYDiFxsU=",
        ),
        "modulesSrc": fetch(
            "kernel-modules-6.12.64-1.qubes.fc41.x86_64.rpm",
            "sha256-JBPQM27u/nQwKnfGGDLpQ35BhRwSpy+vcZLUlI06ELo=",
        ),
        "kernelVersion": "6.12.64-1",
        "fedoraVersion": "fc41",
    })
}
