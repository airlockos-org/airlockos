//! Packaged Qubes API compatibility with inert offline objects.

use super::*;

/// A prepared upstream-Qubes Python runtime package is exercised as a real offline API boundary, with Rust owning image assertions.
#[test]
#[ignore = "explicitly prepare AIRLOCK_PREPARE_RUNTIME_PACKAGE with upstream Qubes and ext4 tools"]
fn external_tool_packaged_runtime_uses_upstream_qubes_offline_api() -> Result<()> {
    use std::{
        io::{Seek, SeekFrom, Write},
        os::unix::fs::MetadataExt,
        process::Command,
    };
    let executable = std::env::var_os("AIRLOCK_PREPARE_RUNTIME_PACKAGE").ok_or_else(|| {
        anyhow::anyhow!("set AIRLOCK_PREPARE_RUNTIME_PACKAGE to the prepared runtime wrapper")
    })?;
    for (role, label, color) in [
        ("sys-gui", "red", None),
        ("sys-gui", "khaki", Some("0x6b7a3d")),
        ("sys-ctrl", "light-gray", Some("0xd3d3d3")),
    ] {
        let seed = Seed::new()?;
        let root = seed.store.temporary.path();
        let image = root.join("runtime-root.img");
        let mut file = File::create(&image)?;
        file.set_len(16 * 1024 * 1024)?;
        file.seek(SeekFrom::Start(0))?;
        file.flush()?;
        common::run(
            Command::new(common::tool("mkfs.ext4")?)
                .args(["-q", "-F"])
                .arg(&image),
            None,
        )?
        .checked()?;
        let mut spec = seed.specs[0].clone();
        spec["domain"] = json!(format!("{role}-runtime-store"));
        spec["root_source"] = json!(image);
        let mut selected = vec![spec.clone()];
        if role == "sys-ctrl" {
            let closure = PathBuf::from(spec["closure_source"].as_str().unwrap());
            let registration = fs::read_to_string(closure.join("store-paths"))?
                .lines()
                .map(|path| format!("{path}\n{hash}\n42\n\n0\n", hash = "0".repeat(64)))
                .collect::<String>();
            fs::write(closure.join("registration"), registration)?;
            let mut builder = spec.clone();
            for (key, value) in [
                ("name", json!("builder")),
                ("domain", json!("shared-build-store")),
                ("consumers", json!(["sys-ctrl"])),
                ("root_source", json!("")),
                ("kernel_name", json!("")),
                ("builder", json!(true)),
            ] {
                builder[key] = value;
            }
            selected.push(builder);
        }
        let specs = root.join("runtime-specs.json");
        fs::write(&specs, serde_json::to_vec(&selected)?)?;
        let pool = root.join("runtime-pool");
        let descriptors = root.join("runtime-descriptors");
        common::run(
            seed.store
                .command(&["image", "prepare-pool"])
                .arg(&pool)
                .arg(&descriptors)
                .arg(specs)
                .arg("/var/lib/airlock/closure-store"),
            None,
        )?
        .checked()?;
        let kernel = root.join("kernel");
        fs::create_dir(&kernel)?;
        for name in ["vmlinuz", "initramfs", "modules.img"] {
            fs::write(kernel.join(name), "fixture")?;
        }
        let mut domain = json!({"class": "StandaloneVM", "label": label, "netvm": null,
            "prefs": {"autostart": false, "guivm": null, "virt_mode": "hvm"}, "features": {"qrexec": true},
            "services": {"test-service": false}, "devices": {"pci": [{"backend": "dom0", "id": "00_08.1"}]},
            "backend": {"type": "nix-closure", "system": {"source": spec["system"]}, "root": {"source": image}, "kernel": {"name": "test-kernel"},
                "state": {"persistent_size": 32 * 1024 * 1024}, "store": {"source": descriptors.join(spec["name"].as_str().unwrap())}}});
        if let Some(color) = color {
            domain["features"]["airlock-label-color"] = json!(color);
        }
        let topology = json!({"kernels": {"test-kernel": {"source": kernel}}, "prefs": {"default_netvm": null}, "domains": {(role): domain}});
        let config = root.join("topology.json");
        fs::write(&config, serde_json::to_vec(&topology)?)?;
        let output = root.join("runtime");
        common::run(
            Command::new(&executable)
                .arg(&config)
                .arg(&pool)
                .arg(&output),
            None,
        )?
        .checked()?;
        let xml = fs::read_to_string(output.join("qubes/qubes.xml"))?;
        // Input filenames also start with "runtime"; only the staging Qubes root must disappear.
        assert!(!xml.contains(output.join("qubes").to_str().unwrap()));
        assert!(xml.contains("/var/lib/qubes"));
        assert!(xml.contains("airlock-root-source") && xml.contains(image.to_str().unwrap()));
        assert!(xml.contains("airlock-closure") && xml.contains("erofs-blob-map"));
        if let Some(color) = color {
            assert!(xml.contains(color));
        }
        if role == "sys-ctrl" {
            assert!(xml.contains("builder-store") && xml.contains("builder-data"));
        }
        // The runtime adapter must leave physical PCI assignment for boot-time authority.
        let mut reader = quick_xml::Reader::from_str(&xml);
        loop {
            match reader.read_event()? {
                quick_xml::events::Event::Start(element)
                | quick_xml::events::Event::Empty(element) => {
                    assert_ne!(element.name().as_ref(), b"device")
                }
                quick_xml::events::Event::Eof => break,
                _ => {}
            }
        }
        let installed = output.join(format!("qubes/appvms/{role}/root.img"));
        assert_eq!(fs::read(&installed)?, fs::read(&image)?);
        assert!(installed.metadata()?.blocks() * 512 < installed.metadata()?.len());
        assert_eq!(
            output
                .join(format!("qubes/appvms/{role}/private.img"))
                .metadata()?
                .len(),
            32 * 1024 * 1024
        );
        assert_eq!(
            fs::read_link(output.join(format!(
                "pool-selections/domains/{role}-runtime-store/current"
            )))?,
            Path::new("generations/1")
        );
        let again = common::run(
            Command::new(&executable).arg(config).arg(pool).arg(output),
            None,
        )?;
        assert!(!again.status.success());
        assert!(String::from_utf8_lossy(&again.stderr).contains("must not already exist"));
    }
    Ok(())
}
