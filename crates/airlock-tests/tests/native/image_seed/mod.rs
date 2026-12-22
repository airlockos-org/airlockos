//! Prepared image stores remain usable without source packages and keep host recovery independent.

use crate::{
    common::{self, store::Store},
    host_store::pe,
    storage_integrity::snapshot,
};
use anyhow::Result;
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::Command,
};

/// Own two prepared system variants sharing one immutable package and a private installed pool.
struct Seed {
    // Supplies inert EROFS indexing and the real native image/storage command.
    store: Store,
    // Authoritative per-variant declarations passed through the native JSON boundary.
    specs: Value,
    // Separately cacheable output describing the sealed pool.
    descriptors: PathBuf,
    // Final pool location, already reflected in generated metadata.
    installed: PathBuf,
}

impl Seed {
    /// Prepare sparse source files and two variants without evaluating or building a Nix system.
    fn new() -> Result<Self> {
        Self::create(false)
    }

    /// Optionally include distinct builder identities over the same union of immutable packages.
    fn create(builders: bool) -> Result<Self> {
        let store = Store::new()?;
        let root = store.temporary.path();
        let installed = root.join("installed-pool");
        let descriptors = root.join("descriptors");
        let root_source = format!("/nix/store/{hash}-root/root.img", hash = "d".repeat(32));
        let root_image = store.physical.join("d".repeat(32) + "-root/root.img");
        fs::create_dir_all(root_image.parent().unwrap())?;
        fs::copy(&store.root, &root_image)?;
        let mut specs = Vec::new();
        for (index, hash) in ["b", "c"].into_iter().enumerate() {
            let system = format!("/nix/store/{hash}-system", hash = hash.repeat(32));
            let package = store.physical.join(system.rsplit('/').next().unwrap());
            fs::create_dir(&package)?;
            fs::write(package.join("payload"), system.repeat(20))?;
            let closure = root.join(format!("closure-{index}"));
            fs::create_dir(&closure)?;
            fs::write(closure.join("manifest.json"), "{}")?;
            fs::write(
                closure.join("store-paths"),
                format!("{common}\n{system}\n", common = store.system),
            )?;
            specs.push(
                json!({"name": format!("variant-{index}"), "domain": "sys-gui-runtime-store", "system": system,
                "root_source": root_source, "kernel_name": "test-kernel", "closure_source": closure,
                "physical_store_root": store.physical}),
            );
        }

        if builders {
            let closure = root.join("builder-closure");
            fs::create_dir(&closure)?;
            let paths = [
                store.system.clone(),
                specs[0]["system"].as_str().unwrap().into(),
                specs[1]["system"].as_str().unwrap().into(),
            ];
            fs::write(closure.join("manifest.json"), "{}")?;
            fs::write(
                closure.join("store-paths"),
                format!("{paths}\n", paths = paths.join("\n")),
            )?;
            fs::write(
                closure.join("registration"),
                paths
                    .iter()
                    .map(|path| format!("{path}\n{hash}\n42\n\n0\n", hash = "0".repeat(64)))
                    .collect::<String>(),
            )?;
            for (index, role) in ["sys-ctrl", "usr-assistant"].into_iter().enumerate() {
                specs.push(json!({"name":role,"domain":format!("{role}-build-store"),"system":specs[index]["system"],"root_source":"","kernel_name":"","closure_source":closure,"physical_store_root":store.physical,"builder":true}));
            }
        }

        let seed = Self {
            store,
            specs: json!(specs),
            descriptors,
            installed,
        };
        seed.prepare(&seed.store.pool, &seed.descriptors)?;
        Ok(seed)
    }

    /// Produce both outputs with the same logical runtime location.
    fn prepare(&self, pool: &Path, descriptors: &Path) -> Result<()> {
        common::run(&mut self.prepare_command(pool, descriptors)?, None)?.checked()?;
        Ok(())
    }

    /// Allow an explicitly prepared real index tool at the same native command boundary.
    fn prepare_command(&self, pool: &Path, descriptors: &Path) -> Result<Command> {
        let path = self.store.temporary.path().join("specs.json");
        fs::write(&path, serde_json::to_vec(&self.specs)?)?;
        let mut command = self.store.command(&["image", "prepare-pool"]);
        command
            .arg(pool)
            .arg(descriptors)
            .arg(path)
            .arg(&self.installed)
            .env(
                "AIRLOCK_TEST_EROFS_CALLS",
                self.store.temporary.path().join("indexes.jsonl"),
            );
        Ok(command)
    }

    /// Run the same fragment, index and segment tools that supply a cached guest seed.
    fn cache(&self, real_mkfs: Option<&std::ffi::OsStr>) -> Result<PathBuf> {
        let root = self.store.temporary.path().join("artifact-cache");
        fs::create_dir(&root)?;
        let mut fragments = BTreeMap::new();
        let mut closures = Vec::new();
        for spec in self.specs.as_array().unwrap() {
            let paths: Vec<String> = fs::read_to_string(
                Path::new(spec["closure_source"].as_str().unwrap()).join("store-paths"),
            )?
            .lines()
            .map(str::to_owned)
            .collect();
            for logical in &paths {
                if fragments.contains_key(logical) {
                    continue;
                }
                let name = Path::new(logical).file_name().unwrap();
                let directory = root.join(name);
                airlock_nix_core::artifact::cache::pack(
                    logical,
                    &self.store.physical.join(name),
                    &directory,
                )?;
                fragments.insert(logical.clone(), directory);
            }
            closures.push(paths);
        }
        let tool = common::binary("AIRLOCK_STORE_CACHE_BIN", "airlock-store-cache");
        let mut indexes = Vec::new();
        for (number, paths) in closures.iter().enumerate() {
            let input = root.join(format!("index-{number}.json"));
            fs::write(
                &input,
                serde_json::to_vec(
                    &paths
                        .iter()
                        .map(|path| (path, &fragments[path]))
                        .collect::<BTreeMap<_, _>>(),
                )?,
            )?;
            let index = root.join(format!("index-{number}"));
            common::run(
                Command::new(&tool)
                    .arg("index")
                    .arg(&input)
                    .arg(&index)
                    .arg(
                        real_mkfs
                            .unwrap_or(self.store.temporary.path().join("mkfs.erofs").as_os_str()),
                    ),
                None,
            )?
            .checked()?;
            indexes.push(index);
        }
        let fragment_list = root.join("fragments.json");
        let path_sets = root.join("closures.json");
        fs::write(&fragment_list, serde_json::to_vec(&fragments)?)?;
        fs::write(&path_sets, serde_json::to_vec(&closures)?)?;
        let plan = common::json(
            self.store
                .command(&["image", "plan-segments"])
                .arg(fragment_list)
                .arg(path_sets)
                .arg(
                    self.store
                        .temporary
                        .path()
                        .join("builder-closure/registration"),
                ),
            None,
        )?;
        let segmenter = common::binary("AIRLOCK_STORE_SEGMENT_BIN", "airlock-store-segment");
        let mut segments = Vec::new();
        for (number, members) in plan.as_array().unwrap().iter().enumerate() {
            let input = root.join(format!("segment-{number}.json"));
            let blob = root.join(format!("segment-{number}.blob"));
            let selected: Vec<_> = members
                .as_array()
                .unwrap()
                .iter()
                .map(|path| (path, &fragments[path.as_str().unwrap()]))
                .collect();
            fs::write(&input, serde_json::to_vec(&selected)?)?;
            common::run(Command::new(&segmenter).arg(input).arg(&blob), None)?.checked()?;
            segments.push(json!({"members":members, "blob":blob}));
        }

        let manifest = root.join("manifest.json");
        fs::write(
            &manifest,
            serde_json::to_vec(
                &json!({"schema":"airlock.image-cache.v2","fragments":fragments,"indexes":indexes,"segments":segments}),
            )?,
        )?;
        Ok(manifest)
    }

    /// Install the sealed pool and remove all source packages before boot-adoption assertions.
    fn install(&self) -> Result<()> {
        fs::rename(&self.store.pool, &self.installed)?;
        fs::remove_dir_all(&self.store.physical)?;
        Ok(())
    }

    /// Bind runtime adoption to the selected variant's exact identity and devices.
    fn request(&self, index: usize) -> Value {
        let spec = &self.specs[index];
        json!({"artifact": self.descriptors.join(format!("variant-{index}")),
            "source": self.descriptors.join(format!("variant-{index}")), "pool_root": self.installed,
            "domain": "sys-gui", "system": spec["system"], "root": spec["root_source"], "kernel": "test-kernel",
            "device": "/dev/xvde", "blob_device": "/dev/xvdf", "mountpoint": "/nix/store", "view_backend": "erofs-objectmap"})
    }

    /// Use the real prepared descriptor verifier and keep rejection diagnostics for corruption cases.
    fn verify(&self, request: &Value) -> Result<airlock_vm_service::support::Output> {
        common::run(
            &mut self
                .store
                .command(&["image", "verify-prepared", "--request", "-"]),
            Some(serde_json::to_vec(request)?),
        )
    }

    /// Fully validate stored bytes independently from the cheaper trusted-image boot-adoption check.
    fn outputs(&self) -> Result<airlock_vm_service::support::Output> {
        common::run(
            self.store
                .command(&["image", "verify-outputs"])
                .arg(&self.installed)
                .arg(&self.descriptors),
            None,
        )
    }
}

mod artifacts;

mod host;

/// Execute the actual image-validation hook prefix against a valid pool, then corrupt metadata despite a cached success receipt.
pub(super) fn validation_hook(pre_vm: &str, check: &str) -> Result<()> {
    let seed = Seed::new()?;
    seed.install()?;
    let (prefix, remainder) = pre_vm
        .split_once(check)
        .ok_or_else(|| anyhow::anyhow!("image validation command missing from build hook"))?;
    assert!(!remainder.trim().is_empty());
    let quote = airlock_tests::process::quote;
    let checker = format!(
        "{service} storage image verify-outputs {pool} {descriptors}",
        service = quote(seed.store.service.to_str().unwrap()),
        pool = quote(seed.installed.to_str().unwrap()),
        descriptors = quote(seed.descriptors.to_str().unwrap())
    );
    let script = format!("{prefix}{checker}\necho ASSEMBLY_REACHED\n");
    let execute = || -> Result<airlock_vm_service::support::Output> {
        common::run(
            std::process::Command::new("bash").args(["-e", "-c", &script]),
            None,
        )
    };
    let success = execute()?.checked()?;
    assert!(String::from_utf8_lossy(&success).contains("ASSEMBLY_REACHED"));
    fs::write(
        seed.descriptors.join("cached-validation.json"),
        "{\"status\":\"passed\"}",
    )?;
    let metadata = fs::read_dir(seed.installed.join("objects/blob-metadata"))?
        .next()
        .unwrap()?
        .path();
    fs::write(metadata, "{}")?;
    let failed = execute()?;
    assert!(!failed.status.success());
    assert!(!String::from_utf8_lossy(&failed.stdout).contains("ASSEMBLY_REACHED"));
    Ok(())
}

mod runtime;
