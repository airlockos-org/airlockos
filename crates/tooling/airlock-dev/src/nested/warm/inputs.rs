//! Publish manifests only after checking the source of every guest bind mount.

use super::*;

#[derive(Serialize)]
pub(super) struct InputSync {
    /// Whether configuration inputs were made available to the warm VM.
    synced: bool,
    /// Runtime destination of the normalized manifest and input mounts.
    remote_path: String,
    /// System configuration destination for the same inputs.
    system_path: String,
    /// Whole store objects owning the input source paths.
    pub(super) sources: BTreeSet<StorePath>,
    /// Exact evaluated source artifacts used as mount sources.
    inputs: BTreeMap<String, StoreArtifact>,
}

impl InputSync {
    pub(super) fn prepare(context: &Context, inputs_enabled: bool) -> Result<Self> {
        let mut input_sources = BTreeSet::new();
        let inputs = if inputs_enabled {
            let evaluated: EvaluatedInputs = evaluate(
                context,
                "airlock.configInputs",
                "vm-gui-current-config-inputs.json",
            )?;
            let inputs = ConfigurationInputs::from(evaluated);
            input_sources.extend(inputs.inputs.values().map(StoreArtifact::object));
            context.save("vm-gui-current-config-inputs-manifest.json", &inputs)?;
            inputs.inputs
        } else {
            BTreeMap::new()
        };
        let remote_inputs = setting(
            "AIRLOCK_NESTED_WARM_CONFIG_INPUTS_PATH",
            "/run/airlock-warm/config-inputs",
        );
        let system_inputs = setting(
            "AIRLOCK_NESTED_WARM_CONFIG_INPUTS_SYSTEM_PATH",
            "/etc/airlock/config-inputs",
        );

        Ok(Self {
            synced: inputs_enabled,
            remote_path: remote_inputs,
            system_path: system_inputs,
            sources: input_sources,
            inputs,
        })
    }

    /// Invalidate both projections first. A partial update must never retain
    /// a previous manifest over a mixture of old and new bind mounts.
    pub(super) fn install(&self, context: &Context) -> Result<()> {
        if !self.synced {
            return Ok(());
        }
        let directories = [&self.remote_path, &self.system_path];
        for dir in directories {
            context.remote(&["sudo", "-n", "mkdir", "-p", "--", dir])?;
            context.remote(&[
                "sudo",
                "-n",
                "rm",
                "-f",
                "--",
                &format!("{dir}/manifest.json"),
            ])?;
            context.remote(&["sudo", "-n", "sync", "--", dir])?;
        }
        for dir in directories {
            for (name, source) in &self.inputs {
                bind(context, dir, name, source)?;
            }
        }
        let manifest = context
            .logs
            .join("vm-gui-current-config-inputs-manifest.json");
        for dir in directories {
            install(context, &manifest, &format!("{dir}/manifest.json"))?;
        }
        Ok(())
    }
}

/// mountpoint returns 32 specifically for an existing non-mount. Other errors
/// (including losing the guest) must stop the replacement.
fn mounted(context: &Context, destination: &str) -> Result<bool> {
    let reply = process::run(
        context
            .connection(false)?
            .arg(support::join(&["mountpoint", "-q", "--", destination])),
        None,
        Some(Duration::from_secs(30)),
    )?;
    mount_status(reply.status.code())
}

fn mount_status(code: Option<i32>) -> Result<bool> {
    match code {
        Some(0) => Ok(true),
        Some(32) => Ok(false),
        _ => anyhow::bail!("guest mountpoint probe failed ({code:?})"),
    }
}

fn bind(context: &Context, dir: &str, name: &str, source: &StoreArtifact) -> Result<()> {
    let destination = format!("{dir}/{name}");
    let kind = context.remote(&[
        "sudo",
        "-n",
        "find",
        "-H",
        dir,
        "-mindepth",
        "1",
        "-maxdepth",
        "1",
        "-name",
        name,
        "-printf",
        "%y",
    ])?;
    match kind.as_str() {
        "" => (),
        "l" => {
            context.remote(&["sudo", "-n", "rm", "--", &destination])?;
        }
        "d" | "f" => {
            if mounted(context, &destination)? {
                context.remote(&["sudo", "-n", "umount", "--", &destination])?;
                ensure!(
                    !mounted(context, &destination)?,
                    "stacked warm input mounts"
                );
            }
            if kind == "f" {
                context.remote(&["sudo", "-n", "rm", "--", &destination])?;
            }
        }
        _ => anyhow::bail!("unexpected warm input at {destination}"),
    }
    context.remote(&["sudo", "-n", "mkdir", "-p", "--", &destination])?;
    context.remote(&[
        "sudo",
        "-n",
        "mount",
        "--bind",
        source.as_str(),
        &destination,
    ])?;
    ensure!(mounted(context, &destination)?, "missing warm input mount");
    context.remote(&["sudo", "-n", "test", source.as_str(), "-ef", &destination])?;
    Ok(())
}

#[test]
fn transport_errors_never_look_like_absent_mounts() -> Result<()> {
    assert!(mount_status(Some(0))?);
    assert!(!mount_status(Some(32))?);
    for status in [None, Some(1), Some(255)] {
        assert!(mount_status(status).is_err());
    }
    Ok(())
}
