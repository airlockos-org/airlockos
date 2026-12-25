//! Read-only commands available during a deployment. No caller supplies a
//! program, remote command string, environment, or arbitrary argument list.
use super::*;
use airlock_deployment_core::configuration::Kind;
use airlock_nix_core::identity::GuestName;

const NORMAL: Duration = Duration::from_secs(60);

/// Qrexec observation with fixed user, verb and payload.
#[derive(Clone, Copy)]
pub(crate) enum GuestProbe {
    /// Selected Linux system generation.
    Generation,
    /// Active immutable user profile, never accepted as a host-side store path.
    Applications,
    /// Instance continuity across GUI replacement.
    BootId,
    /// Guest-reported GUI daemon attachment.
    Reconnect,
    /// Health of the declared network provider.
    Network,
    /// Health of this guest's build store.
    Worker,
    /// Local login readiness.
    Desktop,
}

impl GuestProbe {
    pub(crate) fn payload(self, name: &GuestName) -> Cow<'static, str> {
        match self {
            Self::Generation => Cow::Borrowed(crate::readiness::LINUX_GENERATION),
            Self::Applications => Cow::Borrowed(
                "DEFAULT:/run/current-system/sw/bin/readlink /run/airlock-applications",
            ),
            Self::BootId => {
                Cow::Borrowed("user:/run/current-system/sw/bin/cat /proc/sys/kernel/random/boot_id")
            }
            Self::Reconnect => {
                Cow::Borrowed("user:/run/current-system/sw/bin/cat /run/qubes/gui-reconnect-status")
            }
            Self::Network => Cow::Borrowed(crate::readiness::PROVIDER_HEALTH),
            Self::Worker => Cow::Owned(crate::readiness::worker_command(name.as_str())),
            Self::Desktop => Cow::Borrowed(
                "root:/run/current-system/sw/bin/airlock-vm-service boot-health desktop",
            ),
        }
    }
}

fn setting_arguments(name: &str, key: &str) -> Result<[OsString; 2]> {
    ensure!(
        !name.is_empty() && !name.starts_with('-') && !key.is_empty() && !key.starts_with('-'),
        "invalid setting query"
    );
    Ok([name.into(), key.into()])
}

impl Runner {
    fn observe(&self, program: &str, args: &[&str], timeout: Duration) -> Result<String> {
        self.checked_output(
            program,
            &args.iter().map(OsString::from).collect::<Vec<_>>(),
            timeout,
            &[],
        )
    }

    pub(crate) fn vm_names(&self) -> Result<String> {
        self.observe(
            "qvm-ls",
            &["--raw-data", "--fields", "NAME", "--no-spinner"],
            NORMAL,
        )
    }

    pub(crate) fn registered_names(&self) -> Result<String> {
        self.observe("qvm-ls", &["--raw-list"], NORMAL)
    }

    pub(crate) fn power_states(&self) -> Result<String> {
        self.observe("qvm-ls", &["--raw-data", "--fields", "NAME,STATE"], NORMAL)
    }

    pub(crate) fn setup_power(&self) -> Result<String> {
        self.observe("qvm-ls", crate::setup_config::POWER_QUERY, NORMAL)
    }

    pub(crate) fn guest_state(
        &self,
        name: &GuestName,
        with_xid: bool,
        timeout: Duration,
    ) -> Result<String> {
        let fields = if with_xid {
            "NAME,STATE,XID"
        } else {
            "NAME,STATE"
        };
        self.observe(
            "qvm-ls",
            &["--raw-data", "--fields", fields, name.as_str()],
            timeout,
        )
    }

    pub(crate) fn gui_identity(&self, provider: &GuestName) -> Result<String> {
        self.observe(
            "qvm-ls",
            &["--raw-data", "--fields", "NAME,XID", provider.as_str()],
            NORMAL,
        )
    }

    pub(crate) fn xen_id(&self, name: &GuestName, timeout: Duration) -> Result<String> {
        self.observe("qvm-prefs", &[name.as_str(), "xid"], timeout)
    }

    pub(crate) fn running_guest(&self, name: &GuestName, timeout: Duration) -> Result<String> {
        self.observe("qvm-check", &["--running", name.as_str()], timeout)
    }

    pub(crate) fn running_xid(&self, name: &GuestName, timeout: Duration) -> Result<String> {
        self.observe(
            "qvm-ls",
            &["--raw-data", "--fields", "XID", name.as_str()],
            timeout,
        )
    }

    pub(crate) fn guest_probe(
        &self,
        name: &GuestName,
        probe: GuestProbe,
        timeout: Duration,
    ) -> Result<String> {
        self.observe(
            "qrexec-client",
            &["-d", name.as_str(), &probe.payload(name)],
            timeout,
        )
    }

    pub(crate) fn tags(&self, name: &GuestName) -> Result<String> {
        self.observe("qvm-tags", &[name.as_str(), "list"], NORMAL)
    }

    /// Keep direct admin observations in the attempt's evidence alongside supervised commands.
    pub(crate) fn admin_setting(
        &self,
        kind: Kind,
        name: &GuestName,
        key: &str,
    ) -> Result<Option<String>> {
        let start = Instant::now();
        let result = crate::qubes::settings::read(kind, name, key)
            .with_context(|| format!("read {program} {name} {key}", program = kind.program()));
        if self.deploying() {
            let record = serde_json::json!({
                "domain": name, "setting": kind.program(), "key": key,
                "value": result.as_ref().ok(),
                "error": result.as_ref().err().map(|e| format!("{e:#}")),
                "elapsed_seconds": start.elapsed().as_secs_f64(),
            });
            self.attempt()?.save_evidence("observation", &record)?;
        }
        result
    }

    pub(crate) fn setting(&self, kind: Kind, name: &str, key: &str) -> Result<Captured> {
        self.capture_inner(
            OsStr::new(kind.program()),
            &setting_arguments(name, key)?,
            NORMAL,
            &[],
        )
    }

    pub(crate) fn property(&self, name: &str, key: &str) -> Result<String> {
        Self::successful(
            OsStr::new("qvm-prefs"),
            self.setting(Kind::Property, name, key)?,
        )
    }

    pub(crate) fn feature(&self, name: &str, key: &str) -> Result<String> {
        Self::successful(
            OsStr::new("qvm-features"),
            self.setting(Kind::Feature, name, key)?,
        )
    }

    pub(crate) fn default_routes(&self) -> Result<String> {
        self.observe("ip", &["-o", "route", "show", "default"], NORMAL)
    }
}

#[test]
fn setting_queries_cannot_carry_options() {
    assert!(setting_arguments("app", "netvm").is_ok());
    for (vm, key) in [
        ("app", "--delete"),
        ("--reset", "key"),
        ("", "key"),
        ("app", ""),
    ] {
        assert!(setting_arguments(vm, key).is_err());
    }
}

#[test]
fn worker_probe_binds_the_typed_guest() -> Result<()> {
    let guest: GuestName = "sys-build".parse()?;
    assert_eq!(
        GuestProbe::Worker.payload(&guest),
        "root:/run/current-system/sw/bin/airlock-vm-service boot-health build-store --domain sys-build"
    );
    Ok(())
}
