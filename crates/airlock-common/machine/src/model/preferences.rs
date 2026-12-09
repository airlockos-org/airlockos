//! Preserve Qubes property overrides while decoding the flags Airlock uses for boot.

use super::{VmReference, journal::present};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

/// Guest property overrides shared by setup, readiness, and deployment planning.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
pub struct GuestPreferences {
    /// Explicit autostart setting. A present null is a Qubes property reset.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub autostart: Option<BootFlag>,
    /// Explicit network-provider setting. A present null is a Qubes property reset.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub provides_network: Option<BootFlag>,
    /// Qubes provider overrides consumed by authoring and dependency planning.
    #[serde(flatten)]
    pub references: GuestReferences,
    /// Named Qubes kernel override. An explicit null clears the override.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    kernel: Option<KernelPreference>,
    /// Linux command line. A present null resets the Qubes override.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    kernelopts: Option<KernelPreference>,
    /// Xen virtualization mode selected for this guest. A present null resets the property.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    virt_mode: Option<Option<String>>,
    /// Number of virtual CPUs assigned to the guest. A present null resets the property.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    vcpus: Option<Option<u64>>,
    /// Startup RAM allocation in MiB. A present null resets the property.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    memory: Option<Option<u64>>,
    /// Maximum RAM allocation in MiB. A present null resets the property.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    maxmem: Option<Option<u64>>,
    /// Explicit keyboard layout or reset owned by the Qubes declaration.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    keyboard_layout: Option<KernelPreference>,
    /// Other Qubes properties forwarded to their owning adapters without losing values.
    #[serde(flatten)]
    other: BTreeMap<String, Value>,
}

/// One stored boot flag. Preserve older declarations for planning and comparison.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(untagged)]
pub enum BootFlag {
    /// Concrete preference used by boot and planning.
    Boolean(bool),
    /// Explicit Qubes reset.
    Reset,
    /// Legacy values retained for exact comparison, without enabling the flag.
    Legacy(Value),
}

impl BootFlag {
    fn boolean(&self) -> Option<bool> {
        match self {
            Self::Boolean(value) => Some(*value),
            Self::Reset | Self::Legacy(_) => None,
        }
    }
}

/// Text or reset of a Qubes kernel selection or command-line override.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(untagged)]
pub enum KernelPreference {
    /// Explicit selection or command line, including an empty override.
    Text(
        /// Preference text as stored by Qubes.
        String,
    ),
    /// Explicit reset to the Qubes default.
    Reset,
    /// Unusable override retained for exact topology comparison.
    Invalid(
        /// Original value, preserved until an operation interprets it.
        Value,
    ),
}

impl KernelPreference {
    fn text(&self) -> Option<&str> {
        match self {
            Self::Text(text) => Some(text),
            Self::Reset | Self::Invalid(_) => None,
        }
    }

    /// Return the explicit command line or report an unsupported override.
    pub fn command_line(&self) -> Result<Option<&str>> {
        match self {
            Self::Text(text) => Ok(Some(text)),
            Self::Reset => Ok(None),
            Self::Invalid(_) => anyhow::bail!("kernelopts must be a string or null"),
        }
    }
}

/// Declared launch properties for a Hermit guest. The topology checks their application limits.
pub struct HermitBoot<'a> {
    /// Xen virtualization mode selected for this guest.
    pub(super) virt_mode: &'a str,
    /// Number of virtual CPUs assigned at boot.
    pub(super) vcpus: u64,
    // Startup RAM allocation in MiB.
    memory: u64,
    /// Maximum RAM in MiB. Native guests have a fixed allocation.
    pub(super) maxmem: u64,
}

impl HermitBoot<'_> {
    /// Return the declared memory allocation in MiB.
    pub fn memory_mib(&self) -> u64 {
        self.memory
    }
}

impl GuestPreferences {
    /// Require the account selected by Qubes, including any boot-mode override, to agree
    /// with the primary account read from the guest system.
    pub fn check_guest_account(
        &self,
        features: &super::GuestFeatures,
        account: &str,
    ) -> Result<()> {
        let user = self
            .other
            .get("default_user")
            .and_then(Value::as_str)
            .context("missing Qubes default_user")?;
        ensure!(
            !user.is_empty()
                && user != "root"
                && user
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_-+,.".contains(&b)),
            "invalid unprivileged Qubes default_user {user:?}"
        );
        let bootmode = self
            .other
            .get("bootmode")
            .filter(|v| !v.is_null())
            .map(|mode| mode.as_str().context("invalid Qubes bootmode"))
            .transpose()?;
        features.check_boot_account(bootmode, user)?;
        ensure!(
            account == user,
            "Qubes default_user {user} differs from the guest's primary account {account:?}"
        );
        Ok(())
    }

    /// Select a declared boolean for planning. A reset supplies no autostart decision.
    pub fn autostart(&self) -> Option<bool> {
        self.autostart.as_ref().and_then(BootFlag::boolean)
    }

    /// Check whether the declaration explicitly enables network-provider behavior.
    pub fn provides_network(&self) -> bool {
        self.provides_network.as_ref().and_then(BootFlag::boolean) == Some(true)
    }

    /// Return the named Qubes kernel override when the guest supplies text.
    pub fn kernel_name(&self) -> Option<&str> {
        self.kernel.as_ref().and_then(KernelPreference::text)
    }

    /// Return a command-line override after checking its shape.
    pub fn kernel_options(&self) -> Result<Option<&str>> {
        Ok(self
            .kernelopts
            .as_ref()
            .map(KernelPreference::command_line)
            .transpose()?
            .flatten())
    }

    /// Update the existing Linux command line while checking its baseline system binding.
    pub(super) fn rewrite_kernel_system(&mut self, previous: &str, new: &str) -> Result<()> {
        let Some(options) = self.kernel_options()? else {
            return Ok(());
        };
        let mut tokens: Vec<_> = options.split_whitespace().map(str::to_owned).collect();
        let systems: Vec<_> = tokens
            .iter()
            .filter_map(|token| token.strip_prefix("airlock.system="))
            .collect();
        ensure!(
            systems.is_empty() || systems == [previous],
            "baseline guest boot system differs from topology"
        );
        for token in &mut tokens {
            if token.starts_with("airlock.system=") {
                *token = format!("airlock.system={new}");
            }
        }
        self.kernelopts = Some(KernelPreference::Text(tokens.join(" ")));
        Ok(())
    }

    /// Decode the Hermit launch properties used to validate the topology and its executable.
    pub fn hermit_boot(&self) -> Result<HermitBoot<'_>> {
        ensure!(
            self.kernel_name() == Some(""),
            "Hermit requires an empty Qubes kernel override"
        );
        Ok(HermitBoot {
            virt_mode: self
                .virt_mode
                .as_ref()
                .and_then(Option::as_deref)
                .context("Hermit requires virt_mode")?,
            vcpus: self.vcpus.flatten().context("Hermit requires vcpus")?,
            memory: self.memory.flatten().context("Hermit requires memory")?,
            maxmem: self.maxmem.flatten().context("Hermit requires maxmem")?,
        })
    }

    /// Whether the declaration owns the keyboard setting, including an explicit reset.
    pub fn owns_keyboard_layout(&self) -> bool {
        self.keyboard_layout.is_some()
    }

    /// Decode an optional setup declaration and reject non-boolean legacy overrides.
    /// Setup accepts a null property reset or an omitted preference map.
    pub fn for_setup<'de, D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Option<Self>, D::Error> {
        let prefs = Option::<Self>::deserialize(deserializer)?;
        if let Some(prefs) = &prefs {
            for (name, setting) in prefs.flags() {
                if matches!(setting, Some(BootFlag::Legacy(_))) {
                    return Err(serde::de::Error::custom(format!(
                        "invalid boot preference: {name}"
                    )));
                }
            }
        }
        Ok(prefs)
    }

    /// Require concrete boot flags wherever they are used to verify completed startup.
    pub fn check_readiness(&self) -> Result<()> {
        for (name, setting) in self.flags() {
            ensure!(
                setting.is_none_or(|value| value.boolean().is_some()),
                "invalid boot preference: {name}"
            );
        }
        Ok(())
    }

    fn flags(&self) -> [(&'static str, Option<&BootFlag>); 2] {
        [
            ("autostart", self.autostart.as_ref()),
            ("provides_network", self.provides_network.as_ref()),
        ]
    }

    /// Detect removal of a previous override. An explicit reset retains its field.
    pub(crate) fn retains(&self, prior: &Self) -> bool {
        (prior.autostart.is_none() || self.autostart.is_some())
            && (prior.provides_network.is_none() || self.provides_network.is_some())
            && (prior.kernel.is_none() || self.kernel.is_some())
            && (prior.kernelopts.is_none() || self.kernelopts.is_some())
            && (prior.virt_mode.is_none() || self.virt_mode.is_some())
            && (prior.vcpus.is_none() || self.vcpus.is_some())
            && (prior.memory.is_none() || self.memory.is_some())
            && (prior.maxmem.is_none() || self.maxmem.is_some())
            && (!prior.owns_keyboard_layout() || self.owns_keyboard_layout())
            && self.references.retains(&prior.references)
            && prior.other.keys().all(|key| self.other.contains_key(key))
    }
}

/// A dependency-bearing Qubes property. Malformed values remain visible until
/// the relationship interpreter knows whether the setting is effective.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(transparent)]
pub struct ProviderReference(
    // Omission can inherit. A declared null explicitly clears the provider.
    #[serde(deserialize_with = "present")] Option<DeclaredProvider>,
);

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(untagged)]
enum DeclaredProvider {
    /// Provider in the existing Qubes reference syntax.
    Reference(VmReference),
    /// A legacy non-provider string retained for conservative reference checks.
    UnrecognizedName(String),
    /// Exact unsupported value, preserved for equality and rejected when used.
    Invalid(Value),
}

impl From<VmReference> for ProviderReference {
    fn from(value: VmReference) -> Self {
        Self((!value.is_inherited()).then_some(DeclaredProvider::Reference(value)))
    }
}

impl ProviderReference {
    /// Distinguish an omitted override from an explicit value or reset.
    pub fn is_inherited(&self) -> bool {
        self.0.is_none()
    }

    /// Return the validated wire form without resolving host defaults.
    pub fn reference(&self) -> Result<&VmReference> {
        match &self.0 {
            None => Ok(&VmReference::Inherit),
            Some(DeclaredProvider::Reference(value)) => Ok(value),
            Some(DeclaredProvider::UnrecognizedName(_) | DeclaredProvider::Invalid(_)) => {
                anyhow::bail!("invalid VM provider reference")
            }
        }
    }

    /// Return a string claim for legacy reference inventories. Callers decide
    /// whether to accept special tokens and must check a claimed target.
    pub fn string_claim(&self) -> Result<Option<&str>> {
        match &self.0 {
            Some(DeclaredProvider::UnrecognizedName(value)) => Ok(Some(value)),
            _ => Ok(self.reference()?.as_deref()),
        }
    }
}

/// Local provider overrides used by runtime and machine authoring.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
pub struct GuestReferences {
    /// VM responsible for displaying this guest's windows.
    #[serde(default, skip_serializing_if = "ProviderReference::is_inherited")]
    pub guivm: ProviderReference,
    /// VM supplying audio for this guest.
    #[serde(default, skip_serializing_if = "ProviderReference::is_inherited")]
    pub audiovm: ProviderReference,
    /// Disposable-VM provider override.
    #[serde(default, skip_serializing_if = "ProviderReference::is_inherited")]
    pub dispvm: ProviderReference,
    /// Default disposable used by services within the guest.
    #[serde(default, skip_serializing_if = "ProviderReference::is_inherited")]
    pub default_dispvm: ProviderReference,
}

impl GuestReferences {
    fn retains(&self, prior: &Self) -> bool {
        [
            (&self.guivm, &prior.guivm),
            (&self.audiovm, &prior.audiovm),
            (&self.dispvm, &prior.dispvm),
            (&self.default_dispvm, &prior.default_dispvm),
        ]
        .into_iter()
        .all(|(after, before)| before.is_inherited() || !after.is_inherited())
    }
}

/// The host providers inherited by guests without local overrides.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
pub struct HostReferences {
    /// VM from which dom0 reads the clock.
    #[serde(default, skip_serializing_if = "ProviderReference::is_inherited")]
    pub clockvm: ProviderReference,
    /// Default network provider.
    #[serde(default, skip_serializing_if = "ProviderReference::is_inherited")]
    pub default_netvm: ProviderReference,
    /// Default template backing template-based VMs.
    #[serde(default, skip_serializing_if = "ProviderReference::is_inherited")]
    pub default_template: ProviderReference,
    /// Default graphical display provider.
    #[serde(default, skip_serializing_if = "ProviderReference::is_inherited")]
    pub default_guivm: ProviderReference,
    /// Default audio provider.
    #[serde(default, skip_serializing_if = "ProviderReference::is_inherited")]
    pub default_audiovm: ProviderReference,
    /// Default disposable provider inherited by either guest disposable setting.
    #[serde(default, skip_serializing_if = "ProviderReference::is_inherited")]
    pub default_dispvm: ProviderReference,
    /// Disposable VM used for management operations.
    #[serde(default, skip_serializing_if = "ProviderReference::is_inherited")]
    pub management_dispvm: ProviderReference,
    /// VM responsible for the host update path.
    #[serde(default, skip_serializing_if = "ProviderReference::is_inherited")]
    pub updatevm: ProviderReference,
}

impl HostReferences {
    /// Enumerate named Qubes references shared by validation and scoped boot.
    pub fn declarations(&self) -> [(&'static str, &ProviderReference); 8] {
        [
            ("clockvm", &self.clockvm),
            ("default_audiovm", &self.default_audiovm),
            ("default_dispvm", &self.default_dispvm),
            ("default_guivm", &self.default_guivm),
            ("default_netvm", &self.default_netvm),
            ("default_template", &self.default_template),
            ("management_dispvm", &self.management_dispvm),
            ("updatevm", &self.updatevm),
        ]
    }
}

/// Machine-wide Qubes settings with the inherited providers decoded separately.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
pub struct HostPreferences {
    /// Default providers interpreted by the dependency planner.
    #[serde(flatten)]
    pub references: HostReferences,
    /// Default named Qubes kernel. Explicit null clears the default override.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    default_kernel: Option<KernelPreference>,
    /// Other Qubes defaults passed through to their owning adapters.
    #[serde(flatten)]
    other: BTreeMap<String, Value>,
}

impl HostPreferences {
    /// Return the name of the default Qubes kernel when given as text.
    pub fn default_kernel_name(&self) -> Option<&str> {
        self.default_kernel
            .as_ref()
            .and_then(KernelPreference::text)
    }

    pub(crate) fn retains(&self, prior: &Self) -> bool {
        self.references
            .declarations()
            .into_iter()
            .zip(prior.references.declarations())
            .all(|((_, after), (_, before))| before.is_inherited() || !after.is_inherited())
            && (prior.default_kernel.is_none() || self.default_kernel.is_some())
            && prior.other.keys().all(|key| self.other.contains_key(key))
    }

    // Keep the conservative retirement check for other, schema-flexible Qubes defaults.
    pub(crate) fn string_claims(&self) -> impl Iterator<Item = &str> {
        self.references
            .declarations()
            .into_iter()
            .filter_map(|(_, value)| value.string_claim().ok().flatten())
            .chain(self.default_kernel_name())
            .chain(self.other.values().filter_map(Value::as_str))
    }
}
