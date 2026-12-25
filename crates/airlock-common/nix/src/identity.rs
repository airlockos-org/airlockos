//! Names and digests validated before crossing review or storage boundaries.
//! Git commits identify source trees; lock-file hashes identify dependencies.

use crate::{Error, Result};
use serde::{Deserialize, Serialize};
use std::{fmt, str::FromStr};

/// UUID of a host boot, Qubes registration, or VM lifecycle observation.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String")]
pub struct BootId(
    /// Original UUID spelling retained for comparison with an independent observation.
    String,
);

impl BootId {
    /// Return the validated UUID text without changing its case or spelling.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for BootId {
    type Error = Error;

    fn try_from(value: String) -> Result<Self> {
        if value.len() == 36
            && value.bytes().enumerate().all(|(index, byte)| {
                if [8, 13, 18, 23].contains(&index) {
                    byte == b'-'
                } else {
                    byte.is_ascii_hexdigit()
                }
            })
        {
            Ok(Self(value))
        } else {
            Err(Error::InvalidField {
                field: "boot ID",
                expected: "UUID text",
            })
        }
    }
}

impl FromStr for BootId {
    type Err = Error;

    fn from_str(value: &str) -> Result<Self> {
        Self::try_from(value.to_owned())
    }
}

impl fmt::Display for BootId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

// Private strings and fallible serde conversions make validation apply to both
// Rust callers and JSON input. Equal-looking identities remain different types.
macro_rules! hex_identity {
    ($(#[$docs:meta])* $name:ident, $length:literal, $field:literal, $expected:literal) => {
        $(#[$docs])*
        #[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
        #[serde(try_from = "String", into = "String")]
        pub struct $name(
            /// Lowercase hexadecimal text validated to this identity's fixed length.
            String,
        );

        impl $name {
            /// Return the validated lowercase hexadecimal representation.
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl TryFrom<String> for $name {
            type Error = Error;

            fn try_from(value: String) -> Result<Self> {
                if value.len() == $length
                    && value
                        .bytes()
                        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
                {
                    Ok(Self(value))
                } else {
                    Err(Error::InvalidField {
                        field: $field,
                        expected: $expected,
                    })
                }
            }
        }

        impl FromStr for $name {
            type Err = Error;

            fn from_str(value: &str) -> Result<Self> {
                Self::try_from(value.to_owned())
            }
        }

        impl From<$name> for String {
            fn from(value: $name) -> Self {
                value.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str(&self.0)
            }
        }
    };
}

hex_identity!(
    /// Controller job identity used to correlate submission and worker feedback.
    JobId,
    32,
    "controller job ID",
    "32 lowercase hexadecimal characters"
);

hex_identity!(
    /// Protected source-review identity used when exchanging human decisions.
    ReviewId,
    64,
    "review ID",
    "64 lowercase hexadecimal characters"
);

hex_identity!(
    /// SHA-256 of the protected candidate and machine-state snapshot produced by planning.
    PreparedPlanId,
    64,
    "prepared plan ID",
    "64 lowercase hexadecimal characters (SHA-256)"
);

hex_identity!(
    /// SHA-256 of the protected intent to admit one candidate release's guest artifacts.
    CandidateAdmissionId,
    64,
    "candidate admission ID",
    "64 lowercase hexadecimal characters (SHA-256)"
);

hex_identity!(
    /// SHA-256 tree identity of the admitted bytes in a store object.
    TreeHash,
    64,
    "store object tree hash",
    "64 lowercase hexadecimal characters (SHA-256)"
);

hex_identity!(
    /// SHA-256 checksum of an exact file payload.
    FileHash,
    64,
    "file checksum",
    "64 lowercase hexadecimal characters (SHA-256)"
);

hex_identity!(
    /// Full SHA-1 Git commit identity; use it instead of a movable branch name.
    GitRevision,
    40,
    "Git revision",
    "40 lowercase hexadecimal characters (Git SHA-1)"
);

hex_identity!(
    /// SHA-256 of flake.lock, identifying the exact dependency selection.
    LockHash,
    64,
    "flake.lock hash",
    "64 lowercase hexadecimal characters (SHA-256)"
);

hex_identity!(
    /// Ordered set of top-level object names, independent of the content digests.
    InventoryHash,
    64,
    "store inventory",
    "64 lowercase hexadecimal characters (SHA-256)"
);

impl InventoryHash {
    /// Bind directory observations to admitted names. Content identity and
    /// authority still come from dom0's verified generation.
    pub fn of(names: &std::collections::BTreeSet<String>) -> Self {
        use sha2::{Digest, Sha256};
        let mut digest = Sha256::new();
        for name in names {
            digest.update(name.as_bytes());
            digest.update([0]);
        }
        Self(format!("{:x}", digest.finalize()))
    }
}

hex_identity!(
    /// SHA-256 identifying the admitted software closure, distinct from its dependency lock.
    ClosureHash,
    64,
    "closure hash",
    "64 lowercase hexadecimal characters (SHA-256)"
);

hex_identity!(
    /// SHA-256 of configuration artifact bytes exchanged with the offline validator.
    ConfigurationHash,
    64,
    "configuration content hash",
    "64 lowercase hexadecimal characters (SHA-256)"
);

hex_identity!(
    /// SHA-256 binding a human decision to the complete review material.
    ReviewFingerprint,
    64,
    "review fingerprint",
    "64 lowercase hexadecimal characters (SHA-256)"
);

hex_identity!(
    /// SHA-256 of deployed state, used to invalidate stale reviews.
    BaselineFingerprint,
    64,
    "baseline fingerprint",
    "64 lowercase hexadecimal characters (SHA-256)"
);

/// Qubes domain name accepted at protocol boundaries, including dom0.
///
/// Names begin with an ASCII letter and contain at most 31 ASCII letters,
/// digits, underscores, dots or hyphens. Use [`GuestName`] to exclude dom0.
///
/// ```
/// use airlock_nix_core::identity::VmName;
/// let name: VmName = "usr-home".parse()?;
/// assert_eq!(name.as_str(), "usr-home");
/// assert!("../usr-home".parse::<VmName>().is_err());
/// # Ok::<(), airlock_nix_core::Error>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct VmName(
    /// Validated Qubes name; 1–31 ASCII characters beginning with a letter.
    String,
);

impl VmName {
    /// Return the validated name without allocating or changing its spelling.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for VmName {
    type Error = Error;

    fn try_from(value: String) -> Result<Self> {
        // Match dom0's guest-admission DOMAIN grammar, rather than treating
        // arbitrary path components or command options as deployment names.
        if value
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphabetic)
            && value.len() <= 31
            && value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"_.-".contains(&byte))
        {
            Ok(Self(value))
        } else {
            Err(Error::InvalidField {
                field: "VM name",
                expected: "1–31 ASCII characters, starting with a letter; then letters, digits, underscores, dots or hyphens",
            })
        }
    }
}

impl FromStr for VmName {
    type Err = Error;

    fn from_str(value: &str) -> Result<Self> {
        Self::try_from(value.to_owned())
    }
}

impl From<VmName> for String {
    fn from(value: VmName) -> Self {
        value.0
    }
}

impl fmt::Display for VmName {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// A guest target cannot refer to the privileged dom0 administrative domain.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "VmName", into = "VmName")]
pub struct GuestName(
    /// Validated VM name with the privileged dom0 name excluded.
    VmName,
);

impl GuestName {
    /// Borrow the VM identity while retaining the guest-only validation.
    pub fn as_vm_name(&self) -> &VmName {
        &self.0
    }

    /// Return the validated guest name; it is never `dom0`.
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

impl TryFrom<VmName> for GuestName {
    type Error = Error;

    fn try_from(name: VmName) -> Result<Self> {
        if name.as_str() == "dom0" {
            return Err(Error::InvalidField {
                field: "guest target",
                expected: "a VM name other than dom0",
            });
        }

        Ok(Self(name))
    }
}

impl FromStr for GuestName {
    type Err = Error;

    fn from_str(value: &str) -> Result<Self> {
        Self::try_from(value.parse::<VmName>()?)
    }
}

impl From<GuestName> for VmName {
    fn from(value: GuestName) -> Self {
        value.0
    }
}

impl fmt::Display for GuestName {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(formatter)
    }
}

/// Guest storage identity, separate from a Qubes VM name.
///
/// A validated guest name is followed by `-runtime-store` or `-build-store`.
/// The suffix does not count toward Qubes' 31-character VM-name limit.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct StoreNamespace(
    /// Validated guest identity and storage-purpose suffix.
    String,
);

impl StoreNamespace {
    /// Borrow the complete storage identity, including its purpose suffix.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for StoreNamespace {
    type Error = Error;

    fn try_from(value: String) -> Result<Self> {
        let guest = value
            .strip_suffix("-runtime-store")
            .or_else(|| value.strip_suffix("-build-store"))
            .ok_or(Error::InvalidField {
                field: "store namespace",
                expected: "a guest name followed by -runtime-store or -build-store",
            })?;
        let _: GuestName = guest.parse()?;
        Ok(Self(value))
    }
}

impl FromStr for StoreNamespace {
    type Err = Error;

    fn from_str(value: &str) -> Result<Self> {
        Self::try_from(value.to_owned())
    }
}

impl From<StoreNamespace> for String {
    fn from(value: StoreNamespace) -> Self {
        value.0
    }
}

impl fmt::Display for StoreNamespace {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(formatter)
    }
}

/// Source tree and dependency selection that together identify a build input.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceIdentity {
    /// Git commit identifying the candidate source tree.
    pub revision: GitRevision,
    /// SHA-256 of flake.lock, binding the source to its dependency versions.
    pub lock_hash: LockHash,
}

#[cfg(test)]
mod tests {
    use super::{GuestName, StoreNamespace};

    /// Purpose suffixes extend storage identities without shortening valid VM names.
    #[test]
    fn storage_namespaces_validate_guest_and_purpose_separately() {
        let guest = "v".repeat(31);
        assert!(guest.parse::<GuestName>().is_ok());
        for suffix in ["-runtime-store", "-build-store"] {
            let name = format!("{guest}{suffix}");
            let namespace: StoreNamespace = name.parse().unwrap();
            assert_eq!(namespace.as_str(), name);
            assert_eq!(namespace.to_string(), name);
            let encoded = serde_json::to_string(&namespace).unwrap();
            assert_eq!(
                serde_json::from_str::<StoreNamespace>(&encoded).unwrap(),
                namespace
            );
        }
        for name in [
            "usr-home",
            "usr-home-store",
            "dom0-runtime-store",
            "../usr-home-runtime-store",
            "-runtime-store",
            &format!("v{guest}-runtime-store"),
        ] {
            assert!(name.parse::<StoreNamespace>().is_err(), "{name}");
            assert!(serde_json::from_value::<StoreNamespace>(serde_json::json!(name)).is_err());
        }
    }
}

/// Positive storage generation identifier; zero cannot name an admitted guest system.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct GenerationId(
    /// Positive storage generation number; zero is never a valid generation.
    std::num::NonZeroU64,
);

impl GenerationId {
    /// Return the positive numeric identity without converting through a wire string.
    pub fn get(self) -> u64 {
        self.0.get()
    }
}

impl FromStr for GenerationId {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        let value = s.parse::<u64>().map_err(|_| Error::InvalidField {
            field: "generation",
            expected: "a positive u64",
        })?;
        Self::try_from(value)
    }
}

impl fmt::Display for GenerationId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl TryFrom<u64> for GenerationId {
    type Error = Error;

    fn try_from(value: u64) -> Result<Self> {
        std::num::NonZeroU64::new(value)
            .map(Self)
            .ok_or(Error::InvalidField {
                field: "generation",
                expected: "a positive u64",
            })
    }
}
