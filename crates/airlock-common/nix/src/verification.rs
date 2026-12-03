//! Pinned Verus release and executable identity shared by build tooling.

/// Checked-in Verus toolchain, archive, and source identities.
#[derive(serde::Deserialize)]
pub struct VerusPin {
    /// Release identity checked against the executable before verification.
    pub version: String,
    /// Upstream source identity, independent of the human-readable version.
    pub commit: String,
    /// Exact rustup toolchain used by this Verus compiler.
    pub rust: String,
    /// Immutable release asset, shared with the Rust-authored Nix package.
    pub url: String,
    /// SHA-256 checked before any downloaded executable is unpacked or run.
    pub sha256: String,
}

/// Output of the Verus version probe.
#[derive(serde::Deserialize)]
pub struct VerusVersion {
    /// Identity reported by the prover executable.
    pub verus: VerusIdentity,
}

/// Version and upstream commit of one Verus executable.
#[derive(serde::Deserialize)]
pub struct VerusIdentity {
    /// Human-readable release.
    pub version: String,
    /// Exact upstream source identity.
    pub commit: String,
}
