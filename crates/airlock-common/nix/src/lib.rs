//! Shared Nix types, validation and runtime support for Airlock applications.
//!
//! Airlock separates application and build VMs from dom0, the administrative
//! host. Qubes qrexec supplies policy-controlled calls between these domains.
//! A Nix system closure is an immutable system artifact plus its dependencies.
//! Source review binds a proposed commit and dependency selection to the deployed
//! baseline; a deployment plan describes its VM effects and reboot requirement.
//!
//! Parsed records describe data; they do not authenticate its sender. In
//! particular, the checked workflow in [`review`] is not a replacement for dom0's
//! protected approval state or Qubes qrexec policy. Role-specific runtime
//! executables use those existing services and keep observation read-only.
//!
//! The default API supports validation and observation. Only the controller needs
//! the `job-writer` feature for [job::JobSnapshot] transitions. The
//! `build-publication` feature provides receipts and request validation.
//! The `source-archive` feature adds Git archive transport to `runtime`.
//! Enabling `artifacts` adds both features, Nix inventory queries, packing
//! and artifact transfer.
//! Cargo unifies features, so only runtime authorization can grant permission.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod command;

/// Failures kept structured until the command or wire boundary.
pub mod error;

/// Validated names and source digests shared across VM boundaries.
pub mod identity;

/// Sparse boot-image identity without transport or filesystem dependencies.
pub mod root_artifact;

/// Immutable Hermit executable identity and Xen PVH loader validation.
pub mod hermit_artifact;

/// Shared guest-admission claims and candidate bindings.
pub mod admission;

/// Content-bound offline configuration validation and administrative apply inputs.
pub mod configuration;

#[cfg(feature = "artifacts")]
pub mod artifact;

/// Reviewed build-output inventories using Nix's existing derivation and closure identities.
#[cfg(feature = "build-publication")]
pub mod build_cache;

/// Shared metadata for builder closure inputs packaged in an image.
pub mod builder_seed;

pub mod builder_store;

pub mod verification;

pub mod job;

pub mod review;

#[cfg(feature = "runtime")]
pub mod runtime;

pub mod state;

pub mod store_path;

pub mod flake_lock;

pub mod path_info;

mod wire;

pub use error::{Error, Result};
