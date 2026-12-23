//! Shared machine records and planning used by authoring and dom0.
//! Optional offline checks compare installed artifacts with machine declarations.

#![warn(missing_docs)]
#![forbid(unsafe_code)]

pub mod model;

pub mod lock_status;

#[cfg(feature = "controller-job")]
pub mod controller_job;

/// Shared storage observations captured from Qubes.
pub mod qubes_snapshot;

pub mod boot;

#[cfg(feature = "installed-checks")]
pub mod installed;

pub mod development;

pub mod planning;

pub mod relationships;

pub mod inspection;

pub mod services;

pub mod host_store;

pub mod gpu;

/// Read-only input transport evidence shared by the host and GUI guest.
pub mod input;

pub mod settings;
