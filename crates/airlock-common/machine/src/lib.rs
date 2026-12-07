//! Shared machine records and pure planning used by authoring and dom0.
//! These operations describe intended effects; they perform no observation or activation.

#![warn(missing_docs)]
#![forbid(unsafe_code)]

pub mod model;

pub mod lock_status;

#[cfg(feature = "controller-job")]
pub mod controller_job;

/// Shared storage observations captured from Qubes.
pub mod qubes_snapshot;

pub mod boot;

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
