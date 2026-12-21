//! Authenticate a Hermit executable at admission and immediately before Xen loads it.
//! These checks supply evidence; only the existing deployment plan grants start authority.

#![warn(missing_docs)]
#![forbid(unsafe_code)]

use airlock_dom0_state as state;
use airlock_nix_core::hermit_artifact::{AuthorityMode, Descriptor, NetworkAttachment};
use anyhow::{Context, Result, ensure};
use std::{fs, io::Read, os::unix::fs::MetadataExt, path::Path};

pub use airlock_dom0_storage::verify_hermit as verify;

mod execution;
mod network;
mod xml;

pub use execution::clipboard::{endpoint, endpoint_for};
pub use execution::evidence::{parameter_observation, ready};
pub use execution::{
    NetworkBoot, control_boot_matches, network_boot_matches, parameters_for_boot, preparing,
    preparing_with_authority, preparing_with_network, running_network_boot, started, stopped,
};
pub use network::{NetworkContract, matching_generation, network_contract};
pub use xml::{boot_xml, boot_xml_with_authority, boot_xml_with_network, boot_xml_with_scratch};
