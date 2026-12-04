//! The shared Nix store exposed to a native Linux VM.

#![allow(
    clippy::redundant_static_lifetimes,
    reason = "Verus generates accessor signatures that require explicit return lifetimes"
)]

use vstd::prelude::*;

verus! {

/// Sharing protocol for the immutable closure.
pub const MODE: &'static str = "shared-closure";

/// Guest block device containing EROFS filesystem metadata.
pub const DEVICE: &'static str = "/dev/xvde";

/// Guest block device containing the package bytes referenced by the metadata.
pub const BLOB_DEVICE: &'static str = "/dev/xvdf";

/// Mountpoint of the combined filesystem inside the guest.
pub const MOUNTPOINT: &'static str = "/nix/store";

/// Backend that exposes EROFS metadata and a mapped external-data volume.
pub const BACKEND: &'static str = "erofs-objectmap";

/// Filesystem read by the guest from the metadata device.
pub const FILESYSTEM: &'static str = "erofs";

/// Whether the declared layout is the supported native guest layout.
pub open spec fn supported_spec(
    mode: Seq<char>, device: Seq<char>, blob_device: Seq<char>, mountpoint: Seq<char>,
    backend: Seq<char>,
) -> bool {
    mode == MODE@ && device == DEVICE@ && blob_device == BLOB_DEVICE@
        && mountpoint == MOUNTPOINT@ && backend == BACKEND@
}

/// Check the complete guest layout before selecting or attaching a store.
pub fn supported(mode: &str, device: &str, blob_device: &str, mountpoint: &str, backend: &str)
    -> (matches: bool)
    ensures matches == supported_spec(mode@, device@, blob_device@, mountpoint@, backend@),
{
    mode == MODE && device == DEVICE && blob_device == BLOB_DEVICE
        && mountpoint == MOUNTPOINT && backend == BACKEND
}

} // verus!
