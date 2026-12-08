//! Select fallback block devices after decoding the kernel arguments shared with dom0.

pub(super) use airlock_boot_core::linux::GuestBoot as BootConfig;

/// Use only the selected device when supplied. Older boot lines retain ordered discovery.
pub(super) fn devices(config: &BootConfig) -> impl Iterator<Item = &str> {
    const FALLBACK: &[&str] = &[
        "/dev/xvde",
        "/dev/xvdf",
        "/dev/xvdg",
        "/dev/xvdh",
        "/dev/xvdi",
        "/dev/xvdj",
        "/dev/xvdk",
        "/dev/xvdl",
        "/dev/vde",
        "/dev/vdf",
        "/dev/vdg",
        "/dev/vdh",
        "/dev/sde",
        "/dev/sdf",
        "/dev/sdg",
        "/dev/sdh",
    ];

    let fallback = if config.device.is_none() {
        FALLBACK
    } else {
        &[]
    };
    config
        .device
        .as_deref()
        .into_iter()
        .chain(fallback.iter().copied())
}

#[cfg(test)]
mod tests {
    use super::{BootConfig, devices};

    /// Defaults and overrides preserve the kernel interface, including first-match and empty-value behavior.
    #[test]
    fn kernel_options_preserve_device_selection() {
        let default = BootConfig::parse("quiet airlock.system=/nix/store/system").unwrap();
        assert_eq!(default.blob_device, "/dev/xvdf");
        assert_eq!(default.format, "erofs");
        assert_eq!(devices(&default).next(), Some("/dev/xvde"));

        let explicit = BootConfig::parse(
            "airlock.system=/nix/store/first airlock.system=/nix/store/second \
             airlock.storedev=/dev/vdg airlock.storeblobdev=/dev/vdh airlock.storefmt=other",
        )
        .unwrap();
        assert_eq!(explicit.system, "/nix/store/first");
        assert_eq!(explicit.blob_device, "/dev/vdh");
        assert_eq!(explicit.format, "other");
        let candidates: Vec<_> = devices(&explicit).collect();
        assert_eq!(candidates, ["/dev/vdg"]);

        let empty = BootConfig::parse(
            "airlock.system=/nix/store/system airlock.storedev= airlock.storeblobdev=",
        )
        .unwrap();
        assert_eq!(devices(&empty).next(), Some("/dev/xvde"));
        assert!(empty.blob_device.is_empty());
        for invalid in ["", "airlock.system=", "airlock.system=/other/system"] {
            assert!(BootConfig::parse(invalid).is_err());
        }
    }
}
