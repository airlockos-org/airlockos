//! Fixed member names shared by the diagnostic receipt and the vault protocol.

use super::Generation;

/// Fixed compatibility artifact mapping, shared by receipts and deployment archives.
pub(super) const ARTIFACTS: &[(&str, &str, &str)] = &[
    ("topology", "config-apply-topology.json", "topology.json"),
    (
        "validated_topology",
        "config-apply-topology-validated.json",
        "validated-topology.json",
    ),
    ("system", "config-apply-system.json", "resolved-system.json"),
    (
        "validated_system",
        "config-apply-system-validated.json",
        "system.json",
    ),
    (
        "system_plan",
        "config-apply-system-plan.json",
        "system-plan.json",
    ),
    (
        "system_builds",
        "config-apply-system-builds.json",
        "system-builds.json",
    ),
    (
        "system_apply",
        Generation::System.receipt(),
        "system-apply.json",
    ),
    (
        "systemd_actions",
        "config-system-systemd-actions.json",
        "systemd-actions.json",
    ),
    (
        "template_builds",
        "config-apply-template-builds.json",
        "template-builds.json",
    ),
    (
        "nix_domain_builds",
        "config-apply-nix-domain-builds.json",
        "nix-domain-builds.json",
    ),
    (
        "nix_domain_materializations",
        "config-apply-nix-domain-materializations.json",
        "nix-domain-materializations.json",
    ),
    (
        "unsupported_domain_backends",
        "config-apply-unsupported-domain-backends.json",
        "unsupported-domain-backends.json",
    ),
    (
        "domain_references",
        "config-apply-domain-references.json",
        "domain-references.json",
    ),
    (
        "validation",
        "config-apply-validation.json",
        "validation.json",
    ),
    ("manifest", "config-apply-manifest.json", "manifest.json"),
    (
        "resolution",
        "config-apply-resolution.json",
        "resolution.json",
    ),
    ("archive", "config-archive.json", "archive.json"),
    ("setup", Generation::Setup.receipt(), "setup.json"),
];

/// Fixed diagnostic filenames retained with every deployment archive.
pub(super) const LOGS: &[(&str, &str, &str)] = &[
    (
        "command_log",
        "config-apply.commands.log",
        "apply.commands.log",
    ),
    (
        "archive_stdout",
        "config-apply-archive.stdout.log",
        "archive.stdout.log",
    ),
    (
        "archive_stderr",
        "config-apply-archive.stderr.log",
        "archive.stderr.log",
    ),
    (
        "setup_stdout",
        "config-apply-setup.stdout.log",
        "setup.stdout.log",
    ),
    (
        "setup_stderr",
        "config-apply-setup.stderr.log",
        "setup.stderr.log",
    ),
    (
        "template_build_log",
        "config-apply-template-builds.log",
        "template-builds.log",
    ),
    (
        "nix_domain_build_log",
        "config-apply-nix-domain-builds.log",
        "nix-domain-builds.log",
    ),
    (
        "system_build_log",
        "config-apply-system-builds.log",
        "system-builds.log",
    ),
    (
        "system_apply_log",
        "config-system-apply.log",
        "system-apply.log",
    ),
    (
        "profile_activation_log",
        "config-system-profile-activation.log",
        "profile-activation.log",
    ),
    (
        "host_system_activation_log",
        "config-system-host-activation.log",
        "host-system-activation.log",
    ),
    (
        "systemd_actions_log",
        "config-system-systemd-actions.log",
        "systemd-actions.log",
    ),
    ("clone_log", "config-apply-git-clone.log", "clone.log"),
    (
        "checkout_log",
        "config-apply-git-checkout.log",
        "checkout.log",
    ),
];
