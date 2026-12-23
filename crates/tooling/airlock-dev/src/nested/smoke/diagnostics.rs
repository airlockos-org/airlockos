//! Guest diagnostics cannot replace the result or streams of a local attempt.

use super::*;

/// Copy diagnostics without replacing a meaningful skipped result with a stale previous receipt.
pub(super) fn collect(context: &Context) {
    for (args, name) in [
        (
            vec!["systemctl", "--failed", "--no-legend"],
            "vm-gui-failed-units.log",
        ),
        (
            vec![
                "journalctl",
                "-b",
                "--no-pager",
                "-n",
                "320",
                "-u",
                "qubesd",
                "-u",
                "qubes-core",
                "-u",
                "libvirtd",
                "-u",
                "qubes-db-dom0",
                "-u",
                "qubes-qrexec-policy-daemon",
                "-u",
                "airlock-qubes-store-init",
                "-u",
                "airlock-setup-config",
            ],
            "vm-gui-journal.log",
        ),
        (vec!["qvm-ls"], "vm-gui-qvm-ls.log"),
    ] {
        if let Ok(output) = context.remote(&args) {
            let _ = support::atomic(&context.logs.join(name), output.as_bytes());
        }
    }
    for (source, name) in evidence::DIAGNOSTICS {
        if !scenario::owns(name) && (!name.ends_with(".json") || !context.logs.join(name).exists())
        {
            context.collect(source, name);
        }
    }
    // Enumerate diagnostic files with an upstream primitive; selection and concatenation stay native.
    if let Ok(paths) = context.remote(&[
        "sudo",
        "-n",
        "find",
        "/var/log/airlock",
        "-maxdepth",
        "1",
        "-type",
        "f",
        "-name",
        "config-apply-*-build-*.log",
        "-o",
        "-type",
        "f",
        "-name",
        "nix-closure-domain-*",
    ]) {
        let mut details = String::new();
        for path in paths
            .lines()
            .filter(|path| path.starts_with("/var/log/airlock/") && !path.contains('\0'))
        {
            if let Ok(text) = context.remote(&["sudo", "-n", "cat", path]) {
                details.push_str(&format!("== {path} ==\n{text}\n"));
            }
        }
        let _ = support::atomic(
            &context.logs.join("vm-gui-build-and-closure-details.log"),
            details.as_bytes(),
        );
    }
}
