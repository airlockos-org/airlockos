//! Standalone examples use the same diff and fingerprint rules as Git reviews.

use super::{Entry, PlanDocument, Review, ReviewMaterial, Revision, change, digest};
use serde::Serialize;

impl Review {
    /// Return synthetic review data covering multiple files, separated hunks and deployment effects.
    pub fn demo() -> Self {
        let examples = [
            (
                "src/personal.rs",
                include_str!("../../examples/diff-context/usr-home.before.rs"),
                include_str!("../../examples/diff-context/usr-home.after.rs"),
            ),
            (
                "src/media.rs",
                "",
                r#"//! Declare an isolated media VM.

use airlock_config::model::{AuthoringError, GiB, Isolated, Vm, VmHandle};

/// Keep media playback separate from the networked personal workspace.
pub fn media() -> Result<VmHandle<Isolated>, AuthoringError> {
    Vm::isolated("usr-media", GiB(8))
}
"#,
            ),
            (
                "src/browser.rs",
                r#"//! Select the personal VM's browser package.

/// Return the target package attribute for browser installation.
pub fn browser_package() -> &'static str {
    "firefox"
}
"#,
                "",
            ),
            (
                "src/controller.rs",
                r#"//! Select controller memory for the machine declaration.

use airlock_config::model::{Memory, MiB};

/// Reserve fixed memory for controller builds.
pub fn memory() -> Memory {
    Memory::Fixed(MiB(8192))
}
"#,
                r#"//! Select controller memory for the machine declaration.

use airlock_config::model::{Memory, MiB};

/// Reserve fixed memory for controller builds.
pub fn memory() -> Memory {
    Memory::Fixed(MiB(12288))
}
"#,
            ),
            (
                "src/policy.rs",
                r#"//! Declare explicit Qubes permissions for controller operations.

/// Return the policy lines installed by the host component.
pub fn rules() -> &'static [&'static str] {
    &["airlock.Ctrl.MachineControl +status sys-ctrl dom0 allow"]
}
"#,
                r#"//! Declare explicit Qubes permissions for controller operations.

/// Return the policy lines installed by the host component.
pub fn rules() -> &'static [&'static str] {
    &[
        "airlock.Ctrl.MachineControl +status sys-ctrl dom0 allow",
        "qubes.OpenURL * usr-home @dispvm ask",
    ]
}
"#,
            ),
        ];
        let mut files: Vec<_> = examples
            .into_iter()
            .map(|(path, before, after)| {
                let old = Entry {
                    mode: "100644".into(),
                    oid: digest(before.as_bytes()),
                };
                let new = Entry {
                    mode: "100644".into(),
                    oid: digest(after.as_bytes()),
                };
                change(
                    path.into(),
                    (!before.is_empty()).then_some(&old),
                    (!after.is_empty()).then_some(&new),
                    before.into(),
                    after.into(),
                    None,
                )
            })
            .collect();
        files.sort_by(|left, right| left.path.cmp(&right.path));

        #[derive(Serialize)]
        struct DemoPlan {
            /// Lifecycle changes shown in the example.
            plan: DemoEffects,
            /// Example state displayed alongside the changes.
            phase: &'static str,
            /// Marks the supplied plan as demonstration data.
            example: bool,
        }

        #[derive(Serialize)]
        struct DemoEffects {
            /// VMs with configuration changes.
            changed: [&'static str; 3],
            /// VMs stopped during the example.
            stop: [&'static str; 2],
            /// VMs started during the example.
            start: [&'static str; 3],
            /// The example retires no VMs.
            retire: [&'static str; 0],
            /// The example restores no VMs.
            restore: [&'static str; 0],
            /// The example does not require a reboot.
            host_reboot_required: bool,
        }

        let plan = DemoPlan {
            plan: DemoEffects {
                changed: ["sys-ctrl", "usr-home", "usr-media"],
                stop: ["usr-home", "sys-ctrl"],
                start: ["sys-ctrl", "usr-home", "usr-media"],
                retire: [],
                restore: [],
                host_reboot_required: false,
            },
            phase: "prepared",
            example: true,
        };
        let original =
            serde_json::value::to_raw_value(&plan).expect("the embedded plan is serializable");
        let deployment = PlanDocument::decode(original, "example-candidate", None)
            .expect("the embedded plan is valid");

        ReviewMaterial {
            schema: "airlock.ctrl-local-review.v1",
            mode: "demo",
            repository: None,
            baseline: Revision {
                commit: "example-baseline".into(),
                subject: "Current configuration · example".into(),
            },
            candidate: Revision {
                commit: "example-candidate".into(),
                subject: "Update desktop applications, preferences and controller GUI · example"
                    .into(),
            },
            lock_hash: None,
            files,
            deployment: Some(deployment),
        }
        .bind()
        .expect("the embedded review is serializable")
    }
}
