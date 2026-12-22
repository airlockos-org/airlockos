//! Construct immutable launcher records alongside the services that own each operation.
//! Arguments are separate Nix values, including deferred package paths and user settings.

use airlock_build::{Application, native};
use rusix::interop::raw::{NixRepresentation, NixValue};

/// Only launchers that actually use the VM service should pull in its package.
pub(crate) fn service(pkgs: &NixValue) -> NixValue {
    Application::VmService
        .build(pkgs, &native::workspace(pkgs))
        .as_expression()
}

/// Preserve the package dependency when appending an executable or library path.
pub(crate) fn path(package: NixValue, suffix: &str) -> NixValue {
    NixValue::concat_text([package.to_text(), suffix.into()])
}

/// A fixed invocation. Forwarding caller arguments requires an explicit opt-in.
pub(crate) struct Launch {
    /// Immutable package path or system wrapper.
    program: NixValue,
    /// Fixed arguments before any caller-supplied arguments.
    args: NixValue,
    /// Allow the caller to append arguments.
    forward: bool,
    /// Replace these environment variables.
    env: Vec<(&'static str, NixValue)>,
    /// Keep inherited values after these prefixes.
    prefix: Vec<(&'static str, NixValue)>,
    /// Optional qrexec source restriction.
    caller: Option<&'static str>,
    /// Reject a nonempty qrexec service argument.
    empty_argument: bool,
}

impl Launch {
    pub(crate) fn new(program: NixValue, args: impl IntoIterator<Item = NixValue>) -> Self {
        Self {
            program,
            args: NixValue::list(args),
            forward: false,
            env: vec![],
            prefix: vec![],
            caller: None,
            empty_argument: false,
        }
    }

    pub(crate) fn vm(service: NixValue, args: impl IntoIterator<Item = NixValue>) -> Self {
        Self::new(path(service, "/bin/airlock-vm-service"), args)
    }

    pub(crate) fn optional(mut self, option: NixValue) -> Self {
        self.args = NixValue::concat_lists([
            self.args,
            NixValue::if_else(
                option.clone().equals(""),
                NixValue::list([]),
                NixValue::list([option]),
            ),
        ]);
        self
    }

    pub(crate) fn append(mut self, argument: &str) -> Self {
        self.args = NixValue::concat_lists([self.args, NixValue::list([argument.into()])]);
        self
    }

    pub(crate) fn forward_args(mut self) -> Self {
        self.forward = true;
        self
    }

    pub(crate) fn set(mut self, name: &'static str, value: NixValue) -> Self {
        self.env.push((name, value));
        self
    }

    pub(crate) fn prefix(mut self, name: &'static str, value: NixValue) -> Self {
        self.prefix.push((name, value));
        self
    }

    pub(crate) fn only_from(mut self, caller: &'static str) -> Self {
        self.caller = Some(caller);
        self
    }

    pub(crate) fn empty_service_argument(mut self) -> Self {
        self.empty_argument = true;
        self
    }

    pub(crate) fn contract(self) -> NixValue {
        let mut fields = vec![
            ("program", self.program),
            ("args", self.args),
            ("inherit_args", self.forward.into()),
        ];
        if !self.env.is_empty() {
            fields.push(("env", NixValue::record(self.env)));
        }
        if !self.prefix.is_empty() {
            fields.push(("prefix_env", NixValue::record(self.prefix)));
        }
        if let Some(caller) = self.caller {
            fields.push(("callers", NixValue::list([caller.into()])));
        }
        if self.empty_argument {
            fields.push(("empty_service_argument", true.into()));
        }
        NixValue::record(fields)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    #[ignore = "requires the Nix evaluator"]
    fn launcher_preserves_literal_arguments_and_rpc_restrictions() {
        let restricted = Launch::vm("/service".into(), ["input-initialization".into()])
            .only_from("dom0")
            .empty_service_argument()
            .contract();
        let wrapper = Launch::new("/launcher".into(), ["one argument".into()])
            .optional("".into())
            .optional("--pinned".into())
            .append("--")
            .forward_args()
            .set("PATH", "/fixed".into())
            .prefix("PYTHONPATH", "/extra".into())
            .contract();
        let config = rusix::Config::new()
            .set_dynamic("restricted", restricted)
            .set_dynamic("wrapper", wrapper);
        let expression = crate::compile(config).unwrap();
        let output = std::process::Command::new("nix")
            .args(["eval", "--offline", "--json", "--expr", &expression.source])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap(),
            json!({
                "restricted": {"program":"/service/bin/airlock-vm-service", "args":["input-initialization"],
                    "inherit_args":false, "callers":["dom0"], "empty_service_argument":true},
                "wrapper":{"program":"/launcher", "args":["one argument","--pinned","--"],
                    "inherit_args":true, "env":{"PATH":"/fixed"}, "prefix_env":{"PYTHONPATH":"/extra"}}
            })
        );
    }
}
