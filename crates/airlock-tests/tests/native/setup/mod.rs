//! Exercise the production setup command with native property reads and inert Qubes command peers.

mod image_handoff;

use crate::common::{self, peers::Peers};
use anyhow::{Context, Result};
use serde_json::{Value, json};
use std::{
    fs,
    os::unix::fs::{PermissionsExt, symlink},
    process::Command,
};

/// A topology, observed Qubes state and private policy/log paths for one setup scenario.
struct Setup {
    // Owns command peers and all mutable files without touching a live Qubes installation.
    peers: Peers,
    // Desired declaration serialized again before each operation.
    topology: Value,
}

/// Match Qubes' command-line rendering of primitive preference and service values.
fn text(value: &Value) -> String {
    match value {
        Value::Null => "none".into(),
        Value::Bool(true) => "True".into(),
        Value::Bool(false) => "False".into(),
        Value::String(value) => value.clone(),
        value => value.to_string(),
    }
}

/// An otherwise empty topology makes each scenario's policy decisions explicit.
fn topology() -> Value {
    json!({"schema":"airlock.qubes-topology.v1","templates":{},"kernels":{},
        "domains":{},"prefs":{},"qrexec_policy":{"rules":[]}})
}

/// Declare an ordinary VM without changing the architecture or selecting another VM by accident.
fn domain(label: &str, netvm: Value) -> Value {
    json!({"class":"StandaloneVM","template":null,"label":label,"netvm":netvm,
        "prefs":{"autostart":false},"features":{},"services":{},"devices":{"pci":[]}})
}

impl Setup {
    /// Configure literal upstream command replies and isolate every writable setup path.
    fn new(topology: Value, live: Value, globals: Value) -> Result<Self> {
        let mut peers = Peers::new()?;
        peers.native_dom0();
        for name in ["logs", "policy.d", "state", "vm-kernels"] {
            fs::create_dir(peers.path(name))?;
        }
        fs::write(peers.path("capabilities"), "control_d\n")?;
        fs::write(
            peers.path("qubes.xml"),
            "<qubes><properties/><domains/></qubes>",
        )?;

        let mut names = String::from("dom0\n");
        let mut states = String::from("dom0|Running\n");
        let mut classes = String::from("dom0|AdminVM\n");
        let mut preferences = Vec::new();
        let mut features = Vec::new();
        let mut services = Vec::new();
        for (name, vm) in live.as_object().context("observed domains")? {
            features.extend(root_features(name));
            names.push_str(&format!("{name}\n"));
            states.push_str(&format!(
                "{name}|{state}\n",
                state = vm["state"].as_str().unwrap_or("Halted")
            ));
            classes.push_str(&format!(
                "{name}|{class}\n",
                class = vm["class"].as_str().unwrap_or("StandaloneVM")
            ));
            for (field, rules, service) in [
                ("prefs", &mut preferences, false),
                ("features", &mut features, false),
                ("services", &mut services, true),
            ] {
                if let Some(values) = vm[field].as_object() {
                    for (key, value) in values {
                        let value = if service {
                            if value == true {
                                "on".into()
                            } else {
                                "off".into()
                            }
                        } else {
                            text(value)
                        };
                        rules.push(json!({"args":[name,key],"stdout":format!("{value}\n")}));
                    }
                }
            }
        }
        for (file, contents) in [("names", names), ("states", states), ("classes", classes)] {
            fs::write(peers.path(file), contents)?;
        }
        peers.rules(
            "qvm-ls",
            json!([
                {"args":["--raw-data","--fields","NAME","--no-spinner"],"stdout_file":"names"},
                {"args":["--raw-data","--fields","NAME,STATE","--no-spinner"],"stdout_file":"states"},
                {"args":["--raw-data","--fields","NAME,CLASS","--no-spinner"],"stdout_file":"classes"}
            ]),
        )?;
        for (name, mut rules) in [
            ("qvm-prefs", preferences),
            ("qvm-features", features),
            ("qvm-service", services),
        ] {
            rules.push(json!({"argc":2,"exit":1}));
            rules.push(json!({"argc":3}));
            peers.rules(name, json!(rules))?;
        }
        let mut rules = Vec::new();
        for (key, value) in globals.as_object().context("observed global preferences")? {
            rules.push(json!({"args":[key],"stdout":format!("{value}\n", value=text(value))}));
        }
        rules.extend([json!({"argc":1,"exit":1}), json!({"argc":2})]);
        peers.rules("qubes-prefs", json!(rules))?;
        for name in [
            "qvm-create",
            "qvm-template-postprocess",
            "qvm-volume",
            "qvm-device",
            "systemctl",
            "airlock-dom0-service",
            // Recovery-route observation belongs to this fixture, never the workstation's NIC.
            "ip",
        ] {
            peers.rules(name, json!([{}]))?;
        }
        let launcher = peers.path("bin/airlock-setup-config");
        // Keep the writable executable descriptor in the copy process. A
        // concurrently forked fixture must never inherit it from the test runner.
        common::run(
            Command::new("cp")
                .arg(common::binary("AIRLOCK_EXEC_BIN", "airlock-exec"))
                .arg(&launcher),
            None,
        )?
        .checked()?;
        fs::write(
            peers.path("bin/airlock-setup-config.json"),
            serde_json::to_vec(&json!({
                "program": common::binary("AIRLOCK_DOM0_BIN", "airlock-dom0-service"),
                "args": ["setup-config", "run", "--script", "@self@"]
            }))?,
        )?;
        Ok(Self { peers, topology })
    }

    /// Build a native command using only fixture-local state and explicitly supplied native tools.
    fn command(&self, mode: &str) -> Result<Command> {
        fs::write(
            self.peers.path("topology.json"),
            serde_json::to_vec(&self.topology)?,
        )?;
        let mut command = self
            .peers
            .command(self.peers.path("bin/airlock-setup-config"))?;
        command
            .arg(mode)
            .arg("--topology")
            .arg(self.peers.path("topology.json"))
            .env(
                "AIRLOCK_DOM0_SERVICE",
                self.peers.path("bin/airlock-dom0-service"),
            )
            .env("AIRLOCK_LOG_DIR", self.peers.path("logs"))
            .env("AIRLOCK_QUBES_POLICY_DIR", self.peers.path("policy.d"))
            .env("AIRLOCK_XEN_CAPABILITIES", self.peers.path("capabilities"))
            .env("AIRLOCK_QUBES_XML", self.peers.path("qubes.xml"))
            .env("AIRLOCK_SYSTEM_STATE_DIR", self.peers.path("state"))
            .env("AIRLOCK_NIX_ROOT", self.peers.path("nix-root"))
            .env_remove("AIRLOCK_USE_HOST_NIX_STORE")
            .env("AIRLOCK_QUBES_KERNEL_BASE", self.peers.path("vm-kernels"))
            .env("AIRLOCK_DOM0_NETWORK_PCI_DEVICES", "")
            .env("AIRLOCK_DOM0_DEFAULT_ROUTE_PCI_DEVICES", "")
            .env_remove("AIRLOCK_STAGED_GENERATIONS")
            .env_remove("AIRLOCK_SETUP_CONFIG_STATUS_DEVICE");
        Ok(command)
    }

    /// Invoke the local Rust reconciler with the same isolated paths as its setup adapter.
    fn domain_command(&self, name: &str) -> Result<Command> {
        let setup = self.command("--apply")?;
        let mut command = self.peers.command("airlock-dom0-service")?;
        for (name, value) in setup.get_envs() {
            if let Some(value) = value {
                command.env(name, value);
            } else {
                command.env_remove(name);
            }
        }
        command
            .args(["setup-config", "configure-domain", "--topology"])
            .arg(self.peers.path("topology.json"))
            .arg("--script")
            .arg(self.peers.path("bin/airlock-setup-config"))
            .args([name, "--apply"]);
        Ok(command)
    }

    /// Require successful setup and read its public result rather than matching implementation text.
    fn run(&self, mode: &str) -> Result<Value> {
        self.peers.run(&mut self.command(mode)?)?;
        self.result()
    }

    /// Read the same result consumed by startup and deployment verification.
    fn result(&self) -> Result<Value> {
        self.peers.read("logs/setup-config.json")
    }
}

mod reconcile;

mod policy;

mod startup;

mod native;

mod completion;

/// Model the Qubes extension's start prohibition for both existing and newly created VMs.
fn root_features(name: &str) -> [Value; 3] {
    let marker = format!("root-import-{name}");
    let pending = airlock_deployment_core::storage::root_import::PENDING;
    [
        json!({"prefix":[name,"airlock-root-import"],"argc":3,"write":{&marker:pending}}),
        json!({"prefix":[name,"airlock-root-installed"],"argc":3,"write":{&marker:""}}),
        json!({"args":[name,"prohibit-start"],"exists":marker,"stdout_file":marker}),
    ]
}
