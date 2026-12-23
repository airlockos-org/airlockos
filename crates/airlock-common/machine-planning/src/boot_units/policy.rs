//! Boot requirements selected from machine configuration, independent of the observed jobs.

use vstd::prelude::*;

verus! {

/// Build-worker capabilities selected by the machine's declared VM role.
#[derive(Clone, Copy)]
#[cfg_attr(all(feature = "wire", not(verus_keep_ghost)), derive(serde::Deserialize))]
pub enum WorkerRole {
    /// Interactive development VM with the Airlock CLI and persistent workspace.
    #[cfg_attr(all(feature = "wire", not(verus_keep_ghost)), serde(rename = "usr-assistant"))]
    Development,
    /// Controller that reviews changes and records authoritative deployment outcomes.
    #[cfg_attr(all(feature = "wire", not(verus_keep_ghost)), serde(rename = "sys-ctrl"))]
    Controller,
}

impl WorkerRole {
    /// Return the role identity used by the existing Qubes service and storage contracts.
    pub fn identity(self) -> &'static str {
        match self {
            Self::Development => "usr-assistant",
            Self::Controller => "sys-ctrl",
        }
    }
}

/// Machine options selected independently of the installed units being checked.
#[cfg_attr(all(feature = "wire", not(verus_keep_ghost)), derive(serde::Deserialize))]
#[cfg_attr(all(feature = "wire", not(verus_keep_ghost)), serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields))]
pub enum Policy {
    /// Physical dom0 starts from either the selected pool or the independent recovery store.
    Initrd {
        /// Recovery mounts its own read-only store instead of assembling a pool generation.
        recovery: bool,
        /// NixOS uses a separate closure lookup unit before switching root.
        find_closure: bool,
    },
    /// Dom0 boot services selected by the final machine configuration.
    Host {
        /// Prepare and recover boot attempts before starting Qubes.
        supervised: bool,
        /// Configure the machine topology at startup.
        setup: bool,
        /// Enable machine deployment and its automatic guest startup.
        deployment: bool,
        /// Start the physical graphical guest.
        desktop: bool,
        /// Gate the physical desktop on a working input connection.
        input: bool,
        /// Start network providers during boot.
        network: bool,
        /// Apply the deferred topology during boot.
        deferred: bool,
    },
    /// Linux guest, optionally running a local graphical login.
    Guest {
        /// Provide networking for downstream guests using the Linux firewall services.
        provider: bool,
        /// Build role whose persistent store must start with this guest.
        worker: Option<WorkerRole>,
        /// Start the physical display manager.
        desktop: bool,
        /// Start login on dom0's input-initialized handoff.
        input: bool,
    },
}

/// Canonical installed name of a systemd unit in the boot policy.
pub type UnitName = &'static str;

/// Service that publishes the selected pool view into the real root.
pub const POOL: UnitName = "airlock-host-store.service";

/// Recovery store mount generated from the packaged initrd fstab.
pub const RECOVERY_STORE: UnitName = "sysroot-nix-store.mount";

const SYSROOT: UnitName = "sysroot.mount";

const LOOKUP: UnitName = "initrd-find-nixos-closure.service";

/// Dom0 releases the second guest transaction by starting this target.
pub const INPUT_HANDOFF: UnitName = "airlock-input-initialized.target";

const AUTOSTART: UnitName = "airlock-machine-autostart.service";

const SETUP: UnitName = "airlock-setup-config.service";

const GUI: UnitName = "airlock-start-gui-gpu.service";

const DESKTOP: UnitName = "airlock-desktop-ready.service";

const FOREGROUND: UnitName = "airlock-foreground-ready.service";

const INPUT: UnitName = "airlock-gui-input-boot-ready.service";

const PREPARE: UnitName = "airlock-boot-attempt-prepare.service";

const NETWORK: UnitName = "airlock-start-network-providers.service";

const DEFERRED: UnitName = "airlock-setup-config-deferred.service";

/// Display manager held until the graphical handoff.
pub const LOGIN: UnitName = "display-manager.service";

const BASE_FIREWALL: UnitName = "qubes-iptables.service";

const ANTI_SPOOFING: UnitName = "qubes-antispoof.service";

const FORWARDING: UnitName = "qubes-network.service";

const CONTROLLER_STORE: UnitName = "airlock-sys-ctrl-build-store.service";

const DEVELOPMENT_STORE: UnitName = "airlock-usr-assistant-build-store.service";

const RW_INIT: UnitName = "airlock-qubes-rw-init.service";

const METADATA_DEVICE: UnitName = "dev-xvdg.device";

const DATA_DEVICE: UnitName = "dev-xvdh.device";

const INPUT_STARTUP: UnitName = "airlock-input-startup.service";

/// Jobs and dependency semantics required for one selected boot.
pub struct Requirements {
    /// Milestones that must actually receive a start job.
    units: Vec<UnitName>,
    /// Consumer and prerequisite that must be linked by both ordering and failure propagation.
    gates: Vec<(UnitName, UnitName)>,
    /// Services the consumer must start and wait for, but can stop during setup.
    restartable: Vec<(UnitName, UnitName)>,
}

impl Requirements {
    /// Complete set of required job names as collected by the policy.
    pub closed spec fn names(&self) -> Seq<UnitName> { self.units@ }

    /// Complete list of hard ordering constraints as collected by the policy.
    pub closed spec fn edges(&self) -> Seq<(UnitName, UnitName)> { self.gates@ }

    /// Required unit names in the selected startup transaction.
    pub fn units(&self) -> (names: &[UnitName])
        ensures names@ == self.names(),
    { self.units.as_slice() }

    /// Consumer and prerequisite pairs checked against the effective systemd relations.
    pub fn gates(&self) -> (pairs: &[(UnitName, UnitName)])
        ensures pairs@ == self.edges(),
    { self.gates.as_slice() }

    /// Ordered prerequisites whose shutdown must leave the consumer running.
    pub fn restartable(&self) -> (pairs: &[(UnitName, UnitName)])
        ensures pairs@ == self.restartable_edges(),
    { self.restartable.as_slice() }

    /// Required Wants and After edges without a corresponding hard dependency.
    pub closed spec fn restartable_edges(&self) -> Seq<(UnitName, UnitName)> { self.restartable@ }

    /// The worker starts its store only after private storage and both attached disks are ready.
    closed spec fn starts_store(&self, unit: UnitName) -> bool {
        self.units@.contains(unit) && self.gates@.contains((unit, RW_INIT))
            && self.gates@.contains((unit, METADATA_DEVICE)) && self.gates@.contains((unit, DATA_DEVICE))
    }

    /// Required milestones for the transaction triggered by dom0's input-ready signal.
    pub closed spec fn releases_login(&self) -> bool {
        self.units@.contains("graphical.target") && self.gates@.contains((LOGIN, INPUT_STARTUP))
    }
}

/// Add one conditional policy entry while preserving all earlier requirements.
fn require<T>(items: &mut Vec<T>, enabled: bool, item: T)
    ensures forall|x: T| #[trigger] final(items)@.contains(x) == (old(items)@.contains(x) || (enabled && x == item)),
{
    broadcast use vstd::seq_lib::lemma_seq_contains_after_push;
    if enabled { items.push(item); }
}

impl Policy {
    /// Programs invoked by dom0's generation and role-specific guest probes.
    pub fn probe_programs(&self) -> (names: Vec<UnitName>)
        ensures names@.contains("readlink") == matches!(self, Self::Guest { .. }),
            names@.contains("airlock-vm-service") == matches!(self, Self::Guest { worker: Some(_), .. } | Self::Guest { desktop: true, .. }),
            names@.contains("systemctl") == matches!(self, Self::Guest { provider: true, .. }),
    {
        let mut names = Vec::new();
        if let Self::Guest { worker, desktop, provider, .. } = self {
            require(&mut names, true, "readlink");
            require(&mut names, worker.is_some() || *desktop, "airlock-vm-service");
            require(&mut names, *provider, "systemctl");
        }
        names
    }

    /// Linux provider whose installed forwarding unit must use dom0's service marker.
    pub fn forwarding_unit(&self) -> (name: Option<UnitName>)
        ensures name == (if matches!(*self, Self::Guest { provider: true, .. }) { Some("qubes-network.service") } else { None }),
    {
        if matches!(self, Self::Guest { provider: true, .. }) { Some(FORWARDING) } else { None }
    }

    /// Required runtime jobs and hard ordering edges for this machine policy.
    pub closed spec fn satisfied(&self, r: Requirements) -> bool {
        match *self {
            Policy::Initrd { recovery, find_closure } => {
                let store = if recovery { RECOVERY_STORE } else { POOL };
                r.gates@.contains(("initrd.target", if find_closure { LOOKUP } else { store }))
                    && r.gates@.contains((store, SYSROOT))
                    && r.gates@.contains((if recovery { "initrd-fs.target" } else { "initrd-root-fs.target" }, store))
                    && (find_closure ==> r.gates@.contains((LOOKUP, store)))
            },
            Policy::Guest { desktop, input, provider, worker } =>
                r.units@.contains("qubes-qrexec-agent.service")
                && match worker {
                    Some(WorkerRole::Controller) => r.starts_store(CONTROLLER_STORE),
                    Some(WorkerRole::Development) => r.starts_store(DEVELOPMENT_STORE),
                    None => true,
                }
                && (desktop ==> r.units@.contains(if input { INPUT_STARTUP } else { LOGIN }))
                && (provider ==> r.units@.contains("qubes-firewall.service") && r.gates@.contains((BASE_FIREWALL, ANTI_SPOOFING))
                    && r.gates@.contains((FORWARDING, BASE_FIREWALL))),
            Policy::Host { supervised, setup, deployment, desktop, input, network, deferred } =>
                r.units@.contains("qubesd.service")
                && r.units@.contains("qubes-qrexec-policy-daemon.service")
                && r.gates@.contains(("qubesd.service", "airlock-qubes-store-init.service"))
                && (setup ==> r.restartable@.contains((SETUP, "qubesd.service")))
                && (deferred ==> r.restartable@.contains((DEFERRED, "qubesd.service")))
                && (setup && network ==> r.gates@.contains((NETWORK, SETUP)))
                && (setup && deferred ==> r.gates@.contains((DEFERRED, SETUP)))
                && (setup ==> r.units@.contains(SETUP))
                && (network ==> r.units@.contains(NETWORK))
                && (deferred ==> r.units@.contains(DEFERRED))
                && (supervised ==> r.gates@.contains(("qubesd.service", PREPARE))
                    && r.gates@.contains(("xenconsoled.service", PREPARE)))
                && (desktop ==> r.gates@.contains((GUI, SETUP)))
                && (desktop && input ==> r.gates@.contains((GUI, "airlock-input-boot-guard.service")))
                && (deployment && setup ==> r.gates@.contains((AUTOSTART, SETUP))
                    && (network ==> r.gates@.contains((AUTOSTART, NETWORK)))
                    && (deferred ==> r.gates@.contains((AUTOSTART, DEFERRED))))
                && (deployment && desktop ==> r.gates@.contains((AUTOSTART, DESKTOP))
                    && r.gates@.contains((DESKTOP, GUI))
                    && r.gates@.contains((DESKTOP, FOREGROUND))
                    && r.gates@.contains((FOREGROUND, GUI))
                    && (input ==> r.gates@.contains((DESKTOP, INPUT)) && r.gates@.contains((INPUT, GUI)))
                    && (deferred ==> r.gates@.contains((DEFERRED, DESKTOP)))
                    && (deferred && network ==> r.gates@.contains((NETWORK, DEFERRED)))),
        }
    }

    /// Capture the mandatory jobs and hard edges independently of the installed unit graph.
    pub fn startup(&self) -> (r: Requirements)
        ensures self.satisfied(r),
    {
        let mut required = Requirements { units: Vec::new(), gates: Vec::new(), restartable: Vec::new() };
        match *self {
            Self::Initrd { recovery, find_closure } => {
                let store = if recovery { RECOVERY_STORE } else { POOL };
                require(&mut required.gates, true, ("initrd.target", if find_closure { LOOKUP } else { store }));
                require(&mut required.gates, true, (store, SYSROOT));
                require(&mut required.gates, true, (if recovery { "initrd-fs.target" } else { "initrd-root-fs.target" }, store));
                require(&mut required.gates, find_closure, (LOOKUP, store));
            }
            Self::Guest { desktop, input, provider, worker } => {
                if let Some(role) = worker {
                    let store = match role {
                        WorkerRole::Controller => CONTROLLER_STORE,
                        WorkerRole::Development => DEVELOPMENT_STORE,
                    };
                    require(&mut required.units, true, store);
                    require(&mut required.gates, true, (store, RW_INIT));
                    require(&mut required.gates, true, (store, METADATA_DEVICE));
                    require(&mut required.gates, true, (store, DATA_DEVICE));
                }
                require(&mut required.units, provider, "qubes-firewall.service");
                require(&mut required.gates, provider, (BASE_FIREWALL, ANTI_SPOOFING));
                require(&mut required.gates, provider, (FORWARDING, BASE_FIREWALL));
                require(&mut required.units, true, "qubes-qrexec-agent.service");
                require(&mut required.units, desktop, if input { INPUT_STARTUP } else { LOGIN });
            }
            Self::Host { supervised, setup, deployment, desktop, input, network, deferred } => {
                require(&mut required.units, true, "qubesd.service");
                require(&mut required.units, true, "qubes-qrexec-policy-daemon.service");
                require(&mut required.units, setup, SETUP);
                require(&mut required.units, network, NETWORK);
                require(&mut required.units, deferred, DEFERRED);

                let gates = &mut required.gates;
                require(gates, true, ("qubesd.service", "airlock-qubes-store-init.service"));
                require(&mut required.restartable, setup, (SETUP, "qubesd.service"));
                require(&mut required.restartable, deferred, (DEFERRED, "qubesd.service"));
                require(gates, setup && network, (NETWORK, SETUP));
                require(gates, setup && deferred, (DEFERRED, SETUP));
                require(gates, supervised, ("qubesd.service", PREPARE));
                require(gates, supervised, ("xenconsoled.service", PREPARE));
                require(gates, desktop, (GUI, SETUP));
                require(gates, desktop && input, (GUI, "airlock-input-boot-guard.service"));

                let autostart = deployment && setup;
                require(gates, autostart, (AUTOSTART, SETUP));
                require(gates, autostart && network, (AUTOSTART, NETWORK));
                require(gates, autostart && deferred, (AUTOSTART, DEFERRED));

                let guarded = deployment && desktop;
                require(gates, guarded, (AUTOSTART, DESKTOP));
                require(gates, guarded, (DESKTOP, GUI));
                require(gates, guarded, (DESKTOP, FOREGROUND));
                require(gates, guarded, (FOREGROUND, GUI));
                require(gates, guarded && input, (DESKTOP, INPUT));
                require(gates, guarded && input, (INPUT, GUI));
                require(gates, guarded && deferred, (DEFERRED, DESKTOP));
                require(gates, guarded && deferred && network, (NETWORK, DEFERRED));
            }
        }
        required
    }

    /// A gated guest defers login until its input-ready transaction. That transaction
    /// must include graphical startup and the ordered login prerequisite.
    pub fn login_handoff(&self) -> (r: Option<Requirements>)
        ensures r.is_some() == matches!(*self, Self::Guest { desktop: true, input: true, .. }),
            r.is_some() ==> r.unwrap().releases_login(),
    {
        if matches!(self, Self::Guest { desktop: true, input: true, .. }) {
            Some(Requirements { units: vec!["graphical.target"], gates: vec![(LOGIN, INPUT_STARTUP)], restartable: Vec::new() })
        } else { None }
    }
}

}
