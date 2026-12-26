//! Role capabilities constrain which relationships can be authored before registration.
use super::GiB;

/// PCI-owning network driver; may supply an uplink to another VM.
#[derive(Clone)]
pub struct NetworkDriver;

/// Firewall VM; may supply a filtered uplink to another VM.
#[derive(Clone)]
pub struct Firewall;

/// Personal application VM; may be the GUI's default application.
#[derive(Clone)]
pub struct Personal;

/// GUI session VM, connected to a personal application VM.
#[derive(Clone)]
pub struct Gui;

/// Build controller VM.
#[derive(Clone)]
pub struct Controller;

/// Interactive development VM.
#[derive(Clone)]
pub struct Assistant;

/// Command-line application VM.
#[derive(Clone)]
pub struct Command;

/// Application VM with no network connection and no implicit display provider.
#[derive(Clone)]
pub struct Isolated;

/// Keeps network-provider and GUI-client capabilities under the model's control.
mod sealed {
    /// Restricts network-capable roles to those provided by this model.
    pub trait NetworkRole {}

    impl NetworkRole for super::NetworkDriver {}

    impl NetworkRole for super::Firewall {}

    /// Limits display assignments to application roles, avoiding GUI startup cycles.
    pub trait GuiClient {}

    impl GuiClient for super::Personal {}

    impl GuiClient for super::Controller {}

    impl GuiClient for super::Assistant {}

    impl GuiClient for super::Command {}

    impl GuiClient for super::Isolated {}
}

/// Roles that may supply another VM's network connection.
pub trait ProvidesNetwork: sealed::NetworkRole {}

impl ProvidesNetwork for NetworkDriver {}

impl ProvidesNetwork for Firewall {}

/// Application roles that can use a GUI VM for display.
pub trait UsesGui: sealed::GuiClient {}

impl UsesGui for Personal {}

impl UsesGui for Controller {}

impl UsesGui for Assistant {}

impl UsesGui for Command {}

impl UsesGui for Isolated {}

/// Display transport selected when declaring a GUI VM.
#[derive(Clone, Copy)]
pub enum GuiDisplay {
    /// Forward the desktop to dom0 through Qubes GUI transport.
    Virtual,
    /// Render directly on the USB lab machine's assigned AMD GPU.
    PhysicalAmd,
}

/// Each role carries the settings it needs, rather than independent optional fields.
#[derive(Clone)]
pub enum Role<R> {
    /// A stateless service with no implicit network, GUI, or writable storage.
    Service,
    /// Runs a minimal application system without network or display access by default.
    Isolated {
        /// Persistent user state, separate from the immutable system closure.
        private_volume: GiB,
    },
    /// Owns network PCI devices and supplies connectivity to downstream VMs.
    NetworkDriver {
        /// Persistent NetworkManager state belongs to the PCI-owning network driver.
        private_volume: GiB,
    },
    /// Filters traffic received from its registered upstream provider.
    Firewall {
        /// Network provider from which this firewall receives its uplink.
        uplink: R,
    },
    /// Runs user applications with persistent files and a network connection.
    Personal {
        /// Network provider through which the user's applications connect.
        uplink: R,
        /// Persistent user files are stored independently of the immutable VM system.
        private_volume: GiB,
    },
    /// Hosts the GUI session and selects the personal VM opened at startup.
    Gui {
        /// Application VM opened when the GUI session starts.
        default_application: R,
        /// Determines virtualization, display services and physical hardware configuration.
        display: GuiDisplay,
    },
    /// Reviews deployments offline and retains validated build results.
    Controller {
        /// Only the disposable build VM connects to this firewall.
        worker_firewall: R,
        /// Candidate history and the writable build store.
        private_volume: GiB,
    },
    /// Provides a persistent interactive development workspace.
    Assistant {
        /// Provider used by the interactive development environment.
        uplink: R,
        /// Persistent workspace and build state.
        private_volume: GiB,
    },
    /// Runs command-line applications with their own persistent user files.
    Command {
        /// Provider used by command-line applications.
        uplink: R,
        /// Persistent user files.
        private_volume: GiB,
    },
}

impl<R> Role<R> {
    /// Replaces declaration references with resolved values when freezing configuration.
    pub(super) fn map_references<T>(&self, map: impl Fn(&R) -> T) -> Role<T> {
        match self {
            Self::Service => Role::Service,
            Self::Isolated { private_volume } => Role::Isolated {
                private_volume: *private_volume,
            },
            Self::NetworkDriver { private_volume } => Role::NetworkDriver {
                private_volume: *private_volume,
            },
            Self::Firewall { uplink } => Role::Firewall {
                uplink: map(uplink),
            },
            Self::Personal {
                uplink,
                private_volume,
            } => Role::Personal {
                uplink: map(uplink),
                private_volume: *private_volume,
            },
            Self::Gui {
                default_application,
                display,
            } => Role::Gui {
                default_application: map(default_application),
                display: *display,
            },
            Self::Controller {
                worker_firewall,
                private_volume,
            } => Role::Controller {
                worker_firewall: map(worker_firewall),
                private_volume: *private_volume,
            },
            Self::Assistant {
                uplink,
                private_volume,
            } => Role::Assistant {
                uplink: map(uplink),
                private_volume: *private_volume,
            },
            Self::Command {
                uplink,
                private_volume,
            } => Role::Command {
                uplink: map(uplink),
                private_volume: *private_volume,
            },
        }
    }

    /// Returns the declared provider for roles that consume another VM's network.
    /// The worker route never becomes a network dependency of its controller.
    pub fn uplink(&self) -> Option<&R> {
        match self {
            Self::Service
            | Self::Isolated { .. }
            | Self::NetworkDriver { .. }
            | Self::Controller { .. }
            | Self::Gui { .. } => None,
            Self::Firewall { uplink }
            | Self::Personal { uplink, .. }
            | Self::Assistant { uplink, .. }
            | Self::Command { uplink, .. } => Some(uplink),
        }
    }

    /// Returns persistent capacity for roles that own writable state.
    /// Firewall and GUI roles omit this setting and retain their builder defaults.
    pub fn private_volume(&self) -> Option<GiB> {
        match self {
            Self::Isolated { private_volume }
            | Self::NetworkDriver { private_volume }
            | Self::Personal { private_volume, .. }
            | Self::Controller { private_volume, .. }
            | Self::Assistant { private_volume, .. }
            | Self::Command { private_volume, .. } => Some(*private_volume),
            Self::Service | Self::Firewall { .. } | Self::Gui { .. } => None,
        }
    }
}
