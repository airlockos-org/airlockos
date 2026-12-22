//! Preserve target package selection and deferred NixOS option semantics across host and guest modules.
use rusix::{interop::raw::NixValue, nixos::ModuleContext};

/// Preserve declaration order for literal service names, capabilities and kernel arguments.
pub(crate) fn strings(values: &[&str]) -> NixValue {
    NixValue::list(values.iter().map(|value| (*value).into()))
}

/// Include list elements conditionally without changing module priority.
pub(crate) fn optional(condition: NixValue, values: NixValue) -> NixValue {
    NixValue::if_else(condition, values, NixValue::list([]))
}

/// Each module supplies its own option namespace and the context evaluated for that system.
pub(crate) trait SystemModule {
    const SETTINGS: &'static str;

    fn context(&self) -> &ModuleContext;

    /// Read a merged setting supplied by the machine's composition.
    fn setting(&self, name: &str) -> NixValue {
        self.context()
            .config
            .clone()
            .select(Self::SETTINGS)
            .select(name)
    }

    /// Select the target system's package, preserving its overlays and platform.
    fn package(&self, name: &str) -> NixValue {
        self.context().pkgs.clone().select(name)
    }

    /// Collect target packages in their declared search order.
    fn packages(&self, names: &[&str]) -> NixValue {
        NixValue::list(names.iter().map(|name| self.package(name)))
    }

    /// Delay a conditional definition until NixOS evaluates its option values.
    fn when(&self, condition: NixValue, value: NixValue) -> NixValue {
        self.context()
            .lib
            .clone()
            .select("mkIf")
            .call(condition)
            .call(value)
    }

    /// Supply an ordinary overrideable default to the surrounding machine.
    fn default(&self, value: impl Into<NixValue>) -> NixValue {
        self.context()
            .lib
            .clone()
            .select("mkDefault")
            .call(value.into())
    }
}
