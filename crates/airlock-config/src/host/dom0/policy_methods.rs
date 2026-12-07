//! Explicit per-VM Admin API operations available to Qubes Manager.

/// Operations redirected to qubesd without granting host administration.
pub(super) const METHODS: &[&str] = &[
    "admin.vm.CurrentState",
    "admin.vm.property.List",
    "admin.vm.property.Get",
    "admin.vm.property.GetAll",
    "admin.vm.property.Help",
    "admin.vm.property.GetDefault",
    "admin.vm.feature.List",
    "admin.vm.feature.Get",
    "admin.vm.feature.CheckWithTemplate",
    "admin.vm.feature.CheckWithNetvm",
    "admin.vm.feature.CheckWithAdminVM",
    "admin.vm.tag.List",
    "admin.vm.volume.List",
    "admin.vm.volume.Info",
    "admin.vm.volume.ListSnapshots",
    "admin.vm.firewall.Get",
];
