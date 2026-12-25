//! Bound live deployment commands to the checked VM, Xen instance, immutable
//! disks and staged application roots. There is no guest-to-dom0 RPC.

use super::{GuestProbe, Runner};
use airlock_deployment_core::storage::{BootRequest, staging::applications::Update};
use airlock_dom0_storage::{applications, xen as xml};
use airlock_machine_core::model::{APPLICATION_DISKS, InstalledStorageReceipt};
use airlock_nix_core::{
    identity::{BootId, GuestName},
    store_path::StorePath,
};
use anyhow::{Context, Result, ensure};
use std::{ffi::OsString, num::NonZeroU32, path::Path, time::Duration};

const TIMEOUT: Duration = Duration::from_secs(30);

/// Pin Qubes observations across each separate libvirt call and the final guest RPC.
struct Instance<'a> {
    // Deployment runner with mandatory command evidence.
    runner: &'a Runner,
    // Guest from the staged selection.
    guest: GuestName,
    // Dom0-observed Xen instance number.
    xid: NonZeroU32,
}

impl Instance<'_> {
    /// Address the observed running domain, never an inactive persistent definition.
    fn inventory(&self) -> Result<xml::Inventory> {
        ensure!(
            self.runner.application_xid(&self.guest)? == self.xid,
            "application guest restarted"
        );
        let xml = self.runner.checked_output(
            "virsh",
            &[
                "-c".into(),
                "xen:///".into(),
                "dumpxml".into(),
                self.xid.to_string().into(),
            ],
            TIMEOUT,
            &[],
        )?;
        xml::Inventory::read(&xml, self.guest.as_str(), self.xid)
    }

    /// Read back the live XML after attachment, including on crash replay.
    fn attach(&self, slot: &str, path: &Path) -> Result<()> {
        if self.inventory()?.attached(slot, path)? {
            return Ok(());
        }
        let xml = xml::attachment(slot, path)?;
        let file = tempfile::NamedTempFile::new_in("/run")?;
        std::io::Write::write_all(&mut file.as_file(), xml.as_bytes())?;
        self.runner.checked_output(
            "virsh",
            &[
                "-c".into(),
                "xen:///".into(),
                "attach-device".into(),
                self.xid.to_string().into(),
                file.path().into(),
                "--live".into(),
            ],
            TIMEOUT,
            &[],
        )?;
        ensure!(
            self.inventory()?.attached(slot, path)?,
            "missing Xen application disk {slot}"
        );
        Ok(())
    }
}

impl Runner {
    /// An unrelated attachment needs the ordinary reviewed restart path.
    pub(crate) fn application_slots_free(
        &self,
        guest: &GuestName,
        slots: (&str, &str),
    ) -> Result<bool> {
        let instance = Instance {
            runner: self,
            guest: guest.clone(),
            xid: self.application_xid(guest)?,
        };
        Ok(instance.inventory()?.vacant(slots))
    }

    /// Reject an ambiguous, transient or stopped Qubes state.
    fn application_xid(&self, guest: &GuestName) -> Result<NonZeroU32> {
        let row = self.guest_state(guest, true, TIMEOUT)?;
        crate::readiness::running_xid(guest.as_str(), &row).context("application VM is not running")
    }

    /// Retain the durable operation throughout disk attachment, selection and readback.
    pub(crate) fn activate_applications(
        &self,
        update: &Update<'_>,
    ) -> Result<InstalledStorageReceipt> {
        self.attempt()?;
        let (_, target) = update.pair();
        let guest: GuestName = target.domain.parse()?;
        let xid = self.application_xid(&guest)?;
        let instance = Instance {
            runner: self,
            guest,
            xid,
        };
        let name = &instance.guest;
        let boot: BootId = self
            .guest_probe(name, GuestProbe::BootId, TIMEOUT)?
            .trim()
            .parse()?;
        let system: StorePath = target.system.parse()?;
        let pending = applications::prepare(update)?;
        for ((meta, data), disk) in APPLICATION_DISKS.into_iter().zip(pending.disks()) {
            instance.attach(meta, &disk.metadata)?;
            instance.attach(data, &disk.data)?;
        }
        let (previous, next) = pending.profiles();
        // StorePath forbids quotes and nested paths. Digests and the boot ID have
        // fixed alphabets. No unparsed guest text enters the root command.
        let inventory = pending
            .inventories()
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(" ");
        let rpc = format!(
            "root:/run/current-system/sw/bin/airlock-vm-service applications-activate {boot} '{system}' '{previous}' '{next}' {inventory}"
        );
        let selected = self.checked_output(
            "qrexec-client",
            &["-d".into(), name.as_str().into(), rpc.into()],
            Duration::from_secs(120),
            &[],
        )?;
        ensure!(
            selected.trim() == next.as_str(),
            "application activation did not complete"
        );
        let active: StorePath = self
            .guest_probe(name, GuestProbe::Applications, TIMEOUT)?
            .trim()
            .parse()?;
        ensure!(
            self.application_xid(name)? == xid,
            "application VM restarted during activation"
        );
        pending.commit(&active)
    }

    /// Only verified software feature settings can be published to a running VM.
    pub(crate) fn application_feature(&self, request: BootRequest<'_>) -> Result<()> {
        self.attempt()?;
        let args = request.arguments();
        ensure!(
            request.program() == "qvm-features"
                && args.len() == 3
                && args[1].starts_with("airlock-store-"),
            "unexpected application feature"
        );
        if !args[2].is_empty() && self.feature(&args[0], &args[1])? != args[2] {
            self.checked_output(
                request.program(),
                &args.iter().map(OsString::from).collect::<Vec<_>>(),
                TIMEOUT,
                &[],
            )?;
            ensure!(
                self.feature(&args[0], &args[1])? == args[2],
                "application feature readback differs"
            );
        }
        Ok(())
    }
}
