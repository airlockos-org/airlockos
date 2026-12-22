//! Record permissions on exact registered declarations. Finalization checks the resulting connections.
use super::*;

/// All reader selections belong to one observer, including its own service inventory.
pub(crate) struct DiagnosticGrants {
    /// Exact declaration checked against this machine before installing endpoints.
    pub(super) observer: VmReference,
    /// Explicit reader IDs grouped by the registered VM or dom0.
    readers: BTreeMap<String, BTreeSet<String>>,
}

impl DiagnosticGrants {
    pub(crate) fn observer(&self) -> &str {
        self.observer.name()
    }

    pub(crate) fn readers(&self, target: &str) -> Option<&BTreeSet<String>> {
        self.readers.get(target)
    }
}

impl Machine {
    /// Admit a registered Linux VM to this GUI's selected shared clipboard.
    /// Display assignment is checked again at finalization. Changing the clipboard
    /// service does not transfer this grant to the replacement.
    pub fn allow_clipboard<R>(
        &mut self,
        gui: &VmHandle<Gui>,
        participant: &VmHandle<R>,
    ) -> Result<(), AuthoringError> {
        self.check_reference("clipboard", "GUI", &gui.reference.definition)?;
        self.check_reference(
            gui.reference.name(),
            "clipboard participant",
            &participant.reference.definition,
        )?;
        let service = gui.reference.definition.clipboard.borrow();
        let service = service
            .as_ref()
            .ok_or_else(|| AuthoringError::InvalidClipboard {
                reason: "connect the GUI clipboard service before adding participants".into(),
            })?;
        self.check_reference(
            gui.reference.name(),
            "clipboard service",
            &service.definition,
        )?;
        self.clipboard_members.insert((
            gui.name().clone(),
            service.definition.name.clone(),
            participant.name().clone(),
        ));
        Ok(())
    }

    /// Grant one reader a setting or the Manager view of one registered VM.
    pub fn allow_settings_read<R, B, T, U>(
        &mut self,
        reader: &VmHandle<R, B>,
        target: &VmHandle<T, U>,
        read: SettingsRead,
    ) -> Result<(), AuthoringError> {
        self.check_reference(
            reader.name().as_str(),
            "settings reader",
            &reader.reference.definition,
        )?;
        self.check_reference(
            reader.name().as_str(),
            "settings target",
            &target.reference.definition,
        )?;
        if !read.valid() {
            return Err(AuthoringError::InvalidSettingsRead {
                reader: reader.name().to_string(),
                target: target.name().to_string(),
            });
        }
        self.settings_reads.insert(Grant {
            reader: reader.name().clone(),
            target: target.name().clone(),
            read,
        });
        Ok(())
    }

    /// Designate the diagnostic client without granting permissions until finalization and deployment.
    pub(crate) fn set_diagnostic_observer<R>(&mut self, observer: &VmHandle<R>) {
        self.diagnostics = Some(DiagnosticGrants {
            observer: observer.reference.clone(),
            readers: BTreeMap::from([(
                observer.name().to_string(),
                BTreeSet::from(["services".into()]),
            )]),
        });
    }

    /// Add readers on a registered VM for the current observer. Finalization checks
    /// each ID against that VM's catalog. Logs require their own IDs.
    pub fn allow_diagnostics<R>(
        &mut self,
        target: &VmHandle<R>,
        readers: &[&str],
    ) -> Result<(), AuthoringError> {
        self.check_reference("diagnostics", "target", &target.reference.definition)?;
        self.grant_readers(target.name().as_str(), readers)
    }

    /// Add dom0 readers. Each retained console requires its own console-VM ID.
    pub fn allow_host_diagnostics(&mut self, readers: &[&str]) -> Result<(), AuthoringError> {
        self.grant_readers("dom0", readers)
    }

    /// Accumulate exact selections without granting future additions to a catalog.
    fn grant_readers(&mut self, target: &str, readers: &[&str]) -> Result<(), AuthoringError> {
        let Some(grants) = self.diagnostics.as_mut().filter(|_| !readers.is_empty()) else {
            return Err(AuthoringError::InvalidDiagnostics {
                reason: "select an observer and at least one reader".into(),
            });
        };
        grants
            .readers
            .entry(target.into())
            .or_default()
            .extend(readers.iter().map(|id| id.to_string()));
        Ok(())
    }
}
