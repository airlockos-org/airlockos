# Image operations

Run from the airlock repository root with the `airlock-machine` submodule
initialized and checked out at the revision committed in this repository.
Commit the intended changes before building: the installer uses committed source,
not working-tree edits. When application code changes, update
`airlock-machine/application-revision` and both the `airlock-apps` and
`nixos-qubes` pins in each repository's `flake.lock`, then commit the updated
submodule revision here. Both inputs select directories from the same application
Git snapshot and must use the same revision and source hash.

Set `AIRLOCK_DATA_ROOT` to the development storage directory, on a disk other
than the USB being provisioned. Prepare offline Cargo dependencies before the
first installation and again after dependency changes.

## Build and provision

Use `make usb-image` to build without writing a device. Both this target and
`make usb-install` record the latest completed assembly in
`$AIRLOCK_DATA_ROOT/build/images/usb/manifest.json`. The manifest identifies
the prepared sources, offline acceptance inputs, disk image and host and guest
cache paths. The image stays in the Nix store. Removing the workspace between
builds is safe. The next successful assembly recreates it.

To build and write the image in one operation, run

```sh
make prepare-dependencies
lsblk -o NAME,TRAN,SIZE,MODEL,SERIAL,MOUNTPOINTS
make usb-install USB_SERIAL=YOUR_USB_SERIAL
```

Provisioning erases the selected USB disk. Verify its serial; the provisioner
unmounts its partitions before writing. `USB_PUBLIC_KEY` optionally selects an SSH
public key; omitting it installs no SSH credentials.

Run the combined command as your normal user; it collects sudo authentication and
the dom0 password before building, then provisions that build's exact result.
The provisioner writes the image, grows its root filesystem, and installs the
committed source and any supplied key. It leaves internal disks alone.

If it reports stale partition information, unplug/replug the USB and rerun the
combined command; unchanged build outputs can be reused from cache. Do not
improvise partition changes or resume a partial write.

The provisioner's partition backups are recovery metadata for the newly written
image, not backups of the USB's previous data. Keep them outside the checkout.
They are written below the configured log directory or `/var/log/airlock`.

## Application launch feedback

In sys-gui, open the top-panel activity indicator to see the VM, application,
current step and elapsed time for each launch. The startup display can finish
while a launch is still pending. A warning stays in the menu until dismissed.

After workspace preparation, the panel waits 30 seconds for a matching window
to appear or gain focus. An unconfirmed launch can still be running. Check the
VM workspace before trying again. To inspect the recorded stages in sys-gui,
run `journalctl -b -t airlock-app-launch-status`. The request ID links events
for the same launch.

## Boot recovery

Keep the machine's screen and keyboard available for hardware changes. If the
normal graphical entry cannot start, select `usb-text-recovery` in the boot menu.
This boots an independent recovery system with networking and VMs disabled;
the normal machine's storage pool is not mounted automatically. Its service
status describes the recovery system, not the failed normal boot. Preserve
diagnostics from the failed boot before attempting repairs. The recovery system's
`/etc/airlock/pool-recovery` describes how to select a retained boot entry.

For a deployment failure on a running normal system, inspect deployment status
before resuming or rolling back; see
[Development operations](development-operations.md#deployment).

Changing boot profiles does not remove persistent Qubes PCI assignments. Do not
start sys-gui with a display GPU still owned by dom0 or delete Qubes state to
force a boot. Inspect the declared hardware configuration and Qubes assignments
before changing ownership.

For an active display stall, the GUI service keeps the bounded
[display recovery procedure](../crates/runtime/airlock-sys-gui/service/src/gpu/README.md)
beside its tool.
