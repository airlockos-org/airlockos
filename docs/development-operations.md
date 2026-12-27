# Development operations

Workstation artifacts are disposable. `AIRLOCK_DATA_ROOT` defaults to
`/run/media/user/data/airlock`; when that volume is absent, select an absolute
root explicitly. Logs, dependency caches, Cargo outputs, prepared sources and
test VM state default underneath it and are recreated as needed. Git holds
source and lasting development findings. Deleting the data root resets test VMs
and may require preparing dependencies and rebuilding tools; it must not lose
work, credentials, unique inputs or persistent user data. No checkout symlink or
checkout-local fallback is used.

Run from the parent airlock checkout. Both repositories must be committed, and
`airlock-machine` must match the parent pin. `DEPLOY_TARGET` is the confirmed
SSH target for the machine's usr-assistant VM. The workstation commands require
stable Rust; their launcher builds the local development tool before running it.
This tool is separate from the applications installed in VMs.

`make usb-install USB_SERIAL=...` collects sudo authentication and the
dom0 password before the image build, then provisions that serial automatically
after success. Run it as the normal user and keep the selected USB connected.
The build stays unprivileged; the waiting provisioning helper retains only a
password hash. sys-gui keeps its existing development password. Both committed
repository revisions and the prepared offline authoring dependencies are copied
into private storage before credentials are collected. The build and installed
source use that checkout, so development and commits can continue in the
original checkout. A failed build or changes to the
isolated source cancel provisioning. This combined operation uses
its own temporary result link, so another build cannot replace its image through
the shared `usb-image` link. A successful build also updates that shared link
and its GC root. To retry provisioning, rerun the combined command; unchanged
build outputs can be reused from cache.

The combined command streams stdout and stderr to the terminal and to
`$AIRLOCK_LOG_DIR/usb-install/<UTC-time>-<run-id>/console.log`, with UTC timestamps
and elapsed seconds. Only the saved transcript labels each stream. The final
message shows the USB serial and elapsed time. Success goes to stdout. Failures
and interruptions go to stderr with the exit code and path to the log.
`summary.json` records the command, source revisions, phase
timings and exit status; it is updated while the command runs. `latest` points to
the newest started run and `latest-failed` to the most recently finished failed
or interrupted run. Logs default to `$AIRLOCK_DATA_ROOT/logs/usb-install/`;
`AIRLOCK_LOG_DIR` explicitly selects another log directory. Logging starts after
the workstation launcher has bootstrapped itself, before source validation and
image-tool compilation. Password input and
direct terminal prompts are not recorded. Logs are retained until removed.

## Deployment

Source preparation consumes an explicitly provisioned crate2nix 0.15.0 executable
and offline Cargo vendor trees. Authoring VMs receive these from their pinned
Nixpkgs packages; workstation preparation uses `AIRLOCK_CRATE2NIX` (an absolute
executable path), `AIRLOCK_CARGO_VENDOR` and `AIRLOCK_PACKER_CARGO_VENDOR`.
Provision them from the locked Nixpkgs and independent Cargo locks before
preparing source. Preparation never invokes Nix to install missing tools.
The application and packer graphs are generated separately; ordinary package
builds retain their own feature selections.

After source approval, live builds select the application Git revision and tree
hash from the machine lock. `application-revision` must agree with that lock.
Matching image inputs reuse the installed compiler; changed inputs are resolved
by Nix into the private builder store before Cargo compiles the configuration.
Missing sources or locked Cargo dependencies stop preparation without reverting
to the image's older library. Offline operation requires the selected inputs to
be available already.

Before editing system configuration, inspect its recorded deployed source and
compare it with the checkout, including committed and uncommitted changes:

```sh
make machine-status DEPLOY_TARGET=user@TARGET
```

Before the first deployment, a freshly flashed machine reports `image-baseline`
with no deployment selection. Its `baseline` object identifies the image source;
verification checks that snapshot against the host and running VM generations.
An uninitialized baseline requires startup to finish before verification.

Stop for older undeployed work, incomplete or failed deployments, a required
reboot, or an unknown baseline. Resolve that state before preparing another
change. Follow the full baseline and submission rules in the root [AGENTS.md](../AGENTS.md).

After making and committing the intended changes and updating the parent pin:

```sh
make machine-prepare DEPLOY_TARGET=user@TARGET
```

Use the installed `airlock deploy prepare --target VM` and
`airlock deploy apply --target VM` path for a software change confined to one supported
guest, such as `usr-home`. It builds that guest's artifacts and retains the
remaining machine baseline. The lab's `usr-work` requires whole-machine preparation.
Use that path also for topology, routing, host or policy changes and changes
that must activate together across VMs. Source approval precedes either build.

Whole-machine preparation can reuse evaluated systems from the installed
image. The read-only builder holds the ordinary release and guest descriptors
alongside the pinned inputs. Each disposable worker still captures the reviewed
checkout. With matching compiler, lock, profile and shared files, changes to
plain `airlock.applications` lists in `usr-home` and `usr-work` only require
Nix to rebuild the affected profiles and inventories and assemble a fresh
release. Other recognized VM settings require evaluation of changed guests
and dom0. The comparison is against the image, so settings changed since
installation continue to count as changes in subsequent deployments.

Imports, computed expressions, changed shared inputs or a missing seed select
full evaluation. Explicit machine builds also evaluate the whole recipe graph
for publication. The release's `component-builds.json` records any reused
systems and rebuilt profiles. This evidence grants no deployment authority.
Approval, activation and rollback still apply to the whole machine generation.

Guest preparation and activation transfer the runtime closure. Only an explicit machine
build publishes compilation inputs. When the selected guest, system, kernel
and immutable disk path match, the worker can build the application profile
and inventory without realizing the disk. Sys-ctrl repeats the identity check
and dom0 verifies the retained disk against its sparse descriptor. Changed
boot coordinates require full artifacts. A failed integrity check stops admission.

Measure the **next disposable launch** separately. After a whole-machine or
single-guest deployment selects a personal application profile, its newly
transferred dependencies can seed the shared builder. Compare the builder
inventory before and after the next launch and measure that worker's network
traffic. Zero guest payload alone only confirms reuse in dom0's storage pool.
Dom0 checks the selected controller admission, retained tree,
reference closure and upstream Nix signatures. A cache miss leaves normal
substitution available. Existing consumers keep their pinned images. Rolling
back a guest changes its selected software independently of cached binaries.

The builder can extend a private copy of its canonical EROFS index when all
previous package offsets and contents are unchanged. A successful extension
must pass filesystem and device-table checks. A tool failure or eight prior
extensions triggers a full rebuild. Each image stands alone for retention
and reclamation.

Source approval occurs before evaluation and building. An approved or accepted
request is not a completed plan or deployment. Follow its returned request ID
inside usr-assistant with `airlock deploy status --request-id REQUEST_ID`
and wait for `prepared`. Review `result.plan` for affected VMs, restarts and
any required reboot before applying the same commit.

```sh
make machine-apply DEPLOY_TARGET=user@TARGET
make machine-status DEPLOY_TARGET=user@TARGET
```

Activation uses a detached dom0 worker. Restarting usr-assistant can disconnect
the client while deployment continues. Reconnect and check the worker outcome.
If dom0 requires a reboot, check status again after restarting the machine.
From the local dom0 console, run `sudo airlock-dom0-service verify` to record
completion. For an interrupted deployment, inspect its status and choose
`sudo airlock-dom0-service resume` or `sudo airlock-dom0-service rollback`.
Rollback restores system software and configuration. Private application data
keeps its current contents. Release retention, pruning and trash purge also
require the local dom0 console. Guests can list releases and trash and inspect
a release prune plan.

## QEMU lab and nested-VM checks

`make qemu-lab-start` builds and opens the interactive Airlock machine in the QEMU lab.
Commit source changes and align the machine/application pins before building.
The outer guest defaults to 32 GiB so the controller can evaluate whole-machine
updates; the controller VM starts in the background after usr-assistant is ready.
Its Rust definition is in [qemu_lab.rs](../crates/airlock-config/src/profiles/qemu_lab.rs);
it uses the existing X11 display relay and normal VM services. Log in to the
nested desktop as `user` with the development password `airlock`. `make qemu-lab-resume`
keeps the selected image and writable disk without rebuilding. `make qemu-lab-status`
reports QEMU state and source identity; `make qemu-lab-ssh` opens the dom0 development
endpoint. `make qemu-lab-stop` requests a clean shutdown. `make qemu-lab-reset` discards only
a stopped instance's writable disk and EFI variables.

Instances are isolated by worktree and `QEMU_LAB_INSTANCE`; select a distinct
`QEMU_LAB_SSH_PORT` when running several concurrently. Logs live under
`$AIRLOCK_LOG_DIR/qemu-lab/<worktree>/<instance>/`. The native `airlock-dev qemu-lab`
command also exposes headless startup and explicit forced shutdown. A changed image requires a reset
or a new instance, so rebuilding cannot silently replace a development disk.
Image build output is retained in the instance's log directory. Ordinary updates
use the `qemu-lab` release profile through the existing reviewed deployment path.

Start the lab before launching concurrent builds. While an Airlock lab monitor
is listening, the root Makefile runs Cargo and Nix builds with up to four
physical cores left free, including their SMT siblings. At least one core
remains available to the build. Existing affinity limits are respected.
The selection is recorded in `$AIRLOCK_LOG_DIR/build-cpu-budget.json`.
For a direct build use `airlock-dev build-budget --lab -- cargo build …`.
Already running builds and unrelated programs keep their original affinity.
For deployment benchmarks, keep the workstation idle if possible.

To measure a reviewed update, submit it normally from usr-assistant and follow
the returned job from the workstation with `airlock-dev qemu-lab --instance NAME
measure --request-id JOB --revision COMMIT`. Specify each expected `--changed VM`
and allow extra dependencies with `--affected VM`. Guest and whole-machine plans
can list unchanged VMs for configuration reconciliation and autostart.
`--allow-reconcile` permits the configuration list alone. Include the other
autostart names as `--affected VM`. Inspect the full plan before applying.
Follow the separate apply job with `--apply`. A required reboot still needs
a normal reboot and verification.
The observer never submits, approves, resumes or rolls back a deployment.

Compare cold and repeated preparations for the same commit, then measure a single guest,
multiple guests and a host update separately. Each observation saves controller
timings and transfer evidence in `review.json` and the latest dom0 status during
activation in `activation.json`. When a no-op reverifies the existing transaction,
the observer also checks the detached unit's `worker.json` receipt against the
selected release and current verification. Use the monotonic `samples.jsonl`
timeline for phase changes. `interruptions.jsonl` bounds VM power interruptions,
including polling latency. Check application readiness separately. A late start
can miss an entire restart. Keep recovery exercises on a separate disposable disk
and verify the selected and running systems after resume or rollback.

The workstation Rust tool owns image selection, writable overlays, baseline reuse,
SSH orchestration and test evidence. Shell entry points pass arguments to that
command. Warm tool sync is an explicit development override inside the disposable
guest; it is separate from the reviewed deployment path.

### Reviewed personal applications

Only `usr-home` and `usr-work` opt in. Add, replace or remove packages in
`airlock.applications` in the corresponding machine repository module. Keep
system integration in NixOS. The application profile contributes executables,
desktop entries and icons. The profile belongs to the guest store admitted
for the reviewed machine generation. The live switch leaves system services,
privileged helpers, drivers, network policy and writable `/etc` unchanged.

A live plan requires unchanged dom0 and guest boot systems, identical machine
configuration outside the personal store sources, retained admission evidence,
running VMs and available Xen disks. The plan records `live_applications` and
lists the affected stores under `stage`. Mixed configuration changes and
exhausted slots can require normal offline configuration. A conflict discovered
after approval stops the operation. Recovery cannot silently broaden an
approved live plan.

A verified factory image can take a live application update on its first
whole-machine deployment. The image records the host and topology produced
by the ordinary deployment build. Dom0 can retain the installed host, seeded
checkouts and guest disks when the reviewed build matches this reference
apart from personal store sources. A different host or unrelated topology
change returns to ordinary planning.

For a disposable trial, verify the initialized image after startup. Prepare the
unchanged checkout and check for empty `changed`, `stop` and `stage` lists
and no host reboot. Leave that plan unapplied. Add one personal application
and check that only its VM appears under `stage`, with `live_applications`
enabled, no starts or stops and no host reboot. Check the plan's scope
independently of the transfer statistics.

Run full verification before `prepare` and after `apply`. Check read-only status
and source identity before applying. Repeating verification between `prepare`
and `apply` preserves the prepared plan when both journal copies agree on the
completed generation and only the verification time changes. If the baseline
changes, review it and run `prepare` again.

Submit the personal change for review. Follow each `prepare` and `apply` with the
observer above, adding `--live-applications --allow-reconcile` and one
`--changed` argument per changed guest. Start observation before approval.
Check the guest boot ID, `/run/current-system`, unchanged long-lived processes,
the selected `/run/airlock-applications` path and the result of a new launch.
Verify the selected release in dom0. Repeat with two guests, removal,
replacement and a reviewed revert. Check the first ordinary VM restart and
repeat after host reboot. Include a mixed change that must fall back.

Each personal VM can keep four additional immutable disk pairs during one
boot. The disks reuse filtered, deduplicated pool storage. Dom0 checks shared
object identities and keeps old readers pinned through shutdown. A repeated
inventory can reuse its disk. Qubes stop callbacks retire temporary views and
the next boot mounts the selected generation directly. Ordinary release
retention and pool reclamation remain separate.

Existing processes can retain old executables and data, including through a
private mount namespace. Fully close and reopen single-instance applications.
Removal does not revoke access to old code during the current boot. Use a VM
shutdown for revocation. A reviewed revert selects earlier software while
preserving current private data. An older browser may reject a newer profile.

For an interrupted update, inspect dom0 status and choose resume or rollback
for that transaction. Retain the selected and prior generations until the
worker outcome and guest selections verify. Partial guest mount setup without
matching receipts fails closed. Keep disks attached until a controlled shutdown
if the mounts cannot be reconciled. Never manually drop pool pins to recover.


**Disposable validation on 2026-12-25.** The QEMU/KVM image built with
`f8819bb4` and machine `1b59aad` ran Xen with 8 vCPUs and 32 GiB of RAM.
The operator changed both personal profiles through normal whole-machine
review. The observer measured these jobs in seconds, excluding image build,
manual review and subsequent maintenance.

| Change in both VMs | Plan | Apply |
| --- | ---: | ---: |
| Install Lua 5.3.6 and tree, plus hello only at home | 96 | 46 |
| Upgrade Lua to 5.4.7 | 86 | 48 |
| Revert both profiles to the original source tree | 73 | 42 |

The first install plan was invalidated by running verification before apply.
The controller rejected it. A 13 s replan produced the same release and plan.
The table uses the initial planning time and successful apply time. These
are individual lab observations. They do not predict physical performance.

All three changes preserved Xen IDs, guest boot IDs, system paths and qrexec
process identities. Both guests saw the same store paths for the shared tools
on read-only disks. Only home found hello. An existing Lua 5.3 process stayed
alive and launched 5.4.7 after upgrade. Revert removed all three commands
from the profiles and reused the original boot inventory in both guests.
Stopping home cleared its two extra pairs. Home restarted directly on the
selected EROFS while work kept its original session and both pairs. All
11 domains verified after each apply and after the deliberate restart.

On the image pinned to `b9b5268f`, the normal controller path installed two
small tools in `usr-home` alone. The observer measured 176 s for planning
and 127 s for apply. On the next reviewed removal we killed the detached
dom0 worker with SIGKILL after the profile switched, at the start of VM
configuration. New launches saw the removal and the retained tool still
worked. Dom0 reported an unfinished transaction. Rollback restored both
tools in 40 s with the original Xen IDs, boot ID and qrexec process. After
a host reboot all 11 domains verified against the restored release. The guest
mounted its selected EROFS directly and the temporary session was gone.

Earlier trials exposed a missing virsh wrapper dependency and propagation
of a guest mount over its saved boot alias. The latter forced a controlled
guest restart during recovery. The two-guest Linux lab reproduced the mount
failure before isolation and passed afterward with a padded inventory and
the Firefox upgrade trial below. A mixed profile and NixOS change on the
earlier `70a1ff1b` build restarted only home, with a 231 s plan and 81 s apply.

**Recovery retest on 2026-12-25.** The original factory install stopped at
the exact storage check for `sys-ctrl`. Shutting down qubesd had first saved
the volatile volume reference for `sys-clipboard`. On image `1effd1e4` with
machine `27adf83`, Hermit saved the changed metadata before guest startup.
The first apply reached reboot-required without a retry. All 11 domains
verified after reboot.

The next plan installed tree in both personal VMs and hello only at home.
Full verification before apply preserved the prepared plan. The lab killed
the deployment worker after home selected generation 3 and before work had
an application session. Only home could launch the new programs. Rollback
restored generation 2 in both VMs in 28 s. The reviewed retry applied in
43 s. Both operations preserved Xen IDs, guest boot IDs and qrexec processes.

Rerunning the application startup command retained the selected profile.
After an ordinary restart, home booted generation 3 with no temporary layers.
Work kept its original boot and live layer. The expected programs launched
in both VMs and all 11 domains verified against the selected release.

### Isolated store tests

**Shared store experiment.** To isolate live store changes from the Xen and
NixOS deployment paths, run `airlock-dev live-store-lab` on x86-64 NixOS.
It boots two disposable Linux guests using the workstation's booted kernel,
with no network or writable disks. Use Linux 6.8 or newer with unique mount IDs,
EROFS, OverlayFS and virtio PCI hotplug. The test uses the local Nix store
for trusted package inputs. It needs QEMU, GNU tar, cpio, modprobe, module decompressors and
`mkfs.erofs` with `--tar=i` support. Set `BUSYBOX` to a static BusyBox with
`insmod` and `unshare`, and install the `x86_64-unknown-linux-musl` Rust target. From the
prepared development shell with `CARGO_TARGET_DIR` exported, run

```sh
cargo build --locked --manifest-path crates/Cargo.toml -p airlock-vm-init \
  --target x86_64-unknown-linux-musl --example live_store_guest
cargo build --locked --manifest-path crates/Cargo.toml -p airlock-dev --bin airlock-dev
"$CARGO_TARGET_DIR/debug/airlock-dev" live-store-lab \
  --guest "$CARGO_TARGET_DIR/x86_64-unknown-linux-musl/debug/examples/live_store_guest" \
  --busybox "$BUSYBOX" --package "$(command -v firefox)" --home-only "$(command -v rg)" --render
```

Both guests must report `AIRLOCK_LIVE_ACTIVE` before either rolls back.
On 2026-12-24 they shared one 313-object increment, rendered a local page
with Firefox 154.0.1 as UID 1000 and retained their private boot views.
Only `home` received the extra ripgrep disk pair. Holding an executable open
blocked unmount. After release both guests recovered their boot mounts and
confirmed removal of the added disks.

The lab now checks the original whole-store overlay before exercising a
stable mount with one read-only bind per new object. The management alias,
empty mountpoints and receipts live on a guest-private tmpfs. Each worker
reopens the session using the expected boot device, both increment devices,
the exact inventories and unique mount IDs. An ordinary mount ID was
immediately recycled during reattachment testing. Never treat these
boot-local receipts as proof of approval or content integrity.

Both guests kill workers halfway through publication and withdrawal,
reconcile the actual mounts, then repeat the update using the same disks.
A stale handle must fail even after reattachment. No profile may be selected
during partial publication. Preserve both devices and restart normally if
setup fails before the receipt is complete.

A helper creates a private mount namespace and drops to UID 1000. It opens
and closes the Firefox executable, waits for public withdrawal, then opens
and runs it again. Both disks remain pinned. Even deleting the empty mountpoints early
can invalidate those private mounts. Reclamation checks exclusive access
to both block devices before removing anything. The kernel can protect an
isolated reader, but an ordinary application can close all files and still
need a dependency later. Leave the full increment available to unmanaged
consumers until guest shutdown. A namespace can also pin unrelated layers.

Use `--padding 2048` or `--padding 8192` to exercise extra files and
directories. These add mount pressure without simulating package payloads.
`AIRLOCK_LIVE_MOUNT` and `AIRLOCK_LIVE_WITHDRAW` time the second cycle.
They exclude builds, approval, device hotplug, application launch, waiting
for readers and final reclamation. The memory reading is a guest-wide
change in MemAvailable since the first cycle, including caches.

**Firefox upgrade and rollback.** Use the same builds as above. Set
`OLD_FIREFOX` and `NEW_FIREFOX` to trusted Nix Firefox wrappers from two
different major versions. Keep the Nix packages for `Xvfb` and
`dbus-daemon` on PATH. The guest needs BusyBox with `ip` and `unshare`.
Allow 3 GiB RAM per guest and space for temporary uncompressed tar images.

```sh
"$CARGO_TARGET_DIR/debug/airlock-dev" live-store-lab \
  --guest "$CARGO_TARGET_DIR/x86_64-unknown-linux-musl/debug/examples/live_store_guest" \
  --busybox "$BUSYBOX" --upgrade-from "$OLD_FIREFOX" --package "$NEW_FIREFOX"
```

On 2026-12-25 two disposable QEMU guests switched from Firefox 148.0
to 154.0.1 and back. The lab switched a launcher symlink after publishing
the required store paths. Each guest used a real X display, a session bus,
and fresh user profiles. A loopback page answered fresh JavaScript
challenges. The test also checked the running executable, access to its
engine library, the profile write lock and the profile version.

* On home, launching 154 normally while 148 was open sent the page to
  148. A separate disposable profile allowed 154 to run concurrently.
  The original 148 process and tab survived the entire cycle.
* On work, closing the 148 window let 154 take the same profile. The guest
  released its old mounts and unplugged both 148 disks while home kept
  using them. After reattachment and rollback, an ordinary launch still
  went to the open 154 process. Closing it let 148 reopen the same profile.
* A localStorage marker survived both normal window closes. An earlier
  SIGTERM trial lost the marker. The test requests a window close and
  requires a successful exit. Both tested Nix wrappers set
  `MOZ_LEGACY_PROFILES` and `MOZ_ALLOW_DOWNGRADE`. One preserved setting
  gives no guarantee that arbitrary profile data can be downgraded.

The new disks stayed busy until 154 closed. The host retained both
read-only images for rollback. Only the old version's exclusive paths
were detachable because they had their own increment. An application
in the immutable boot image remains part of that image. This tests
application selection and device lifetime in the lab. Production still
uses the normal whole-machine deployment and rollback plan.

**Nested Xen profile rehearsal.** Two Cargo examples exercise one approved
guest change on a disposable copy of a verified `qemu-lab` machine.
The installed coordinator still uses its normal restart path. The examples
add no privileged service, approval route or persistent guest selection.

Build from the prepared desktop shell. Use a guest with a system change
between the completed machine release and its recorded predecessor.

```sh
cargo build --locked --manifest-path crates/Cargo.toml -p airlock-dom0-storage \
  --features live-store-lab --example live_store_index
cargo build --locked --manifest-path crates/Cargo.toml -p airlock-vm-init \
  --target x86_64-unknown-linux-musl --example live_store_switch
```

1. Save dom0 verification, both machine fingerprints, the live Xen disk list,
   domain ID, guest boot ID and a long-lived process identity. In nested
   dom0 run `live_store_index usr-home OUTPUT` with a fresh directory under
   root-only scratch space. It checks the journal and releases, replays only
   the guest system and store edits, compares retained admissions and indexes
   new objects at their original offsets. A changed root, kernel, account,
   Qubes declaration or conflicting shared object stops the rehearsal.
2. Keep the lab idle between preparation and cleanup. Check the reported
   target generation against the previous release. Use the normal storage
   pool `attach-blob-view` for that guest's runtime namespace and generation.
   Keep the boot disks untouched. With both extra slots vacant, attach
   `index.erofs` via a read-only loop as `xvdg` and the returned filtered
   mapper as `xvdh`, both live-only, read-only Xen disks. Never export a pool
   segment. The index covers additions only. The raw data disk exposes the
   complete target guest closure. Pool bytes are shared across VMs while
   each VM gets its own mapping.
3. Put the static guest example and the matching `before`, `added`, `boot`
   and `target` files in a private root-owned directory under guest `/run`.
   Run there with no arguments first. Check the dry activation plan and
   reclamation of the added objects. The stable read-only root stays mounted.
   To exercise interruption, start `live_store_switch --pause` in a transient
   system service with this working directory. Wait for the interruption
   marker, kill only that worker with SIGKILL and check the exit signal.
   Run `live_store_switch --recover` in the same directory. It requires the
   original profile, a matching dry-run marker and the matching store session.
4. On a guest with a writable /etc overlay, stop at dry activation.
   `live_store_switch --test BINARY` refuses that configuration. Elsewhere
   use a transient system service after the initiating qrexec login ends.
   Check both activations, package membership, guest health and process
   identities. A temporary root login without a user bus previously caused
   activation to exit 4 even though the profile moved. After a real activation
   or an uncertain outcome, keep both devices attached until normal shutdown.
5. After dry-run reclamation check the guest filesystem is gone and both Xen
   frontends are unused. Detach only those extra devices. Verify both
   backends disappeared and the mapper has zero users before releasing
   the loop and calling `detach-blob-view`. Compare dom0 verification with
   the original selection, observed guests and machine fingerprints.

On 2026-12-24 the lab ran machine revision `ea18747b`. Dom0 prepared
the two indexes in sequence, then both guests activated concurrently.
Each index contained 15 objects and occupied about 1.9 MiB. The added
paths differed between guests. These individual phase timings exclude
builds, approval, admission, device attachment and final cleanup.

| Guest and profile change | Prepare index | Publish view | Activate predecessor | Restore selected profile |
| --- | ---: | ---: | ---: | ---: |
| usr-home, remove then restore hello | 1.07 s | 5.3 ms | 1.33 s | 0.73 s |
| usr-work, remove then restore tree | 1.06 s | 7.7 ms | 1.30 s | 0.73 s |

Both VMs kept their boot IDs, qrexec agents and a pre-existing sleep process.
NixOS re-executed systemd and reloaded D-Bus. Both mounts stayed busy
after profile restoration. Normal shutdown released the disks and the
restarted guests verified against the original machine selection. Production
integration still needs ownership of these pins across crashes and repeated
updates, plus a restart whenever access to old bytes must end immediately.

**Live retirement investigation on 2026-12-25.** A disposable probe on
the same machine revision tested where the storage lifetime belongs.
That investigation preceded the stable mount implementation above.

Restoring a profile while that overlay was visible left PID 1 and the
loop device for the restored `/etc` metadata using it. Changing the store
mount to private let us move it aside but left existing service namespaces
on their old view. Repeating activation released the systemd executable
while NixOS skipped remounting unchanged `/etc`. Moving the overlay away
before restoration broke `/run/current-system` and NixOS exited 100.
Neither ordering is a safe solution.

A second experiment kept one shared, read-only store root for the life of
the guest. A root-only writable alias of the same OverlayFS mount created
empty mountpoints in a volatile upper directory over the boot store.
Each new top-level store object had its own read-only, nodev, nosuid bind
mount from the guest's private EROFS increment. After profile restoration
we unmounted only the added objects and removed their empty mountpoints.
No package payload was copied. An open file in the outgoing system blocked
normal unmount until closed. Unchanged services kept using the stable root.

* On `usr-home` and `usr-work`, all 15 additions appeared and disappeared
  in all seven and six observed store namespaces respectively. Guest cleanup
  took about 2–3 ms after file release, excluding activation and Xen unplug.
  The VM boot IDs, Xen domain IDs, qrexec agents and witness processes survived.
* After checking that the increment filesystem was gone, we detached both
  live Xen disks, verified zero mapper users and released the loop, mapper
  and runtime reference. A second attachment to the same slots on `usr-work`
  also worked. Dom0 verification matched the saved machine selection.
* The guest logged a [Qubes Xenbus cleanup warning](https://github.com/QubesOS/qubes-linux-kernel/blob/v6.12.64-1/0001-xen-xenbus-better-handle-backend-crash.patch).
  On the traced repeat both frontend and backend reached
  [Closed](https://github.com/torvalds/linux/blob/v6.12/include/xen/interface/io/xenbus.h)
  before their Xenstore entries disappeared. NixOS also produced
  [OverlayFS upper and work directory reuse warnings](https://docs.kernel.org/filesystems/overlayfs.html)
  during activation. The current lab blocks that activation path.

The experiment covered a return to the boot profile. It did not cover
arbitrary overlapping updates, large closures or crash recovery. For a
production design, keep the entire outgoing increment pinned while any
consumer needs it. A successful unmount alone cannot prove that an old
application will never open another dependency by absolute path. Keep
restart as the fallback for uncertain lifetimes and mandatory revocation.

**Retirement and replay on 2026-12-25.** Four consecutive runs with
Firefox 154.0.1 completed in two workstation QEMU guests. Only home
received eight additional ripgrep paths. These samples ran alongside other tests and a nested Xen boot. The large fixture stresses object count.

| Shared paths | Synthetic paths | Publication | Withdrawal |
| ---: | ---: | ---: | ---: |
| 313 | 0 | 6–9 ms | 2–3 ms |
| 2,361 | 2,048 | 43–49 ms | 24–31 ms |
| 8,505 | 8,192 | 164–175 ms | 74–88 ms |

On a disposable copy of the nested Xen machine at `ea18747b`, both
`usr-work` and `usr-home` recovered after SIGKILL following dry activation.
Each guest repeated a dry activation with the same devices. Guest boot IDs,
witness processes, qrexec agents and selected systems stayed unchanged.
On a fresh copy, a second worker was denied while the first held the lock.
Recovery succeeded after the lock holder was killed. The Xenbus warning
recurred even though both sides reached Closed on all six disk removals.
Check the state transition and actual release on every run.

The nested machine ran its existing dom0 service. Holding one descriptor
on the detached data mapper left the mapper open and the receipt retiring
despite `removed=true`. Closing the descriptor let the kernel remove the
mapper. A subsequent detach then released the runtime pin. Both lab copies
matched the original machine verification afterwards.

The updated storage service distinguishes `released` from `removed`.
Require `released=true` for completion, including retries. A removal request
alone can be deferred. Pool collection now preserves the committed manifest
needed to derive the exact mapper name until detach or recovery clears its
receipt. The native tests reproduce the deferred removal and absence cases.

**Deployment boundary.** The verified deployment and rollback plans still
restart changed guests. The writable NixOS /etc overlay can reuse live upper
and work directories during activation. Guests also write account and DNS
files there. Before live activation, establish safe ownership of those writes
and of all readers, including services started outside the application
launcher. A live plan must also bind the incremental devices and guest
completion evidence to the approved machine transaction. The dry-run marker
cannot recover an interrupted real activation. Keep restart for uncertain
consumers, changes in authority and mandatory revocation.

**Deployment observations on 2026-12-23** used disposable QEMU/KVM labs with
8 vCPUs and 32 GiB of RAM. These are individual runs. Repeat them on the
target hardware before setting performance budgets.

| Scenario | Observed result |
| --- | --- |
| First whole-machine build | 2,415 s on `c662b184` and 155 s on `7bc13a46` with the host pool and builder seed. Repeating the latter plan took 7 s. |
| First activation on `7bc13a46` | Even the factory revision changed nine guest declarations and required a reboot. A storage snapshot mismatch stopped configuration. Resume succeeded, and the selected host verified after reboot. The snapshot difference remains unexplained. |
| Unchanged deployed revision | Zero transferred paths. The detached worker reverified the transaction in 9 s without stopping guests. |
| Single guest package change on `7bc13a46` | Repeated plan 22 s. Apply through verification 182 s, including 129 s configuring VMs. Only `usr-home` restarted, with a 143 s upper bound on the observed power interruption. |
| Two guest package changes | Repeated plan 12 s. Activation refused a new storage generation for running `sys-ctrl`. Rollback restored the previous host and guest systems in 154 s. |

The native coordinator regression in `b9f3c1e3` checks that two changed guests
switch generations while an unchanged running guest keeps its verified storage
and original provenance. The failed QEMU run predates this fix.

On the same day, grouping up to three guest recipes per Nix evaluation reduced
the first plan's component evaluations from 14 to 7 (82.5 s to 58.5 s).
All 14 components still went through individual realization and verification.
The first build took 154.8 s on `7bc13a46` and 133.8 s on `ef9b612c`.
These were separate fresh images with different source pins. The latter plan
took 188 s including 9.9 s awaiting approval. Repeating it returned the same
release and plan in 7.25 s with an 85 ms build and zero paths transferred.
Neither plan on `ef9b612c` was applied.

**Single-guest activation breakdown.** For the `usr-home` change on
`7bc13a46` (machine revision `a72777a8`, transaction `1798038044845807842`),
dom0 stopped one VM and reconciled all 11. Summing command durations within
the 128.73 s `configuring_vms` span gives the following breakdown.

| Work | Commands | Seconds |
| --- | ---: | ---: |
| Individual preference, feature and service reads | 500 | 64.60 |
| Full VM power listings | 300 | 39.33 |
| Other Qubes CLI calls, including seven setting writes on `usr-home` | 51 | 6.63 |
| Storage and setup helpers | 21 | 8.88 |
| Time outside recorded commands | | 9.28 |

Of the 500 reads, 447 targeted unchanged VMs and took 58.07 s. On this revision
the settings loop requested power before deciding whether a write was needed.
Backend and device checks could also request power.

On a subsequent boot of this lab after the two-guest rollback, setup was
terminated during `ensure-store` for `usr-assistant`. The setup unit required
`qubesd.service`, which stopped during the offline update. The restart marker
remained and the display manager failed. Check this dependency when testing
recovery from a storage change. The earlier activation timings predate this boot.

**Single-guest retest on `5b39e593`.** A fresh lab again stopped on a storage
snapshot mismatch during initial machine activation. Running `resume`
succeeded and the host and all 11 guests verified after reboot.
The subsequent `tree` update to `usr-home` (machine revision `6f2c5b99`,
transaction `1798066372792074462`) completed without recovery.

| Elapsed seconds | `7bc13a46` | `5b39e593` |
| --- | ---: | ---: |
| Repeated plan | 21.7 | 22.4 |
| Apply through verification | 181.9 | 73.2 |
| dom0 activation within apply | 151.9 | 43.7 |
| VM configuration within activation | 128.7 | 20.9 |
| Upper bound on `usr-home` power interruption | 142.6 | 35.4 |

The retest recorded 500 direct setting reads taking 0.31 s in total and 16
full power listings during configuration. Only `usr-home` restarted. The
running systems matched the selection and `tree` ran from the new profile.

Measure the first plan separately from the repeated plan. The first plan for
this update took 321.3 s including approval and 220.6 s publishing build
inputs. Publication transferred 7,002 objects and spent 170.7 s awaiting
dom0 admission. Reusing those inputs on the repeated plan avoided this cost.

The dom0 progress log attributed 133.6 s of that wait to `publishing_segment`.
Replaying the same segment in fresh scratch pools on the lab's ext4 filesystem
took 56.3 and 67.0 s with serial publication, and 7.5 and 8.3 s with up to 16
concurrent writers. The second pair reversed run order. Each replay checked
all 7,002 stored extents and file indexes after timing. These isolated runs
used unoptimized test binaries and excluded transfer and builder refresh.

During the second serial replay, native `sys-firewall` stopped when client
discovery timed out. The XenStore `backend/vif` directory lookup took 816 ms
against the original 500 ms deadline. Starting
`sys-firewall` through Qubes restored readiness and the existing deployment
passed verification. Check firewall liveness alongside timings on future runs.

On the eight-core workstation an unrestricted host build also reproduced
the stop without storage replay. Reserving one core still left a 1.35 s gap
in dom0 sampling during compilation. With four cores free the largest sampling
gaps during the two builds were 82 ms and 150 ms. These observations support
limiting competing builds in the nested lab. They do not establish a bound on
XenStore latency or predict behavior on physical hardware.

Client discovery now allows two seconds for one `backend/vif` directory
request. Check both the firewall deadline and Hermit's directory cap when
diagnosing a timeout. Value reads and watch polling retain their 500 ms
limits. Forwarding pauses during the lookup. A reply that returns too late
stops the firewall, even if the last byte arrived in time. An incomplete
QubesDB record has its own two-second limit that includes time already spent
waiting before discovery began.

A XenStore transport timeout leaves the connection unusable for that boot.
Never retry on that stream or treat a timeout as an empty client list. If
`sys-net` has stayed up, a stopped firewall needs a fresh Qubes start. Check
that existing clients regain access and revoked traffic remains blocked.

The Hermit cutover profiles keep `usr-assistant`, `sys-ctrl` and the development
UpdatesProxy on Linux `sys-firewall-old`. Native `sys-firewall` is the default
for reviewed application clients. Both paths share `sys-net`. After restarting
that upstream, the Qubes extension recovers previously running native firewalls
with a fresh VM, including when the old domain still reports Running. Explicit
shutdown/kill requests revoke that running intent. Recovery retains one owned
operation per VM and does not repeat a failed attempt on the same upstream
incarnation. It uses normal Qubes teardown, startup validation and policy
publication; existing connections are lost and clients keep their NetVM.
Toolstack reload reconstructs intent only for authenticated running boots; it
does not infer intent for an absent guest. Manual recovery remains available:
wait for `sys-net` readiness, shut down a running `sys-firewall` with
`qvm-shutdown --force --wait sys-firewall`, then use the normal start/readiness
operation. Upstream change detection compares Xen domain IDs; a restart reusing
the same upstream ID within one Xen boot needs manual recovery. No in-guest
upstream reattachment or fallback to Linux is provided.
Use a fresh image or a reviewed whole-machine lifecycle plan for cutover;
renaming an existing Linux domain does not convert it to Hermit. Retain the
previous image and its offline artifacts for deliberate rollback. Tailnet
enrollment and physical-network acceptance remain separate from local QEMU
validation.

**Deployment retest on 2026-12-24.** One fresh 8-vCPU, 32 GiB QEMU/KVM lab
ran `314baca0` with factory machine `7a8a7745`. Workstation image preparation
took about 26½ minutes before boot. Plan times below come from the controller
and include approval (9, 8 and 26 s respectively). Sign in to the graphical
session before requesting approval. An earlier request before sign-in failed
before building. Replanning before apply returned the same candidate and plan
in all three cases. Apply times come from the lab observer and exclude reboot.

| Scenario | First plan | Repeat plan | Apply outcome |
| --- | ---: | ---: | --- |
| Factory revision | 185 s | 10 s | Stopped after 90 s with `Qubes storage changed before installation`. Resume took 120 s and reboot took 188 s. |
| Single-guest update to `usr-home` | 220 s | 22 s | Verified in 99 s. Only `usr-home` restarted, with a 57 s upper bound on its power interruption. |
| Machine update to `usr-home` and `usr-work` | 172 s | 13 s | Reached reboot-required in 77 s. Before reboot the two power interruptions were bounded by 42 s and 54 s respectively. Reboot took another 209 s. |

For the single-guest update, publishing the same 7,002 objects took 128 s
including 43 s in `publishing_segment`, down from 221 s and 134 s on
`5b39e593`. VM configuration rose from 21 s to 43 s. In both runs 588
operations accounted for about 17–18 s of recorded execution time. The
additional time between operations remains unexplained.

The two-guest update kept `sys-ctrl` running until reboot. After both reboots
dom0 verified the selected host and all 11 guest declarations. Both updated
guests ran their new packages after reboot. Reboot timing ends when systemd
reports running with `sys-ctrl` and `usr-assistant` up. In both shutdown logs
`libvirt-guests` waited 60 s for a guest and reported a libxenlight shutdown
failure, first for `usr-assistant` and then for `usr-work`. Native `sys-firewall`
reported ready after the updates. Its gateway was unreachable in the lab.

Repeat the unchanged machine plan **after reboot**. Both attempts here failed
before apply with `published registration differs from request`. The saved
registration and full Nix database dump were byte-identical (8,421 paths).
Reconstructing `publication_registration` from the live roots, selected system
and empty upper layer yielded only 1,390 paths. All retained entries matched.
Check the publication inputs across boot before attributing this error to
corruption. The running deployment still verified after both failed plans.

```sh
make test-warm
make test-slow
```

These explicitly build and run nested-VM checks. They require the external Nix
store and suitable virtualization support; use disposable test state. Test
selection and VM/storage options are defined in the root Makefile. These checks
do not verify physical hardware or establish Qubes OS security equivalence.

The ordinary `make test-quick` loop remains free of Nix builds and automatic
tool provisioning. Prepare native executables explicitly with `make native-integration-build` first.
