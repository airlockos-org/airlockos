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
make machine-plan DEPLOY_TARGET=user@TARGET
```

Use the installed `airlock machine guest-plan --target VM` and
`guest-apply --target VM` path for a software change confined to one declared
Linux VM. It builds that guest's artifacts and retains the remaining machine
baseline. Use whole-machine planning for topology, routing, host or policy
changes, and changes that must activate together across VMs. Source approval
still precedes either build path.

Source approval occurs before evaluation and building. An approved or accepted
request is not a completed plan or deployment. Follow its returned request ID
inside usr-assistant with `airlock machine review-status --request-id REQUEST_ID`
and wait for the plan. Review its affected VMs, restarts, and reboot requirement
before applying:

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

Compare cold and repeated plans for the same commit, then measure a single guest,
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
Measure a fresh first plan to establish the end-to-end saving.

During the second serial replay, native `sys-firewall` stopped when client
discovery timed out. The XenStore `backend/vif` directory lookup took 816 ms
against a 500 ms deadline. Starting
`sys-firewall` through Qubes restored readiness and the existing deployment
passed verification. Check firewall liveness alongside timings on future runs.

On the eight-core workstation an unrestricted host build also reproduced
the stop without storage replay. Reserving one core still left a 1.35 s gap
in dom0 sampling during compilation. With four cores free the largest sampling
gaps during the two builds were 82 ms and 150 ms. These observations support
limiting competing builds in the nested lab. They do not establish a bound on
XenStore latency or predict behavior on physical hardware.

When diagnosing a discovery timeout, check both the firewall deadline and
Hermit's independent 500 ms XenStore read cap. A transport timeout leaves the
connection unusable for the rest of that boot. Never retry on that stream or
treat a timeout as an empty client list. If `sys-net` has stayed up, a stopped
firewall needs a fresh Qubes start. Check that existing clients regain access
and that revoked traffic remains blocked before declaring recovery.

For a longer discovery deadline experiment, inject delays both while waiting
for the reply and after the last byte arrives. A successful read can return
late if the guest was descheduled after the final deadline check. Check elapsed
time again on return and exercise a policy change during the stall. QubesDB
enforces its own two-second deadline on an incomplete record, including time
already spent waiting before discovery began.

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
