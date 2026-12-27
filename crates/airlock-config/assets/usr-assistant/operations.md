# Installed-machine operations

Open usr-assistant: Console and work from `~/airlockos-machine`. The checkout and
private application data survive system updates. Local changes do not require pushing to an upstream
remote.

## Plan and apply

Before editing system configuration:

```sh
airlock machine status
```

The operator runs `sudo airlock-dom0-service verify` locally in dom0 to check
the running generations and record completion. Compare the recorded deployed source with the checkout, including committed and
uncommitted changes. Stop for older undeployed work, an incomplete or failed
deployment, a required reboot, or an unknown baseline. Follow the checkout's
`AGENTS.md` for resolving and rechecking that state.

A fresh USB reports `phase: image-baseline` and `selection: null`. Its source is
in `baseline.revision` and `baseline.lock_hash`; successful `verify` checks that
image and the running VM generations before the first deployment. An
uninitialized baseline means startup must finish before verification can pass.

After making and committing the intended changes:

```sh
airlock machine prepare
```

Airlock Control requests source approval before evaluation and building.
An approved reply means work can continue; it does not establish success. Follow
the returned request ID until the job reports `prepared`.

```sh
airlock machine review-status --request-id REQUEST_ID
```

Check `result.plan` for affected VMs, restarts and any required dom0 reboot
before applying the same committed source.

```sh
airlock machine apply
airlock machine status
```

An unchanged approval can cover `prepare` and `apply` for the same source and baseline.
For changes limited to an existing VM, use `airlock machine guest-prepare --target VM`
and `airlock machine guest-apply --target VM`. Topology, new VMs, routing,
preferences, and dom0 policy use the whole-machine route.

## Personal applications

In `vms/usr-home.nix` and `vms/usr-work.nix`, put ordinary user applications
in `airlock.applications = with pkgs; [ firefox ];` inside the module.
Edit that list to install, upgrade or remove software. Commit and review the
change like any other machine configuration. Use a whole-machine plan when
changing both guests together. Keep drivers, services, privileged helpers and
system integration in their normal NixOS options.

Check the approved plan for `live_applications`. A live update changes which
programs new launches see. Close all existing instances and reopen the program
to use an upgrade. Removal leaves running instances and their files accessible
until VM shutdown. Shut the VM down if revocation matters. Rollback leaves
private data intact and older software may be unable to read newer profiles.

Mixed changes, an unprepared baseline or exhaustion of the four additional
disk pairs can require a restart. Review the actual stop and start lists.

## Recovery

Activation runs in a detached dom0 worker. A usr-assistant restart closes its
applications and remote connections; reconnect and inspect status afterwards.
If a dom0 reboot is required, verify again after the machine restarts.

The operator inspects status and chooses `sudo airlock-dom0-service resume` or
`sudo airlock-dom0-service rollback` at the local dom0 console. These commands
remain available when sys-ctrl is stopped.
Rollback restores system software and configuration, leaving private application
data at its current state. A returned request or completed build is not proof
of deployment; verify the worker outcome and running generations.

The installed Nix command selects usr-assistant's pool-backed builder. Do not run
external-development GC targets against it or collect the shared pool or dom0
store. State and logs are under `~/.local/state/airlock`.
