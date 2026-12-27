//! Follow a real controller request. Observation must never submit, approve or retry activation.

mod power;
mod recheck;

use super::*;
use airlock_machine_core::{
    controller_job::{JobStatusReply, Outcome},
    model::{
        DeploymentOperation, MachineStatusPhase, OperationAuthority, Phase, Plan, TransactionId,
    },
};
use airlock_nix_core::{
    identity::{GuestName, JobId, ReviewId},
    job::JobStatus,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::Write,
};

/// Expected effects of one previously submitted lab request.
#[derive(ClapArgs, Serialize)]
pub(super) struct Args {
    /// Identifier printed by airlock machine in usr-assistant.
    #[arg(long)]
    request_id: JobId,
    /// Expected committed machine source, independent of the running lab image.
    #[arg(long)]
    revision: GitRevision,
    /// Require verified activation. By default require a prepare request.
    #[arg(long)]
    apply: bool,
    /// Allow declared VM configuration reconciliation, without allowing extra restarts.
    #[arg(long)]
    allow_reconcile: bool,
    /// Require application-only activation and uninterrupted Xen instances for all changed guests.
    #[arg(long, requires = "changed", conflicts_with_all = ["reboot", "affected"])]
    live_applications: bool,
    /// Exact set of changed VMs. Omit for a no-op or host-only update.
    #[arg(long)]
    changed: Vec<GuestName>,
    /// Additional guests allowed to be affected, for example dependants of a changed VM.
    #[arg(long)]
    affected: Vec<GuestName>,
    /// Require a planned host reboot. The observer never reboots the lab.
    #[arg(long)]
    reboot: bool,
    /// Upper bound for this observer, independent of the controller and dom0 deadlines.
    #[arg(long, default_value_t=3600, value_parser=clap::value_parser!(u64).range(1..=14400))]
    timeout: u64,
}

/// Only the fields needed to correlate the detached operation with the reviewed request.
#[derive(Deserialize)]
struct Activation {
    /// The selected transaction can be reused when the worker only verifies.
    id: Option<TransactionId>,
    /// Deployment directory recorded by dom0.
    release: Option<PathBuf>,
    /// Host closure used for the latest observation.
    host_running: Option<StorePath>,
    /// A previous transaction can still be visible immediately after dispatch.
    operation: Option<DeploymentOperation>,
    /// Recorded effects may differ from the earlier preflight plan.
    plan: Option<Plan>,
    /// Revision of this transaction, including the rollback destination on recovery.
    revision: Option<GitRevision>,
    /// Baseline labels are intentionally ignored until an operation matches.
    phase: MachineStatusPhase,
    /// A complete journal cannot establish that a different host is running it.
    host_matches_selection: Option<bool>,
    /// Verification recorded by the coordinator.
    verified_at: Option<f64>,
}

impl Activation {
    fn phase(&self, approval: &ReviewId, revision: &GitRevision) -> Result<Option<Phase>> {
        let Some(DeploymentOperation {
            authority: OperationAuthority::Reviewed { request_id, .. },
            ..
        }) = &self.operation
        else {
            return Ok(None);
        };

        if request_id != approval {
            return Ok(None);
        }
        ensure!(
            self.revision.as_ref() == Some(revision),
            "reviewed operation is no longer activating the requested revision"
        );

        let MachineStatusPhase::Deployment(phase) = self.phase else {
            anyhow::bail!("reviewed operation lacks a deployment phase")
        };
        if phase == Phase::Complete {
            ensure!(
                self.host_matches_selection == Some(true)
                    && self.verified_at.is_some_and(|time| time > 0.0),
                "completion lacks host or verification evidence"
            );
        }
        Ok(Some(phase))
    }
}

fn check_plan(plan: &Plan, args: &Args) -> Result<()> {
    if args.live_applications {
        ensure!(
            plan.live_applications
                && !plan.stage.is_empty()
                && plan.stage.iter().all(|name| plan.configure.contains(name))
                && plan.stop.is_empty()
                && plan.start.is_empty()
                && plan.affected.is_empty()
                && plan.changed.is_empty(),
            "expected a live application plan without restarts"
        );
    }
    ensure!(
        plan.revision.as_ref() == Some(&args.revision),
        "plan is for a different or unknown revision"
    );
    let expected = args.changed.iter().collect::<BTreeSet<_>>();
    let actual = plan.changed().iter().collect::<BTreeSet<_>>();
    ensure!(
        actual == expected && plan.changed().len() == expected.len(),
        "unexpected changes: {actual:?}, expected {expected:?}"
    );
    ensure!(
        plan.host_reboot_required == Some(args.reboot),
        "unexpected or unknown reboot requirement"
    );

    let allowed = args
        .changed
        .iter()
        .chain(&args.affected)
        .map(GuestName::as_vm_name)
        .collect::<BTreeSet<_>>();

    // Guest and machine plans reconcile declarations. Keep that opt-in separate
    // from restarts, generation staging and other effects on those same guests.
    let mut effects = plan.clone();
    if args.allow_reconcile {
        effects.configure.clear();
    }
    let affected = effects.affected_vms();
    ensure!(
        affected.is_subset(&allowed),
        "unexpected guest impact: {affected:?}, allowed {allowed:?}"
    );
    Ok(())
}

/// Query the same named QEMU monitor before each bounded loopback SSH observation.
fn observe(
    instance: &Instance,
    record: &InstanceRecord,
    words: &[&str],
) -> Result<process::Output> {
    ensure!(instance.monitor()?.is_some(), "QEMU lab stopped");

    let mut command = instance.context.native(&["nested", "ssh", "--"])?;
    command
        .env("AIRLOCK_VM_SSH_PORT", record.launch.ssh_port.to_string())
        .arg(support::join(words));
    process::run(&mut command, None, Some(Duration::from_secs(45)))
        .context("run bounded lab observation")
}

/// Offline installation stops qubesd under the machine lock. Preserve the last
/// known power sample across this gap. SSH, protocol and journal failures still
/// terminate observation.
fn inventory(phase: &str, output: process::Output) -> Result<BTreeMap<String, String>> {
    if phase == "configuring" && !output.status.success() && output.stdout.is_empty()
        && String::from_utf8_lossy(&output.stderr).lines().any(|line| {
            line.starts_with("qubesadmin.exc.QubesDaemonCommunicationError: Failed to connect to qubesd service:")
        })
    {
        return Ok(BTreeMap::new());
    }
    domains(&output.checked("lab power observation")?)
}

/// Preserve Xen state and IDs so samples distinguish restart, continued execution and absence.
/// These are power-state observations, not application readiness timestamps.
fn domains(bytes: &[u8]) -> Result<BTreeMap<String, String>> {
    let mut states = BTreeMap::new();
    for line in std::str::from_utf8(bytes)?.lines() {
        let (name, state) = line.split_once('|').context("invalid qvm-ls row")?;
        let (power, xid) = state.split_once('|').context("missing XID column")?;
        ensure!(
            !power.is_empty()
                && !xid.contains('|')
                // The administrative domain has no guest XID in qvm-ls.
                && (power != "Running" || (name == "dom0" && xid == "-") || xid.parse::<std::num::NonZeroU32>().is_ok())
                && !name.is_empty()
                && states.insert(name.into(), state.into()).is_none(),
            "invalid or repeated VM identity"
        );
    }

    ensure!(!states.is_empty(), "empty VM inventory");
    Ok(states)
}

/// A local clock measures observation intervals. Controller and guest timestamps use their own clocks.
#[derive(Serialize)]
struct Sample {
    /// Start of the guest power query, used to include SSH latency in each bound.
    poll_started_seconds: f64,
    /// Monotonic time since the observer started, independent of VM clock synchronization.
    elapsed_seconds: f64,
    /// Controller phase until dispatch, then the matching dom0 phase.
    phase: String,
    /// Power and Xen identity for every domain observed during activation.
    domains: BTreeMap<String, String>,
}

/// The controller has a terminal handoff state, while dom0 can still be working.
enum Follow {
    /// Approval and preparation are observed through usr-assistant.
    Controller,
    /// Only the corresponding protected decision can complete this request.
    Dom0 {
        /// Protected approval linked to the controller job.
        approval: ReviewId,
        /// A recheck can retain a transaction with a different approval.
        recheck: Option<recheck::Worker>,
    },
    /// Either the plan was returned or the deployment was verified.
    Done,
}

impl Follow {
    /// Check the request identity before interpreting any progress or plan.
    fn controller(reply: JobStatusReply, args: &Args) -> Result<Self> {
        let job = reply.job;
        ensure!(
            job.request_id() == &args.request_id,
            "controller returned a different request"
        );

        let request = job.request().context("request has no source identity")?;
        ensure!(
            request.revision == args.revision,
            "controller returned a different revision"
        );
        ensure!(
            if args.apply {
                request.action.is_apply()
            } else {
                request.action.is_prepare()
            },
            "unexpected request action"
        );

        let status = job.status();
        if status.is_active() {
            return Ok(Self::Controller);
        }

        match (status, job.result()) {
            (JobStatus::Prepared, Some(Outcome::Prepared(result)))
                if request.action.is_prepare() =>
            {
                job.authorization_id()
                    .context("plan has no protected approval")?;
                check_plan(result.plan(), args)?;
                Ok(Self::Done)
            }
            (JobStatus::DeploymentStarted, Some(Outcome::Started(result)))
                if request.action.is_apply() =>
            {
                check_plan(result.planned.plan(), args)?;
                Ok(Self::Dom0 {
                    approval: job
                        .authorization_id()
                        .context("deployment has no protected approval")?
                        .clone(),
                    recheck: recheck::Worker::for_plan(
                        result.planned.plan(),
                        result.unit.as_str(),
                        result.planned.candidate().or(result
                            .planned
                            .report()
                            .transport
                            .release
                            .as_deref()),
                    ),
                })
            }
            _ => anyhow::bail!(
                "controller stopped at {status:?}: {detail}",
                detail = job.failure_message().unwrap_or("missing expected outcome")
            ),
        }
    }
}

/// Observe without submitting source, taking a deployment lock or authorizing any operation.
pub(super) fn run(instance: &Instance, record: &InstanceRecord, args: Args) -> Result<()> {
    let evidence = tempfile::Builder::new()
        .prefix("deployment-")
        .tempdir_in(&instance.context.logs)?
        .keep();
    eprintln!("Deployment evidence in {path}", path = evidence.display());
    support::record(&evidence.join("instance.json"), record)?;
    support::record(&evidence.join("expected.json"), &args)?;

    let mut samples = File::create(evidence.join("samples.jsonl"))?;
    let mut interruptions = File::create(evidence.join("interruptions.jsonl"))?;
    let mut history = power::History::default();
    let mut continuous = BTreeMap::new();
    let started = Instant::now();
    let mut follow = Follow::Controller;
    let mut previous = String::new();
    let command = format!(
        "airlock machine review-status --request-id {id}",
        id = args.request_id.as_str()
    );

    loop {
        ensure!(
            started.elapsed() < Duration::from_secs(args.timeout),
            "observation timed out, inspect the existing request before retrying"
        );

        let tracking = matches!(follow, Follow::Dom0 { .. });
        let (phase, next) = match follow {
            Follow::Controller => {
                let bytes = observe(
                    instance,
                    record,
                    &[
                        "sudo",
                        "-n",
                        "qvm-run",
                        "--no-autostart",
                        "-p",
                        "--user",
                        "user",
                        "usr-assistant",
                        &command,
                    ],
                )?
                .checked("lab controller observation")?;
                support::atomic(&evidence.join("review.json"), &bytes)?;
                let reply: JobStatusReply = serde_json::from_slice(&bytes)?;
                (
                    reply.job.status().as_str().to_owned(),
                    Follow::controller(reply, &args),
                )
            }
            Follow::Dom0 { approval, recheck } => {
                let bytes = observe(
                    instance,
                    record,
                    &["sudo", "-n", "airlock-dom0-service", "status"],
                )?
                .checked("lab activation observation")?;
                support::atomic(&evidence.join("activation.json"), &bytes)?;
                let status: Activation = serde_json::from_slice(&bytes)?;
                let mut phase = status.phase(&approval, &args.revision)?;
                if let Some(worker) = &recheck
                    && matches!(phase, None | Some(Phase::Complete))
                {
                    phase = worker.observe(instance, record, &status, &args.revision, &evidence)?;
                } else if phase == Some(Phase::Complete) {
                    check_plan(
                        status.plan.as_ref().context("missing activated plan")?,
                        &args,
                    )?;
                }
                let label = match phase {
                    Some(p) => serde_json::from_value(serde_json::to_value(p)?)?,
                    None => "waiting-for-dom0".to_owned(),
                };
                let next = match phase {
                    Some(Phase::Failed) => Err(anyhow::anyhow!("dom0 reported deployment failure")),
                    Some(Phase::RebootRequired) => Err(anyhow::anyhow!(
                        "host reboot and local verification still required"
                    )),
                    Some(Phase::Complete) => Ok(Follow::Done),
                    _ => Ok(Follow::Dom0 { approval, recheck }),
                };
                (label, next)
            }
            Follow::Done => return Ok(()),
        };

        let poll_started_seconds = started.elapsed().as_secs_f64();
        let domains = if args.live_applications
            || previous.is_empty()
            || tracking
            || matches!(next, Ok(Follow::Dom0 { .. }))
        {
            inventory(
                &phase,
                observe(
                    instance,
                    record,
                    &[
                        "sudo",
                        "-n",
                        "qvm-ls",
                        "--raw-data",
                        "--fields",
                        "NAME,STATE,XID",
                    ],
                )?,
            )?
        } else {
            BTreeMap::new()
        };

        let sample = Sample {
            poll_started_seconds,
            elapsed_seconds: started.elapsed().as_secs_f64(),
            phase,
            domains,
        };
        serde_json::to_writer(&mut samples, &sample)?;
        samples.write_all(b"\n")?;
        history.record(&sample, &mut interruptions)?;
        if args.live_applications {
            power::continuity(&mut continuous, &args.changed, &sample.domains)?;
        }
        if previous != sample.phase {
            support::print(&sample)?;
            previous = sample.phase;
        }

        follow = next?;
        match follow {
            Follow::Done => return Ok(()),
            Follow::Controller => std::thread::sleep(Duration::from_secs(5)),
            Follow::Dom0 { .. } => std::thread::sleep(Duration::from_secs(1)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// Use real wire identifiers to exercise the dispatch-to-dom0 boundary.
    fn args() -> Result<Args> {
        Ok(Args {
            request_id: "1".repeat(32).parse()?,
            revision: "2".repeat(40).parse()?,
            apply: false,
            allow_reconcile: false,
            live_applications: false,
            changed: Vec::new(),
            affected: Vec::new(),
            reboot: false,
            timeout: 30,
        })
    }

    /// An ordinary restart of exactly the expected VMs is still a failed live trial.
    #[test]
    fn live_requires_a_stable_guest_and_an_explicit_plan() -> Result<()> {
        let mut expected = args()?;
        expected.live_applications = true;
        expected.changed.push("usr-home".parse()?);
        let mut plan = Plan {
            revision: Some(expected.revision.clone()),
            configure: expected.changed.clone(),
            stage: expected.changed.clone(),
            live_applications: true,
            ..Plan::default()
        };
        check_plan(&plan, &expected)?;
        plan.stop = expected.changed.clone();
        assert!(check_plan(&plan, &expected).is_err());
        plan.live_applications = false;
        plan.changed = expected.changed.clone();
        assert!(check_plan(&plan, &expected).is_err());
        let mut initial = BTreeMap::new();
        let mut check = |rows| power::continuity(&mut initial, &expected.changed, &domains(rows)?);
        check(b"usr-home|Running|7")?;
        check(b"usr-home|Running|7")?;
        assert!(check(b"usr-home|Running|8").is_err());
        assert!(check(b"usr-home|Halted|-1").is_err());
        assert!(check(b"usr-work|Running|7").is_err());
        Ok(())
    }

    #[test]
    fn plan_limits_direct_and_indirect_effects() -> Result<()> {
        let mut expected = args()?;
        let mut plan = Plan::default();
        assert!(check_plan(&plan, &expected).is_err());
        plan.revision = Some(expected.revision.clone());
        check_plan(&plan, &expected)?;

        plan.configure.push("usr-home".parse()?);
        assert!(check_plan(&plan, &expected).is_err());
        expected.allow_reconcile = true;
        check_plan(&plan, &expected)?;

        plan.stop.push("usr-home".parse()?);
        assert!(check_plan(&plan, &expected).is_err());
        plan.changed = vec!["usr-work".parse()?, "usr-home".parse()?];
        expected.changed = plan.changed.iter().rev().cloned().collect();
        check_plan(&plan, &expected)?;

        plan.start.push("sys-net".parse()?);
        assert!(check_plan(&plan, &expected).is_err());
        expected.affected = plan.start.clone();
        check_plan(&plan, &expected)?;

        plan.host_reboot_required = None;
        assert!(check_plan(&plan, &expected).is_err());
        plan.host_reboot_required = Some(true);
        assert!(check_plan(&plan, &expected).is_err());
        expected.reboot = true;
        check_plan(&plan, &expected)
    }

    #[test]
    fn detached_handoff_still_requires_the_matching_dom0_operation() -> Result<()> {
        let mut expected = args()?;
        let revision = &expected.revision;
        let mut wire = json!({
            "request_id": expected.request_id,
            "request": {
                "schema": "airlock.sys-ctrl-guest-request.v1",
                "action": "machine-apply",
                "target": null,
                "archive_bytes": 1200,
                "revision": revision,
                "lock_hash": "b".repeat(64)
            },
            "authorization_id": "a".repeat(64),
            "decision": "approved",
            "status": "deployment_started",
            "result": {
                "unit": "airlock-machine-deploy-123-456",
                "plan": Plan { revision: Some(revision.clone()), ..Plan::default() }
            }
        });
        assert!(Follow::controller(serde_json::from_value(wire.clone())?, &expected).is_err());

        expected.apply = true;
        let next = Follow::controller(serde_json::from_value(wire.clone())?, &expected)?;
        assert!(
            matches!(next, Follow::Dom0 { approval, .. } if approval.as_str() == "a".repeat(64))
        );

        wire["request_id"] = json!("0".repeat(32));
        assert!(Follow::controller(serde_json::from_value(wire)?, &expected).is_err());
        Ok(())
    }

    #[test]
    fn only_verified_completion_of_this_approval_counts() -> Result<()> {
        let revision = args()?.revision;
        let approval = "3".repeat(64).parse()?;
        let mut activation: Activation = serde_json::from_value(json!({
            "phase": "complete",
            "operation": {
                "id": "42",
                "authority": {
                    "kind": "reviewed",
                    "request_id": "3".repeat(64),
                    "decision": "4".repeat(64),
                    "release": "/releases/candidate",
                    "fingerprint": "5".repeat(64)
                }
            },
            "revision": revision,
            "host_matches_selection": true,
            "verified_at": 17.1
        }))?;
        assert_eq!(activation.phase(&"6".repeat(64).parse()?, &revision)?, None);
        assert!(
            activation
                .phase(&approval, &"7".repeat(40).parse()?)
                .is_err()
        );
        assert_eq!(
            activation.phase(&approval, &revision)?,
            Some(Phase::Complete)
        );

        activation.verified_at = None;
        assert!(activation.phase(&approval, &revision).is_err());
        activation.verified_at = Some(17.1);
        activation.host_matches_selection = Some(false);
        assert!(activation.phase(&approval, &revision).is_err());

        activation.phase = MachineStatusPhase::Deployment(Phase::RebootRequired);
        assert_eq!(
            activation.phase(&approval, &revision)?,
            Some(Phase::RebootRequired)
        );
        Ok(())
    }

    #[test]
    fn only_a_qubesd_outage_during_configuration_is_a_missing_power_sample() {
        use std::os::unix::process::ExitStatusExt;
        let failure = |detail: &str| process::Output {
            status: std::process::ExitStatus::from_raw(1 << 8),
            stdout: Vec::new(),
            stderr: detail.as_bytes().to_vec(),
        };
        let offline = "qubesadmin.exc.QubesDaemonCommunicationError: Failed to connect to qubesd service: [Errno 2] No such file or directory";
        assert!(
            inventory("configuring", failure(offline))
                .unwrap()
                .is_empty()
        );
        assert!(inventory("complete", failure(offline)).is_err());
        assert!(inventory("configuring", failure("SSH connection failed")).is_err());
    }

    #[test]
    fn domain_samples_keep_halted_vms_and_reject_ambiguous_rows() -> Result<()> {
        let rows = domains(b"dom0|Running|-\nusr-home|Running|7\nusr-work|Halted|-1\n")?;
        assert_eq!(rows["dom0"], "Running|-");
        assert!(domains(b"usr-home|Running|-\n").is_err());
        assert_eq!(rows["usr-home"], "Running|7");
        assert_eq!(rows["usr-work"], "Halted|-1");
        assert!(domains(b"usr-home|Running|7\nusr-home|Running|9\n").is_err());
        assert!(domains(b"usr-home|Running\n").is_err());
        Ok(())
    }
}
