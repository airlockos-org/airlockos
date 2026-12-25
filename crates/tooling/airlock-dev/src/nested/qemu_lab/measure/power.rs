//! Bound power interruptions using consecutive Xen observations on one workstation clock.

use super::*;

/// Running observations before and after a gap or a changed Xen domain identifier.
#[derive(Serialize)]
struct Interruption<'a> {
    /// Domain reported by qvm-ls.
    name: &'a str,
    /// Domain identity preceding the change.
    before: &'a str,
    /// Domain identity when running was observed again.
    after: &'a str,
    /// Start of the last poll that found the original domain running.
    window_start_seconds: f64,
    /// End of the first poll that found the domain running again.
    window_end_seconds: f64,
    /// Entire observation window, including sampling latency.
    upper_bound_seconds: f64,
    /// True when at least one poll recorded a non-running state.
    saw_non_running: bool,
}

/// Last running observation and any subsequent non-running sample for one guest.
struct Running {
    /// The last Xen domain identifier.
    xid: String,
    /// Earliest possible time of that running observation.
    since: f64,
    /// At least one intervening sample showed a different power state.
    gap: bool,
}

/// Independent guest histories. A missing poll is never counted as a shutdown.
#[derive(Default)]
pub(super) struct History {
    /// Only guests observed running at least once have a previous running state.
    running: BTreeMap<String, Running>,
}

/// Missing observations cannot count as evidence of uninterrupted execution.
pub(super) fn continuity(
    initial: &mut BTreeMap<String, String>,
    guests: &[super::GuestName],
    sample: &BTreeMap<String, String>,
) -> anyhow::Result<()> {
    for guest in guests {
        let Some(state) = sample.get(guest.as_str()) else {
            anyhow::bail!("missing live application VM {guest}");
        };
        anyhow::ensure!(
            state.starts_with("Running|")
                && initial
                    .entry(guest.to_string())
                    .or_insert_with(|| state.clone())
                    == state,
            "live application VM {guest} stopped or restarted"
        );
    }
    Ok(())
}

impl History {
    /// Emit each closed interruption once. Open gaps remain visible in the raw samples.
    pub(super) fn record(&mut self, sample: &Sample, output: &mut impl Write) -> Result<()> {
        for (name, row) in &sample.domains {
            let Some(xid) = row.strip_prefix("Running|") else {
                if let Some(previous) = self.running.get_mut(name) {
                    previous.gap = true;
                }
                continue;
            };

            if let Some(previous) = self.running.get(name)
                && (previous.gap || previous.xid != xid)
            {
                let event = Interruption {
                    name,
                    before: &previous.xid,
                    after: xid,
                    window_start_seconds: previous.since,
                    window_end_seconds: sample.elapsed_seconds,
                    upper_bound_seconds: sample.elapsed_seconds - previous.since,
                    saw_non_running: previous.gap,
                };
                serde_json::to_writer(&mut *output, &event)?;
                output.write_all(b"\n")?;
            }

            self.running.insert(
                name.clone(),
                Running {
                    xid: xid.into(),
                    since: sample.poll_started_seconds,
                    gap: false,
                },
            );
        }
        Ok(())
    }
}

#[test]
fn bounds_include_poll_latency_and_restarts_between_samples() -> Result<()> {
    let mut history = History::default();
    let mut events = Vec::new();
    for (index, row) in [
        "Halted|",
        "Running|1",
        "Running|1",
        "Halted|",
        "Running|2",
        "Running|3",
    ]
    .iter()
    .enumerate()
    {
        let sample = Sample {
            poll_started_seconds: index as f64,
            elapsed_seconds: index as f64 + 0.25,
            phase: "activating".into(),
            domains: BTreeMap::from([("usr-home".into(), row.to_string())]),
        };
        history.record(&sample, &mut events)?;
    }

    let rows = serde_json::Deserializer::from_slice(&events)
        .into_iter::<Value>()
        .collect::<serde_json::Result<Vec<_>>>()?;
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0]["upper_bound_seconds"], 2.25);
    assert_eq!(rows[0]["saw_non_running"], true);
    assert_eq!(rows[1]["upper_bound_seconds"], 1.25);
    assert_eq!(rows[1]["saw_non_running"], false);
    Ok(())
}
