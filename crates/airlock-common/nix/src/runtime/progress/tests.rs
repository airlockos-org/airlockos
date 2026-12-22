//! Stage lifetimes, bounded frames and observation-only request status.
use super::framing::PREFIX;
use super::*;
use serde_json::{Value, json};
use std::os::unix::fs::PermissionsExt;

/// Frames survive arbitrary pipe boundaries; remote clocks never determine durations or approval.
#[test]
fn frames_publish_progress_and_failure_without_changing_authority() -> io::Result<()> {
    let temporary = tempfile::tempdir()?;
    let _recording = record_to(temporary.path())?;
    let result = phase("request", || -> Result<(), io::Error> {
        let span = Span::start("building_system");
        let mut remote = span.event.clone();
        remote.id = "dom0:receive:1".into();
        remote.source = "dom0".into();
        remote.stage = "receiving_payload".into();
        remote.timestamp = super::super::now() + 86400.0;
        remote.elapsed_seconds = 2.5;
        remote.metrics = serde_json::from_value(json!({"bytes_completed":10,"bytes_total":20}))?;
        let frame = format!("{PREFIX}{}\n", serde_json::to_string(&remote)?);
        let mut frames = Frames::default();
        for chunk in frame.as_bytes().chunks(7) {
            frames.push(chunk, true);
        }
        let events = fs::read_to_string(temporary.path().join("events.jsonl"))?;
        let observed: Value = serde_json::from_str(events.lines().last().unwrap())?;
        assert_eq!(observed["stage"], "receiving_payload");
        assert_eq!(observed["elapsed_seconds"], 2.5);
        assert_eq!(observed["metrics"]["bytes_completed"], 10);
        assert!(observed.get("decision").is_none());
        remote.state = StageState::Failed;
        remote.error = Some("receiver rejected checksum".into());
        assert!(receive(
            format!("{PREFIX}{}", serde_json::to_string(&remote)?).as_bytes()
        ));
        span.complete();
        Err(io::Error::other("transfer failed"))
    });
    assert!(result.is_err());
    let observed = serde_json::to_value(status(temporary.path())?.unwrap())?;
    assert_eq!(observed["current"]["state"], "failed");
    assert_eq!(observed["current"]["error"], "transfer failed");
    assert!(observed["active"].as_array().unwrap().is_empty());
    assert!(!receive(b"@airlock-progress {}"));
    let mut large = Span::start("bounded_diagnostics");
    large.event.error = Some("界".repeat(4000));
    large.event.metrics.activity = Some(Some("界".repeat(4000)));
    let encoded = wire(&large.event).unwrap();
    assert!(encoded.len() <= 4096);
    assert!(receive(encoded.trim_end().as_bytes()));
    large.complete();
    for path in ["events.jsonl", "status.json", "tools.stderr.log"] {
        assert_eq!(
            fs::metadata(temporary.path().join(path))?
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }
    Ok(())
}

/// A blocked real child still emits heartbeats, and its stderr remains available after failure.
#[test]
fn blocked_helpers_keep_elapsed_status_and_stderr() -> io::Result<()> {
    let temporary = tempfile::tempdir()?;
    let _recording = record_to(temporary.path())?;
    let mut span = Span::start("building_system");
    let result = super::super::process::run(
        std::process::Command::new(std::env::current_exe()?).args([
            "--ignored",
            "--exact",
            "runtime::progress::tests::progress_child",
            "--nocapture",
        ]),
        None,
        Some(Duration::from_secs(10)),
    )
    .map_err(io::Error::other)?;
    assert!(!result.status.success());
    assert!(!String::from_utf8_lossy(&result.stderr).contains(PREFIX));
    let observed = serde_json::to_value(status(temporary.path())?.unwrap())?;
    assert!(observed["current"]["elapsed_seconds"].as_f64().unwrap() >= 1.0);
    assert!(
        observed["last_observation_at"].as_f64().unwrap()
            >= observed["last_progress_at"].as_f64().unwrap()
    );
    assert!(
        fs::read_to_string(temporary.path().join("tools.stderr.log"))?
            .contains("fixture compiler error")
    );
    span.update_bytes(0, 1);
    drop(span);
    assert_eq!(
        serde_json::to_value(status(temporary.path())?.unwrap())?["current"]["state"],
        "failed"
    );
    Ok(())
}

/// Subprocess fixture used by the bounded transport test above.
#[test]
#[ignore = "child fixture invoked by blocked_helpers_keep_elapsed_status_and_stderr"]
fn progress_child() {
    let _span = Span::start("child_build");
    eprintln!("fixture compiler error");
    std::thread::sleep(Duration::from_millis(1200));
    panic!("expected child failure");
}

#[test]
fn oversized_and_partial_lines_cannot_become_frames_at_a_chunk_boundary() {
    let span = Span::start("framing");
    let frame = wire(&span.event).unwrap();
    let large = "x".repeat(4097);
    let input = format!("{large}{frame}{frame}unterminated");
    let expected = format!("{large}{frame}unterminated");
    for size in [1, 127, 4000, 4096, input.len()] {
        let mut frames = Frames::default();
        let mut text = Vec::new();
        for part in input.as_bytes().chunks(size) {
            text.extend(frames.push(part, true));
        }
        text.extend(frames.finish());
        assert_eq!(text, expected.as_bytes());
    }
    span.complete();
}

#[test]
fn each_span_emits_one_terminal_event_including_early_drops() -> io::Result<()> {
    let temporary = tempfile::tempdir()?;
    let _recording = record_to(temporary.path())?;
    Span::start("done").complete();
    drop(Span::start("abandoned"));
    phase("phase", || Ok::<_, io::Error>(()))?;
    let events = fs::read_to_string(temporary.path().join("events.jsonl"))?;
    let states = events
        .lines()
        .map(|line| {
            let item: Value = serde_json::from_str(line).unwrap();
            item["state"].as_str().unwrap().to_owned()
        })
        .collect::<Vec<_>>();
    assert_eq!(
        states,
        [
            "started",
            "completed",
            "started",
            "failed",
            "started",
            "completed"
        ]
    );
    Ok(())
}
