//! Kill a separate worker halfway through each replayable mount operation.
//! PID 1 owns the trusted inventories and never infers completion from an exit.

use super::{disk, inventory};
use airlock_vm_init::live::objects::{Goal, Layer, Recovery, Store};
use std::{
    fs, io,
    os::unix::{fs::MetadataExt, process::ExitStatusExt},
    process::Command,
};

/// Reopen the session from the boot fixture and independently named devices.
fn observed() -> io::Result<Recovery> {
    let base = fs::metadata(disk("base-index")?)?.rdev();
    Store::open(base, inventory("/before")?)?.recover(
        &disk("delta-index")?,
        &disk("delta-data")?,
        inventory("/added")?,
    )
}

/// Pause at an exact interruption point so the parent can send SIGKILL.
pub(super) fn worker(mode: &str) -> io::Result<()> {
    let Recovery::Staged(layer) = observed()? else {
        panic!("missing staged layer")
    };
    let stop = inventory("/added")?.len().div_ceil(2);
    let goal = match mode {
        "publish" => Goal::Visible,
        "withdraw" => Goal::Hidden,
        _ => panic!("unknown interruption"),
    };
    layer.apply(goal, |completed| {
        if completed == stop {
            println!("interrupt");
            loop {
                std::thread::park();
            }
        }
    })
}

/// Verify that the worker actually died after reaching the partial state.
fn interrupt(mode: &str) -> io::Result<()> {
    use std::{
        io::{BufRead, BufReader},
        process::Stdio,
    };
    let mut worker = Command::new("/init")
        .arg(mode)
        .stdout(Stdio::piped())
        .spawn()?;
    let mut line = String::new();
    BufReader::new(worker.stdout.take().unwrap()).read_line(&mut line)?;
    assert_eq!(line.trim(), "interrupt");
    worker.kill()?;
    assert_eq!(worker.wait()?.signal(), Some(9));
    println!("AIRLOCK_LIVE_INTERRUPTED {mode}");
    Ok(())
}

/// Interrupt both directions before a separate measured apply and rollback.
/// Refuse substitution of the data disk or the approved object inventory.
pub(super) fn exercise(session: &Store) -> io::Result<Layer> {
    let metadata = disk("delta-index")?;
    let data = disk("delta-data")?;
    let mut wrong = inventory("/added")?;
    assert!(
        session
            .recover(&metadata, &disk("base-data")?, wrong.clone())
            .is_err()
    );
    wrong.pop_first();
    assert!(session.recover(&metadata, &data, wrong).is_err());
    interrupt("publish")?;
    let Recovery::Staged(layer) = observed()? else {
        panic!("missing interrupted publication")
    };
    layer.publish()?;
    interrupt("withdraw")?;
    let Recovery::Staged(resumed) = observed()? else {
        panic!("missing interrupted withdrawal")
    };
    resumed.detach()?;
    let Recovery::Withdrawn(retired) = observed()? else {
        panic!("expected withdrawn layer")
    };
    assert!(layer.publish().is_err());
    retired.reclaim(&metadata, &data)?;
    assert!(observed().is_err());
    assert!(retired.reclaim(&metadata, &data).is_err());
    println!("AIRLOCK_LIVE_REPLAYED");
    Ok(layer)
}
