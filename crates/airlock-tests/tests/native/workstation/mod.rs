//! Exercise committed source selection and reviewed deployment through the prepared workstation command.

use crate::common;
use airlock_tests::{
    dialogue::Dialogue,
    process::{binary, run},
    repository::{Repository, git},
};
use anyhow::{Context, Result, ensure};
use flate2::read::GzDecoder;
use serde_json::{Value, json};
use std::{
    fs,
    os::unix::fs::symlink,
    process::Command,
    time::{Duration, Instant},
};

/// Read a successful CLI report without obscuring tool diagnostics.
fn report(command: &mut Command) -> Result<Value> {
    Ok(serde_json::from_slice(&run(command, None)?.checked()?)?)
}

/// Record the application pin through the same machine input edge as a real lock.
fn application_lock(locked: Value) -> Value {
    json!({
        "version": 7,
        "root": "root",
        "nodes": {
            "root": {"inputs":{"airlock-machine":"airlock-machine"}},
            "airlock-machine": {"inputs":{"airlock-apps":"airlock-apps"}},
            "airlock-apps": {"locked":locked}
        }
    })
}

mod install;

mod image;

mod budget;

mod deploy;

mod source;
