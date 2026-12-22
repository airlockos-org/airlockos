//! Whole-machine transactions bind human review, pool identities and durable recovery state.

pub(super) mod fixture;

mod hermit;

mod review;

mod recovery;

mod admission;

mod boot;

mod maintenance;

mod devices;

use crate::common;
use anyhow::{Context, Result, ensure};
use fixture::*;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs,
    os::unix::fs::symlink,
    path::{Path, PathBuf},
    process::Command,
    time::Duration,
};

/// Require a rejected action to expose the intended guard rather than a later incidental failure.
fn error(value: &Value, expected: &str) {
    assert!(
        value["error"].as_str().unwrap().contains(expected),
        "{value}"
    );
}
