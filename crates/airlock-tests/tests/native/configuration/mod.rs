//! Retained configuration transport keeps validation, source materialization, activation and audit boundaries.

mod fixture;

mod validation;

mod activation;

mod materialization;

mod verification;

mod control;

use crate::common;
use anyhow::Result;
use fixture::Config;
use serde_json::{Value, json};
use std::{fs, io::Read, os::unix::fs::symlink, path::PathBuf, process::Command};
