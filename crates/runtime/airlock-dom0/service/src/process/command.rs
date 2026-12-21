//! Common environment for all owned launches and process replacements.
use std::{
    ffi::{OsStr, OsString},
    process::Command,
};

/// Remove ambient staging state before installing the operation's checked environment.
pub(super) fn helper(program: &OsStr, args: &[OsString], env: &[(OsString, OsString)]) -> Command {
    let mut command = Command::new(program);
    command
        .args(args)
        .env_remove("AIRLOCK_STAGED_GENERATIONS")
        .env_remove("AIRLOCK_SETUP_RUN_ID")
        .envs(env.iter().cloned());
    command
}
