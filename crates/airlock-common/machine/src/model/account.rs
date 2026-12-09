//! Account declarations in current and older Airlock Linux guest systems.

use anyhow::{Context, Result};

/// Read the account from the selected guest system. Only an absent declaration permits
/// using the StartApp configuration installed by earlier Airlock releases.
pub fn guest_primary_account(
    mut read: impl FnMut(&str) -> Result<Option<String>>,
) -> Result<String> {
    if let Some(user) = read("airlock-primary-user")? {
        return Ok(user);
    }
    let config = read("etc/qubes/rpc-config/qubes.StartApp")?
        .context("cannot determine the selected guest's primary account")?;
    Ok(config
        .trim()
        .strip_prefix("force-user='")
        .and_then(|text| text.strip_suffix('\''))
        .context("invalid legacy guest account declaration")?
        .to_owned())
}
