//! Read exactly one declared key directly from qubesd. Reconciliation can
//! change related settings, so no observation is reused across decisions.

use super::{GuestName, header, request, success};
use airlock_deployment_core::configuration::Kind;
use anyhow::{Context, Result, bail, ensure};
use std::{path::Path, time::Duration};

/// Environments without the local admin socket use the upstream command client.
/// Once selected, the local transport never retries a failed read through another client.
pub(crate) fn available() -> Result<bool> {
    Ok(Path::new(super::SOCKET).try_exists()?)
}

pub(crate) fn read(kind: Kind, name: &GuestName, key: &str) -> Result<Option<String>> {
    ensure!(
        !key.is_empty() && !key.starts_with('-'),
        "invalid setting key"
    );
    let service;
    let (method, argument) = match kind {
        Kind::Property => ("admin.vm.property.Get", key),
        Kind::Feature => ("admin.vm.feature.Get", key),
        Kind::Service => {
            service = format!("service.{key}");
            ("admin.vm.feature.Get", service.as_str())
        }
    };
    let query = header(name.as_vm_name(), method, argument)?;
    decode(
        kind,
        method,
        &request(&query, &[], Duration::from_secs(60))?,
    )
}

fn decode(kind: Kind, method: &str, reply: &[u8]) -> Result<Option<String>> {
    if !matches!(kind, Kind::Property)
        && let Some(error) = reply.strip_prefix(b"2\0QubesFeatureNotFoundError\0")
    {
        // qubesd sends a (possibly empty) traceback and a terminated message.
        let mut fields = std::str::from_utf8(error)?.split('\0');
        let _traceback = fields.next();
        ensure!(
            fields.next().is_some_and(|message| !message.is_empty())
                && fields.next() == Some("")
                && fields.next().is_none(),
            "invalid missing feature reply"
        );
        return Ok(None);
    }
    let value = std::str::from_utf8(success(reply, method)?)?;
    ensure!(!value.contains('\0'), "invalid Qubes setting");
    let text = match kind {
        Kind::Property => property(value)?,
        Kind::Feature => value,
        // qvm-service reports the truthiness of the raw service feature.
        Kind::Service if value.is_empty() => "off",
        Kind::Service => "on",
    };
    Ok(Some(text.trim_end_matches('\n').to_owned()))
}

fn property(reply: &str) -> Result<&str> {
    let mut fields = reply.splitn(3, ' ');
    ensure!(
        matches!(fields.next(), Some("default=True" | "default=False")),
        "invalid Qubes property default"
    );
    let kind = fields.next().context("missing Qubes property type")?;
    let value = fields.next().context("missing Qubes property value")?;
    match kind {
        "type=str" | "type=vm" | "type=label" => (),
        "type=bool" if matches!(value, "True" | "False") => (),
        "type=int" if value.parse::<i64>().is_ok_and(|i| i.to_string() == value) => (),
        _ => bail!("invalid Qubes property type or value"),
    }
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_complete_missing_feature_exceptions_mean_absence() {
        let missing = b"2\0QubesFeatureNotFoundError\0\0not set\0";
        for kind in [Kind::Feature, Kind::Service] {
            assert_eq!(decode(kind, "get", missing).unwrap(), None);
            for reply in [
                &missing[..missing.len() - 1],
                b"2\0QubesFeatureNotFoundError\0\0",
                b"2\0PermissionDenied\0\0denied\0",
                b"",
                b"0",
                b"0\0\xff",
                b"0\0bad\0",
            ] {
                assert!(decode(kind, "get", reply).is_err());
            }
        }
        assert!(decode(Kind::Property, "get", missing).is_err());
    }

    #[test]
    fn cli_values_preserve_empty_features_and_typed_properties() {
        for (kind, raw, expected) in [
            (Kind::Feature, "0\0", ""),
            (Kind::Feature, "0\0text\n", "text"),
            (Kind::Service, "0\0", "off"),
            (Kind::Service, "0\x001", "on"),
            (Kind::Property, "0\0default=True type=vm ", ""),
            (
                Kind::Property,
                "0\0default=False type=str many words",
                "many words",
            ),
            (Kind::Property, "0\0default=False type=int 2048", "2048"),
            (Kind::Property, "0\0default=True type=bool False", "False"),
        ] {
            assert_eq!(
                decode(kind, "get", raw.as_bytes()).unwrap().as_deref(),
                Some(expected)
            );
        }
        for reply in [
            "default=X type=vm ",
            "default=True type=vm",
            "default=True type=int bad",
            "default=True type=bool ",
            "default=True type=other data",
        ] {
            assert!(property(reply).is_err());
        }
    }
}
