//! Permit only canonical Nix binary-cache lookups. No worker-controlled host,
//! request headers, URL parameters, redirects, credentials or file paths.
//! The public cache sees requested keys. Nix verifies signatures in the guest.
use super::{read_message, records, write_message};
use anyhow::{Result, ensure};
use std::{
    io::{self, BufRead, Read, Seek, Write},
    process::{Command, Stdio},
};

const OBJECT_LIMIT: u64 = 2 * 1024 * 1024 * 1024;
const JOB_LIMIT: u64 = 16 * 1024 * 1024 * 1024;
const REQUEST_LIMIT: usize = 16_384;

fn hash(text: &str, len: usize) -> bool {
    text.len() == len
        && text
            .bytes()
            .all(|b| b"0123456789abcdfghijklmnpqrsvwxyz".contains(&b))
}

fn permitted(key: &str) -> bool {
    if let Some(value) = key.strip_suffix(".narinfo") {
        return hash(value, 32);
    }
    key.strip_prefix("nar/")
        .and_then(|name| name.split_once('.'))
        .is_some_and(|(digest, extension)| {
            hash(digest, 52) && matches!(extension, "nar" | "nar.xz" | "nar.zst" | "nar.bz2")
        })
}

pub(super) fn relay(input: &mut impl BufRead, output: &mut impl Write) -> Result<()> {
    let mut budget = JOB_LIMIT;
    for _ in 0..REQUEST_LIMIT {
        let Some(key): Option<String> = read_message(&mut input.take(128))? else {
            return Ok(());
        };
        ensure!(
            permitted(&key) && budget > 0,
            "invalid worker cache request"
        );
        let mut blob = tempfile::tempfile_in(records::root()?)?;
        let limit = if key.ends_with(".narinfo") {
            1024 * 1024
        } else {
            OBJECT_LIMIT
        }
        .min(budget);
        let status = Command::new("curl")
            .args([
                "--disable",
                "--silent",
                "--fail",
                "--globoff",
                "--proto",
                "=https",
                "--connect-timeout",
                "8",
                "--max-time",
                "60",
                "--max-filesize",
                &limit.to_string(),
            ])
            .arg(format!("https://cache.nixos.org/{key}"))
            .stdin(Stdio::null())
            .stdout(blob.try_clone()?)
            .stderr(Stdio::null())
            .status()?;
        if status.code() == Some(22) {
            write_message(output, &Option::<u64>::None)?;
            continue;
        }
        let len = blob.metadata()?.len();
        ensure!(
            status.success() && len > 0 && len <= limit,
            "binary cache download failed"
        );
        budget -= len;
        blob.rewind()?;
        write_message(output, &Some(len))?;
        ensure!(
            io::copy(&mut blob, output)? == len,
            "truncated cache download"
        );
        output.flush()?;
    }
    anyhow::bail!("too many cache requests")
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_binary_cache_keys_can_leave_the_controller() {
        let info = format!("{}.narinfo", "a".repeat(32));
        let nar = format!("nar/{}.nar.xz", "b".repeat(52));
        assert!(permitted(&info) && permitted(&nar));
        for bad in [
            "https://example.org/".to_owned(),
            format!("../{info}"),
            format!("{nar}?x"),
            format!("{info}\n"),
            format!("{nar}/extra"),
            info.replace('a', "e"),
            format!("{}.narinfo", "a".repeat(33)),
        ] {
            assert!(!permitted(&bad));
        }
    }
}
