//! Decode one bounded Linux mount table without discarding ambiguous rows.
use airlock_machine_planning::private_storage::{Device, Mount};
use anyhow::{Context, Result, bail, ensure};
use std::{collections::BTreeSet, fs::File, io::Read};

const TABLE_LIMIT: u64 = 4 * 1024 * 1024;

pub(super) fn read() -> Result<Vec<Mount>> {
    let mut table = String::new();
    File::open("/proc/self/mountinfo")?
        .take(TABLE_LIMIT + 1)
        .read_to_string(&mut table)?;
    ensure!(
        table.len() as u64 <= TABLE_LIMIT,
        "private mount observation exceeds limit"
    );
    parse(&table)
}

/// Decode the four escapes emitted by procfs without accepting alternate path spellings.
fn unescape(value: &str) -> Result<String> {
    let mut bytes = Vec::new();
    let mut input = value.as_bytes().iter().copied();
    while let Some(byte) = input.next() {
        if byte != b'\\' {
            bytes.push(byte);
            continue;
        }
        let escape = [input.next(), input.next(), input.next()];
        bytes.push(match escape {
            [Some(b'0'), Some(b'4'), Some(b'0')] => b' ',
            [Some(b'0'), Some(b'1'), Some(b'1')] => b'\t',
            [Some(b'0'), Some(b'1'), Some(b'2')] => b'\n',
            [Some(b'1'), Some(b'3'), Some(b'4')] => b'\\',
            _ => bail!("invalid mountinfo path escape"),
        });
    }
    let path = String::from_utf8(bytes)?;
    ensure!(
        path.starts_with('/')
            && !path.contains('\0')
            && !path.contains("//")
            && !path.split('/').any(|part| part == "." || part == ".."),
        "noncanonical mountinfo path"
    );
    Ok(path)
}

/// Decode write permission without letting a contradictory ro/rw pair count as writable.
fn writable(options: &str) -> Result<bool> {
    let read_only = options.split(',').filter(|option| *option == "ro").count();
    let read_write = options.split(',').filter(|option| *option == "rw").count();
    ensure!(read_only + read_write == 1, "ambiguous mount write mode");
    Ok(read_write == 1)
}

/// Retain all kernel rows, including duplicate mountpoints, for the verified selector.
pub(super) fn parse(table: &str) -> Result<Vec<Mount>> {
    let mut mounts = Vec::new();
    let mut ids = BTreeSet::new();
    for line in table.lines() {
        let fields: Vec<_> = line.split_ascii_whitespace().collect();
        let separator = fields
            .iter()
            .position(|field| *field == "-")
            .context("mountinfo separator")?;
        ensure!(
            separator >= 6 && fields.len() == separator + 4,
            "invalid mountinfo row"
        );
        let id: u64 = fields[0].parse()?;
        let _parent: u64 = fields[1].parse()?;
        ensure!(
            id > 0 && ids.insert(id),
            "duplicate or invalid mount identity"
        );
        let (major, minor) = fields[2].split_once(':').context("mount device number")?;
        let target = unescape(fields[4])?;
        // A mount hiding an initialization source could redirect the upstream helpers even when
        // /rw itself is correct. Worker-store mounts elsewhere under /rw remain legitimate.
        ensure!(
            !["/rw/home", "/rw/usrlocal"].iter().any(|source| {
                target == *source
                    || target
                        .strip_prefix(source)
                        .is_some_and(|tail| tail.starts_with('/'))
            }),
            "private initialization source is overmounted: {target}"
        );
        mounts.push(Mount {
            device: Device {
                major: major.parse()?,
                minor: minor.parse()?,
            },
            root: unescape(fields[3])?,
            target,
            filesystem: fields[separator + 1].to_owned(),
            writable: writable(fields[5])? && writable(fields[separator + 3])?,
            nosuid: fields[5].split(',').any(|option| option == "nosuid"),
            nodev: fields[5].split(',').any(|option| option == "nodev"),
        });
    }
    ensure!(!mounts.is_empty(), "empty mount observation");
    Ok(mounts)
}
