//! Store local JSON records with explicit writer exclusion and conflict detection.
//! Reading a snapshot never acquires a writer lock or changes stored state.
//!
//! A store reserves separate lock/record namespaces. Publication is private and
//! requires the matching resource guard and a current, unforgeable snapshot.
//! The directory owner must keep this namespace trusted and stable.

mod linux_owner;

mod lock;

mod store;

pub use lock::{
    LockHolder, LockObservation, LockOwnerDetails, OperationKind, OperationLock, OperationOwner,
};
pub use store::{Record, RecordSnapshot, RecordWriter, ResourceKey, StateStore};

use crate::{
    Error, Result,
    error::io_error,
    wire::{validate_json, validate_json_reader},
};
use airlock_fs::{ParentSymlinks, ReplaceError};
use rustix::fs::{Mode, OFlags, open};
use serde::{Serialize, de::DeserializeOwned};
use std::{
    fs::{self, File, Permissions},
    io::{Read, Seek, Write},
    os::unix::fs::PermissionsExt,
    path::Path,
};

fn open_file(path: &Path, flags: OFlags, mode: Mode) -> Result<File> {
    let descriptor = open(
        path,
        flags | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
        mode,
    )
    .map_err(|error| io_error("open file", path, error.into()))?;
    let file = File::from(descriptor);
    if !file
        .metadata()
        .map_err(|error| io_error("inspect file", path, error))?
        .is_file()
    {
        return Err(Error::NotRegularFile {
            path: path.to_owned(),
        });
    }

    Ok(file)
}

/// Read one bounded regular-file snapshot. Final-component symlinks, devices,
/// directories and FIFOs are rejected. Never repair or skip a damaged record.
pub fn read_json<T: DeserializeOwned>(path: &Path, limit: u64) -> Result<T> {
    let file = open_file(path, OFlags::RDONLY, Mode::empty())?;
    read_file_json(&file, path, limit)
}

fn read_file_json<T: DeserializeOwned>(file: &File, path: &Path, limit: u64) -> Result<T> {
    parse_json(&read_bytes(file, path, limit)?, path)
}

/// Preserve the original bytes of a bounded regular file for independent hashing and validation.
pub(crate) fn read_record(path: &Path, limit: u64) -> Result<Vec<u8>> {
    let file = open_file(path, OFlags::RDONLY, Mode::empty())?;
    read_bytes(&file, path, limit)
}

fn read_bytes(file: &File, path: &Path, limit: u64) -> Result<Vec<u8>> {
    let read_limit = limit.checked_add(1).ok_or(Error::InvalidField {
        field: "record limit",
        expected: "a byte limit smaller than u64::MAX",
    })?;

    let mut bytes = Vec::new();
    file.take(read_limit)
        .read_to_end(&mut bytes)
        .map_err(|error| io_error("read record", path, error))?;
    if bytes.len() as u64 > limit {
        return Err(Error::RecordTooLarge {
            path: path.to_owned(),
            limit,
        });
    }

    Ok(bytes)
}

/// Parse one complete record without ambiguous duplicate keys, including in
/// unknown metadata. Callers receiving transport bytes can use this boundary
/// without the filesystem reader. The caller must bound those input bytes.
pub fn parse_json<T: DeserializeOwned>(bytes: &[u8], origin: &Path) -> Result<T> {
    validate_json(bytes)
        .and_then(|()| serde_json::from_slice(bytes))
        .map_err(|source| Error::Json {
            path: origin.to_owned(),
            source,
        })
}

/// Permission policy for publishing a JSON record through its resource-bound writer.
#[derive(Clone, Copy, Debug)]
pub enum RecordPermissions {
    /// Owner-readable and owner-writable only (0600).
    Private,
    /// Readable by others, writable only by the owner (0644).
    Public,
    /// Keep existing permission bits, defaulting to 0600 for a new record.
    PreserveExisting,
}

fn serialization_error(path: &Path, source: serde_json::Error) -> Error {
    if source.is_io() {
        io_error("write or validate record", path, source.into())
    } else {
        Error::Serialization {
            path: path.to_owned(),
            source,
        }
    }
}

/// Stop serialization before its output can exceed the record's disk budget.
/// Keep the limit failure separate from underlying I/O errors, including errno.
struct BoundedWriter<'a> {
    /// Temporary output file receiving the bounded serialized record.
    file: &'a mut File,
    /// Bytes still permitted before exceeding the record size limit.
    remaining: u64,
    /// Latched limit failure, kept separate from underlying I/O errors.
    exceeded: bool,
}

impl Write for BoundedWriter<'_> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        if self.exceeded || bytes.len() as u64 > self.remaining {
            self.exceeded = true;
            return Err(std::io::Error::other("record byte limit exceeded"));
        }

        let written = self.file.write(bytes)?;
        self.remaining -= written as u64;
        Ok(written)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.file.flush()
    }
}

/// Unique temporary file, file fsync, atomic rename, directory fsync. A failure
/// after rename is reported even though the destination may already be updated.
/// Private: only resource-bound writers may publish records.
fn publish_json<T: Serialize>(
    path: &Path,
    value: &T,
    permissions: RecordPermissions,
    limit: u64,
    before_publish: impl FnOnce() -> Result<()>,
) -> Result<()> {
    let existing = match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_file() => Some(metadata),
        Ok(_) => {
            return Err(Error::NotRegularFile {
                path: path.to_owned(),
            });
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => return Err(io_error("inspect destination record", path, error)),
    };

    let mode = match permissions {
        RecordPermissions::Private => 0o600,
        RecordPermissions::Public => 0o644,
        RecordPermissions::PreserveExisting => {
            existing.map_or(0o600, |metadata| metadata.permissions().mode() & 0o777)
        }
    };

    airlock_fs::replace(
        path,
        ParentSymlinks::Reject,
        Permissions::from_mode(mode),
        |file| prepare_json(file, path, value, limit),
        before_publish,
    )
    .map_err(|error| match error {
        ReplaceError::Preparation(error) => error,
        ReplaceError::BeforeRename {
            operation,
            path,
            source,
        } => io_error(operation, &path, source),
        ReplaceError::PublishedButNotDurable { path, source } => {
            Error::PublishedButNotDurable { path, source }
        }
    })
}

fn prepare_json<T: Serialize>(file: &mut File, path: &Path, value: &T, limit: u64) -> Result<()> {
    let mut output = BoundedWriter {
        file,
        remaining: limit,
        exceeded: false,
    };
    let result = serde_json::to_writer_pretty(&mut output, value)
        .map_err(|source| serialization_error(path, source))
        .and_then(|()| {
            output
                .write_all(b"\n")
                .map_err(|error| io_error("write record", path, error))
        });
    if output.exceeded {
        return Err(Error::RecordTooLarge {
            path: path.to_owned(),
            limit,
        });
    }
    result?;
    file.rewind()
        .map_err(|error| io_error("rewind record", path, error))?;
    validate_json_reader(file).map_err(|source| serialization_error(path, source))?;

    Ok(())
}
