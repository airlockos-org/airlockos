//! Stage bounded members into locally named files. Only publication makes them durable.

use super::*;

struct Segments<'a> {
    // Temporary directory held through admission by the receiver.
    directory: &'a Path,
    // Selected maximum segment size.
    target: u64,
    // End of the last member in the current segment.
    size: u64,
    // Local sequence number independent of sender names.
    number: u64,
    // Build publication must retain additional free space.
    limited: bool,
}

impl Segments<'_> {
    fn destination(
        &mut self,
        name: &str,
        size: u64,
        descriptor: Option<&root::Descriptor>,
    ) -> Result<(PathBuf, u64, Option<String>)> {
        Ok(if name == "root.sparse" {
            ensure!(
                size <= descriptor
                    .map(root::Descriptor::payload_bytes)
                    .unwrap_or(64 * 1024u64.pow(3)),
                "root exceeds negotiated payload size"
            );
            (self.directory.join(name), 0, None)
        } else {
            let name = name
                .strip_prefix("objects/")
                .and_then(|s| s.strip_suffix(".tar"))
                .context("unexpected artifact member")?;
            component(name)?;
            artifact::validate_store_path(&format!("/nix/store/{name}"))?;
            let placement =
                airlock_deployment_core::retention::allocation::place(self.size, size, self.target)
                    .context("invalid received segment fragment")?;
            if placement.rollover {
                self.number = self
                    .number
                    .checked_add(1)
                    .context("segment number overflow")?;
            }
            self.size = placement.end;
            (
                self.directory
                    .join(format!("segment-{number}", number = self.number)),
                placement.offset,
                Some(name.to_owned()),
            )
        })
    }

    fn stage(
        &mut self,
        name: &str,
        size: u64,
        descriptor: Option<&root::Descriptor>,
        member: &mut dyn Read,
    ) -> Result<Fragment> {
        let (target, offset, entry) = self.destination(name, size, descriptor)?;
        let mut output = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .open(&target)?;
        output.seek(SeekFrom::Start(offset))?;
        let available = rustix::fs::statvfs(self.directory)?;
        ensure!(
            size.checked_add(if self.limited {
                2 * 1024u64.pow(3)
            } else {
                64 * 1024 * 1024
            })
            .is_some_and(
                |required| required <= available.f_bavail.saturating_mul(available.f_frsize)
            ),
            "insufficient pool space for fragment"
        );
        let (sha256, identity) = if let Some(entry) = entry.as_deref() {
            let mut buffered = std::io::BufWriter::new(&mut output);
            let mut receiving = progress::Span::start("receiving_object");
            receiving.object(entry);
            let identity = artifact::fragment::inspect(
                member,
                progress::CountingWriter::new(&mut buffered, &mut receiving, size),
                size,
                entry,
            )?;
            buffered.flush()?;
            receiving.complete();
            (identity.sha256.clone(), Some(identity))
        } else {
            let mut digest = Sha256::new();
            let mut received = 0;
            let mut buffer = [0; 1024 * 1024];
            loop {
                let count = member.read(&mut buffer)?;
                if count == 0 {
                    break;
                }
                digest.update(&buffer[..count]);
                output.write_all(&buffer[..count])?;
                received += count as u64;
            }
            ensure!(received == size, "truncated root payload");
            (hex(&digest.finalize()), None)
        };
        Ok(Fragment {
            path: target,
            offset,
            size,
            sha256,
            identity,
        })
    }
}

pub(super) fn receive_members(
    input: &mut dyn BufRead,
    staging: &Path,
    allowed: Option<&BTreeSet<String>>,
    descriptor: Option<&root::Descriptor>,
    payload_limit: Option<u64>,
) -> Result<(Manifest<'static>, BTreeMap<String, Fragment>)> {
    // A pipe read can return just one byte. Preserve the signature while sniffing
    // compression instead of assuming fill_buf supplies a complete magic number.
    let mut signature = [0; 2];
    input.read_exact(&mut signature)?;
    let reader = std::io::Cursor::new(signature).chain(input);
    let compressed = signature == [0x1f, 0x8b];
    let reader: Box<dyn Read + '_> = if compressed {
        Box::new(flate2::read::GzDecoder::new(reader))
    } else {
        Box::new(reader)
    };
    let mut archive = tar::Archive::new(reader);
    let mut manifest = None;
    let mut fragments = BTreeMap::new();
    let mut writer = Segments {
        directory: staging,
        target: pool_cli::target(None)?,
        size: 0,
        number: 0,
        limited: payload_limit.is_some(),
    };
    let mut remaining = payload_limit.unwrap_or(u64::MAX);
    for member in archive.entries()? {
        let mut member = member?;
        ensure!(
            member.header().entry_type().is_file(),
            "artifact member is not a regular file"
        );
        let name = member
            .path()?
            .to_str()
            .context("non-UTF8 artifact path")?
            .to_owned();
        let size = member.size();
        remaining = remaining
            .checked_sub(size)
            .context("artifact exceeds publication byte budget")?;
        if name == "manifest.json" {
            ensure!(
                manifest.is_none() && size <= MAX_MESSAGE as u64,
                "invalid or duplicate manifest"
            );
            let mut bytes = Vec::new();
            member.read_to_end(&mut bytes)?;
            manifest = Some(airlock_nix_core::state::parse_json(
                &bytes,
                Path::new("artifact manifest"),
            )?);
            continue;
        }
        ensure!(
            !fragments.contains_key(&name) && allowed.is_none_or(|a| a.contains(&name)),
            "duplicate or unrequested artifact fragment"
        );
        let fragment = writer.stage(&name, size, descriptor, &mut member)?;
        fragments.insert(name, fragment);
    }
    if compressed {
        // Tar stops at its first zero block, potentially before gzip checks its
        // CRC and trailer. Finish only the compressed member: plain duplex tar
        // intentionally leaves the sender's pipe open while awaiting our reply.
        let mut padding = Vec::new();
        archive.into_inner().take(32769).read_to_end(&mut padding)?;
        ensure!(
            padding.len() <= 32768 && padding.iter().all(|byte| *byte == 0),
            "unexpected compressed artifact trailer"
        );
    }
    Ok((manifest.context("artifact lacks manifest.json")?, fragments))
}
