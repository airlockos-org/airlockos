//! Convert a single local selection and publish only under its own reservation.
use super::*;

struct Representation {
    // The target name and bytes stay paired until declaration and transfer.
    name: String,
    // Octets captured under the original X owner.
    bytes: Vec<u8>,
}

fn send(
    generation: Generation,
    data: Vec<Representation>,
    mut request: impl FnMut(Request) -> Result<Reply>,
) -> Result<()> {
    use airlock_sys_clipboard::shared::DATA_CHUNK;
    let formats = data
        .iter()
        .map(|item| Format {
            name: item.name.clone(),
            size: item.bytes.len(),
        })
        .collect();
    ensure!(
        matches!(
            request(Request::Declare {
                generation,
                formats
            })?,
            Reply::Ok
        ),
        "clipboard declaration failed"
    );
    if data.is_empty() {
        return Ok(());
    }
    for (format, item) in data.into_iter().enumerate() {
        for (index, chunk) in item.bytes.chunks(DATA_CHUNK).enumerate() {
            ensure!(
                matches!(
                    request(Request::Write {
                        generation,
                        format,
                        offset: index * DATA_CHUNK,
                        bytes: chunk.to_vec()
                    })?,
                    Reply::Ok
                ),
                "clipboard write failed"
            );
        }
    }
    ensure!(
        matches!(request(Request::Complete { generation })?, Reply::Ok),
        "clipboard publication failed"
    );
    Ok(())
}

impl Desktop {
    pub(super) fn reserve(&mut self) -> Result<Generation> {
        let Reply::Generation(generation) = self.client.request(Request::Reserve)? else {
            bail!("invalid clipboard reservation reply");
        };
        self.ownership = Ownership::Local(generation);
        Ok(generation)
    }

    pub(super) fn clear(&mut self, generation: Generation) -> Result<()> {
        send(generation, Vec::new(), |request| {
            self.client.request(request)
        })
    }

    pub(super) fn publish(&mut self, owner: Window) -> Result<()> {
        let generation = self.reserve()?;
        let result = self.capture(owner).and_then(|data| {
            ensure!(
                self.still_owner(owner)?,
                "clipboard source changed before publication"
            );
            send(generation, data, |request| self.client.request(request))
        });
        if result.is_err() {
            // A failed reservation must never clear a preceding generation.
            let _ = self.clear(generation);
        }
        result
    }

    fn targets(&mut self, owner: Window) -> Result<Vec<(Atom, String)>> {
        let targets = self
            .convert(owner, self.targets)?
            .context("clipboard source refused its target list")?;
        ensure!(
            targets.type_ == u32::from(AtomEnum::ATOM) && targets.format == 32,
            "invalid clipboard target list"
        );
        let atoms = targets
            .value32()
            .context("invalid clipboard target encoding")?;
        ensure!(targets.value.len() <= 256 * 4, "too many clipboard targets");
        let mut names = Vec::new();
        for atom in atoms {
            let reply = self.x.get_atom_name(atom)?.reply()?;
            let Ok(name) = String::from_utf8(reply.name) else {
                continue;
            };
            if shared::is_file_format(&name) {
                // File offers stay local and clear shared availability.
                return Ok(Vec::new());
            }
            if shared::is_data_format(&name) && !names.iter().any(|(_, previous)| previous == &name)
            {
                names.push((atom, name));
            }
        }
        ensure!(
            names.len() <= MAX_FORMATS,
            "too many clipboard representations"
        );
        Ok(names)
    }

    fn capture(&mut self, owner: Window) -> Result<Vec<Representation>> {
        let mut data = Vec::new();
        let mut total = 0;
        for (atom, name) in self.targets(owner)? {
            let Some(representation) = self.convert(owner, atom)? else {
                continue;
            };
            // X resource identifiers and native machine words are not transferable
            // representations. Desktop MIME encodings and text targets use octets.
            if representation.format != 8 {
                continue;
            }
            total += representation.value.len();
            ensure!(
                total <= DEFAULT_CAPACITY,
                "clipboard offer exceeds capacity"
            );
            data.push(Representation {
                name,
                bytes: representation.value,
            });
        }
        Ok(data)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_complete_copy_can_finish_a_reservation() -> Result<()> {
        let id = Generation::from_wire(7);
        let mut requests = Vec::new();
        send(id, Vec::new(), |op| {
            requests.push(op);
            Ok(Reply::Ok)
        })?;
        assert!(
            matches!(requests.as_slice(),[Request::Declare{generation,formats}] if *generation==id && formats.is_empty())
        );
        let copy = || {
            vec![Representation {
                name: "UTF8_STRING".into(),
                bytes: vec![1, 2, 3],
            }]
        };
        for success in [false, true] {
            requests.clear();
            let result = send(id, copy(), |op| {
                let writing = matches!(op, Request::Write { .. });
                requests.push(op);
                ensure!(!writing || success, "failed chunk");
                Ok(Reply::Ok)
            });
            assert_eq!(result.is_ok(), success);
            assert!(
                matches!(&requests[1], Request::Write{generation,offset:0,format:0,bytes} if *generation==id && bytes==&[1,2,3])
            );
            assert_eq!(
                matches!(requests.last(),Some(Request::Complete{generation}) if *generation==id),
                success
            );
        }
        Ok(())
    }
}
