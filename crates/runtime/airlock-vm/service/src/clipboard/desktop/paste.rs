//! Serve one immutable shared offer through bounded X incremental transfers.
use super::*;

/// One outgoing X incremental transfer, bound to an immutable Hermit generation.
pub(super) struct Sending {
    /// X type of the bytes written to the receiver's property.
    target: Atom,
    /// Exact immutable source generation, invalidated on replacement.
    generation: Generation,
    /// Index of the selected representation.
    format: usize,
    /// Next unread byte in that representation.
    offset: usize,
    /// Total bytes advertised to the receiving application.
    size: usize,
    /// Fixed transaction deadline; application stalls do not retain unbounded work.
    pub(super) deadline: Instant,
}

impl Sending {
    /// Never splice replacement bytes into a live transfer or read beyond its declaration.
    fn chunk(&self, read: impl FnOnce(Request) -> Result<Reply>) -> Vec<u8> {
        if Instant::now() >= self.deadline || self.offset >= self.size {
            return Vec::new();
        }
        match read(Request::Read {
            generation: self.generation,
            format: self.format,
            offset: self.offset,
        }) {
            Ok(Reply::Data(bytes)) if bytes.len() <= self.size - self.offset => bytes,
            _ => Vec::new(),
        }
    }
}

impl Desktop {
    /// Complete the X selection handshake, reporting refusal with a null property.
    pub(super) fn notify(&self, request: SelectionRequestEvent, property: Atom) -> Result<()> {
        let event = SelectionNotifyEvent {
            response_type: xproto::SELECTION_NOTIFY_EVENT,
            sequence: 0,
            time: request.time,
            requestor: request.requestor,
            selection: request.selection,
            target: request.target,
            property,
        };
        self.x
            .send_event(false, request.requestor, EventMask::NO_EVENT, event)?
            .check()?;
        self.x.flush()?;
        Ok(())
    }

    /// Advertise formats or begin a generation-bound incremental paste transaction.
    pub(super) fn selection(&mut self, mut request: SelectionRequestEvent) -> Result<()> {
        if request.selection != self.clipboard {
            return self.notify(request, NONE);
        }
        if request.property == NONE {
            request.property = request.target;
        }
        let key = (request.requestor, request.property);
        if self.sending.contains_key(&key) {
            return self.notify(request, NONE);
        }
        let Ownership::Remote { offer, atoms } = &self.ownership else {
            return self.notify(request, NONE);
        };
        if request.target == self.targets {
            let mut targets = atoms.clone();
            targets.extend([self.targets, self.timestamp]);
            self.x
                .change_property32(
                    PropMode::REPLACE,
                    request.requestor,
                    request.property,
                    AtomEnum::ATOM,
                    &targets,
                )?
                .check()?;
        } else if request.target == self.timestamp {
            self.x
                .change_property32(
                    PropMode::REPLACE,
                    request.requestor,
                    request.property,
                    AtomEnum::INTEGER,
                    &[self.acquired],
                )?
                .check()?;
        } else if let Some(format) = atoms.iter().position(|atom| *atom == request.target) {
            if self.sending.len() >= 16 {
                return self.notify(request, NONE);
            }
            let size = offer.formats[format].size;
            if size == 0 {
                self.x
                    .change_property8(
                        PropMode::REPLACE,
                        request.requestor,
                        request.property,
                        request.target,
                        &[],
                    )?
                    .check()?;
            } else {
                return self.begin(request, offer.generation, format, size);
            }
        } else {
            return self.notify(request, NONE);
        }
        self.notify(request, request.property)
    }

    /// Track a transfer only after its requestor can observe the INCR handshake.
    fn begin(
        &mut self,
        request: SelectionRequestEvent,
        generation: Generation,
        format: usize,
        size: usize,
    ) -> Result<()> {
        self.x
            .change_window_attributes(
                request.requestor,
                &xproto::ChangeWindowAttributesAux::new().event_mask(EventMask::PROPERTY_CHANGE),
            )?
            .check()?;
        self.x
            .change_property32(
                PropMode::REPLACE,
                request.requestor,
                request.property,
                self.incr,
                &[size as u32],
            )?
            .check()?;
        self.notify(request, request.property)?;
        self.sending.insert(
            (request.requestor, request.property),
            Sending {
                target: request.target,
                generation,
                format,
                offset: 0,
                size,
                deadline: Instant::now() + Duration::from_secs(120),
            },
        );
        Ok(())
    }

    /// Send the next incremental chunk only when the receiving client deletes its property.
    pub(super) fn advance(&mut self, window: Window, property: Atom) -> Result<()> {
        // On a failed write the acknowledgement has already been consumed.
        let key = (window, property);
        let Some(mut transfer) = self.sending.remove(&key) else {
            return Ok(());
        };
        // X requires a zero-length terminator both after the final chunk and
        // when the immutable offer is no longer available.
        let bytes = transfer.chunk(|request| self.client.request(request));
        self.x
            .change_property8(PropMode::REPLACE, window, property, transfer.target, &bytes)?
            .check()?;
        self.x.flush()?;
        if !bytes.is_empty() {
            transfer.offset += bytes.len();
            self.sending.insert(key, transfer);
        }
        Ok(())
    }
}
/// Replacement, expiry and the advertised byte boundary all end the old paste.
#[test]
fn paste_reads_only_the_reserved_generation_and_remaining_bytes() {
    let mut transfer = Sending {
        target: NONE,
        generation: Generation::from_wire(42),
        format: 3,
        offset: 4,
        size: 6,
        deadline: Instant::now() + Duration::from_secs(120),
    };
    assert_eq!(transfer.chunk(|request| {
        assert!(matches!(request, Request::Read { generation, format: 3, offset: 4 } if generation.get()==42));
        Ok(Reply::Data(vec![1,2]))
    }), [1,2]);
    assert!(
        transfer
            .chunk(|_| Ok(Reply::Data(vec![1, 2, 3])))
            .is_empty()
    );
    assert!(
        transfer
            .chunk(|_| Ok(Reply::Generation(Generation::from_wire(43))))
            .is_empty()
    );
    transfer.offset = 6;
    assert!(transfer.chunk(|_| panic!("read past end")).is_empty());
    transfer.offset = 4;
    transfer.deadline = Instant::now();
    assert!(transfer.chunk(|_| panic!("read after expiry")).is_empty());
}
