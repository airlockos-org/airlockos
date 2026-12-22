//! Convert one X selection under one ownership check and a bounded deadline.

use super::*;

impl Desktop {
    /// Read a property with a hard bound, optionally deleting it to advance INCR.
    fn property(&self, delete: bool) -> Result<xproto::GetPropertyReply> {
        let reply = self
            .x
            .get_property(
                delete,
                self.window,
                self.property,
                AtomEnum::ANY,
                0,
                (DEFAULT_CAPACITY / 4 + 1) as u32,
            )?
            .reply()?;
        ensure!(
            reply.bytes_after == 0 && reply.value.len() <= DEFAULT_CAPACITY,
            "clipboard representation exceeds capacity"
        );
        Ok(reply)
    }

    /// Wait for one source conversion while retaining unrelated desktop events.
    fn next_until(&mut self, deadline: Instant) -> Result<Event> {
        loop {
            ensure!(
                Instant::now() < deadline,
                "clipboard source did not complete conversion"
            );
            if let Some(event) = self.x.poll_for_event()? {
                return Ok(event);
            }
            std::thread::sleep(Duration::from_millis(2));
        }
    }

    /// Property acknowledgements on the private conversion slot are local to
    /// this transaction. Preserve all other events in their arrival order.
    fn defer(&mut self, event: Event) -> Result<()> {
        if !matches!(&event, Event::PropertyNotify(e) if e.window == self.window && e.atom == self.property)
        {
            ensure!(
                self.deferred.len() < 4096,
                "clipboard event backlog exceeded"
            );
            self.deferred.push_back(event);
        }
        Ok(())
    }

    /// Convert one selection target, supporting exact binary INCR reconstruction.
    pub(super) fn convert(
        &mut self,
        owner: Window,
        target: Atom,
    ) -> Result<Option<xproto::GetPropertyReply>> {
        self.x
            .delete_property(self.window, self.property)?
            .check()?;
        self.x
            .convert_selection(
                self.window,
                self.clipboard,
                target,
                self.property,
                CURRENT_TIME,
            )?
            .check()?;
        self.x.flush()?;
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            let event = self.next_until(deadline)?;
            match event {
                Event::SelectionNotify(event)
                    if event.requestor == self.window
                        && event.selection == self.clipboard
                        && event.target == target =>
                {
                    if event.property == NONE {
                        return Ok(None);
                    }
                    ensure!(
                        event.property == self.property,
                        "unexpected clipboard property"
                    );
                    break;
                }
                event => self.defer(event)?,
            }
        }
        ensure!(
            self.still_owner(owner)?,
            "clipboard source changed during conversion"
        );
        let reply = self.property(false)?;
        if reply.type_ != self.incr {
            self.x
                .delete_property(self.window, self.property)?
                .check()?;
            return Ok(Some(reply));
        }
        self.receive_chunks(owner, reply, deadline).map(Some)
    }

    /// Continue under the original deadline, even if a source keeps sending events.
    fn receive_chunks(
        &mut self,
        owner: Window,
        mut reply: xproto::GetPropertyReply,
        deadline: Instant,
    ) -> Result<xproto::GetPropertyReply> {
        ensure!(
            reply.format == 32
                && reply.value32().is_some_and(|mut sizes| sizes
                    .next()
                    .is_some_and(|size| size as usize <= DEFAULT_CAPACITY)),
            "invalid incremental clipboard offer"
        );
        reply.value.clear();
        reply.format = 0;
        self.x
            .delete_property(self.window, self.property)?
            .check()?;
        self.x.flush()?;
        loop {
            let event = self.next_until(deadline)?;
            match event {
                Event::PropertyNotify(event)
                    if event.window == self.window
                        && event.atom == self.property
                        && event.state == Property::NEW_VALUE =>
                {
                    let chunk = self.property(true)?;
                    if reply.format == 0 {
                        reply.format = chunk.format;
                        reply.type_ = chunk.type_;
                    }
                    ensure!(
                        chunk.format == reply.format && chunk.type_ == reply.type_,
                        "incremental clipboard type changed"
                    );
                    ensure!(
                        reply.value.len() + chunk.value.len() <= DEFAULT_CAPACITY,
                        "clipboard representation exceeds capacity"
                    );
                    if chunk.value.is_empty() {
                        break;
                    }
                    reply.value.extend_from_slice(&chunk.value);
                    self.x.flush()?;
                }
                event => self.defer(event)?,
            }
        }
        ensure!(
            self.still_owner(owner)?,
            "clipboard source changed during conversion"
        );
        Ok(reply)
    }
}
