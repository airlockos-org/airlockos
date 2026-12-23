//! One lifetime for each private Unix listener, including setup errors and assertion failures.

use anyhow::{Context, Result};
use rustix::event::{PollFd, PollFlags, poll};
use std::{
    io::ErrorKind,
    net::Shutdown,
    os::unix::net::{UnixListener, UnixStream},
    path::Path,
    thread::{self, JoinHandle},
    time::Duration,
};

/// Wake the listener through a separate socket so shutdown never becomes a synthetic API request.
pub struct Server {
    // Closing the write side makes the worker's poll return immediately.
    stop: UnixStream,
    // Join once before the scenario releases its files.
    worker: Option<JoinHandle<Result<()>>>,
}

impl Server {
    /// Handle connections in order and give every stream a finite I/O timeout.
    pub fn bind(
        path: &Path,
        mut handle: impl FnMut(UnixStream) -> Result<()> + Send + 'static,
    ) -> Result<Self> {
        let listener =
            UnixListener::bind(path).with_context(|| format!("bind test socket {path:?}"))?;
        listener.set_nonblocking(true)?;
        let (stop, wake) = UnixStream::pair()?;
        let worker = thread::spawn(move || {
            loop {
                let mut fds = [
                    PollFd::new(&wake, PollFlags::IN),
                    PollFd::new(&listener, PollFlags::IN),
                ];
                match poll(&mut fds, None) {
                    Err(rustix::io::Errno::INTR) => continue,
                    Err(error) => return Err(error.into()),
                    Ok(_) if !fds[0].revents().is_empty() => return Ok(()),
                    Ok(_) => {}
                }
                let (peer, _) = match listener.accept() {
                    Err(error)
                        if matches!(
                            error.kind(),
                            ErrorKind::WouldBlock | ErrorKind::Interrupted
                        ) =>
                    {
                        continue;
                    }
                    result => result?,
                };
                let timeout = Some(Duration::from_secs(2));
                peer.set_read_timeout(timeout)?;
                peer.set_write_timeout(timeout)?;
                handle(peer)?;
            }
        });
        Ok(Self {
            stop,
            worker: Some(worker),
        })
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.stop.shutdown(Shutdown::Write);
        if let Some(worker) = self.worker.take() {
            let result = worker.join();
            if !thread::panicking() {
                result
                    .expect("fixture server panicked")
                    .expect("fixture request failed");
            }
        }
    }
}
