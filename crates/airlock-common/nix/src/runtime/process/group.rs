//! Ownership for file-backed helpers whose callers supervise their own I/O and deadline.
use rustix::process::{Pid, Signal, WaitId, WaitIdOptions, kill_process_group, waitid};
use std::{
    io,
    os::unix::process::CommandExt,
    process::{Child, ChildStdin, ChildStdout, Command, ExitStatus},
};

/// A private process group whose leader remains unreaped until group cancellation.
/// Dropping the owner also stops the group on early return. This does not contain
/// programs that deliberately escape the group or survive the supervisor's death.
pub struct ProcessGroup {
    // Own the only wait handle so the group ID cannot be reused before cleanup.
    leader: Child,
    // Never signal a reaped leader or an explicitly detached service.
    released: bool,
}

impl ProcessGroup {
    /// Start a helper with its configured streams in a new process group.
    pub fn spawn(command: &mut Command) -> io::Result<Self> {
        let leader = command.process_group(0).spawn()?;
        Ok(Self {
            leader,
            released: false,
        })
    }

    /// Take the input pipe once if the caller configured piped stdin.
    pub fn take_stdin(&mut self) -> Option<ChildStdin> {
        self.leader.stdin.take()
    }

    /// Take a configured reply pipe while retaining group cleanup and the wait handle.
    pub fn take_stdout(&mut self) -> Option<ChildStdout> {
        self.leader.stdout.take()
    }

    /// Observe termination without releasing the leader or its process group ID.
    /// An interrupt yields control to the caller for its next deadline check.
    pub fn exited(&self) -> io::Result<bool> {
        match waitid(
            WaitId::Pid(Pid::from_child(&self.leader)),
            WaitIdOptions::EXITED | WaitIdOptions::NOHANG | WaitIdOptions::NOWAIT,
        ) {
            Ok(status) => Ok(status.is_some()),
            Err(rustix::io::Errno::INTR) => Ok(false),
            Err(error) => Err(error.into()),
        }
    }

    fn stop(&mut self) -> io::Result<()> {
        match kill_process_group(Pid::from_child(&self.leader), Signal::KILL) {
            Ok(()) | Err(rustix::io::Errno::SRCH) => Ok(()),
            Err(error) => Err(error.into()),
        }
    }

    /// Leave a persistent service running when its short-lived launcher exits.
    /// Use only after startup is confirmed or when explicitly keeping a diagnostic VM.
    /// This relinquishes the wait handle. A long-lived supervisor must use
    /// [Self::finish] instead to avoid leaving a zombie.
    pub fn detach(mut self) {
        self.released = true;
    }

    /// Stop remaining group members and reap an already exited leader.
    pub fn finish(mut self) -> io::Result<ExitStatus> {
        self.stop()?;
        let status = self.leader.wait()?;
        self.released = true;
        Ok(status)
    }
}

impl Drop for ProcessGroup {
    fn drop(&mut self) {
        if !self.released {
            let _ = self.stop();
            let _ = self.leader.kill();
            let _ = self.leader.wait();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::Read,
        os::{fd::OwnedFd, unix::net::UnixStream},
        time::{Duration, Instant},
    };

    #[test]
    fn detached_service_survives_release() -> io::Result<()> {
        use rustix::process::{WaitOptions, kill_process, waitpid};
        let service = ProcessGroup::spawn(Command::new("sleep").arg("60"))?;
        let pid = Pid::from_child(&service.leader);
        service.detach();
        kill_process(pid, Signal::KILL)?;
        let (_, status) = waitpid(Some(pid), WaitOptions::empty())?.expect("child status");
        assert!(status.signaled());
        Ok(())
    }

    #[test]
    fn descendants_release_their_stream_on_success_and_cancellation() -> io::Result<()> {
        for end in ["exit 7", "wait"] {
            let (mut reader, writer) = UnixStream::pair()?;
            reader.set_read_timeout(Some(Duration::from_secs(5)))?;
            let child = ProcessGroup::spawn(
                Command::new("sh")
                    .args(["-c", &format!("sleep 30 & printf ready; {end}")])
                    .stdout(OwnedFd::from(writer)),
            )?;
            let mut ready = [0; 5];
            reader.read_exact(&mut ready)?;
            assert_eq!(&ready, b"ready");
            if end == "wait" {
                drop(child);
            } else {
                let deadline = Instant::now() + Duration::from_secs(5);
                while !child.exited()? {
                    assert!(Instant::now() < deadline);
                    std::thread::sleep(Duration::from_millis(5));
                }
                assert_eq!(child.finish()?.code(), Some(7));
            }
            assert_eq!(reader.read(&mut ready)?, 0);
        }
        Ok(())
    }
}
