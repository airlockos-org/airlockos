//! Only the root control socket accepts a caller supplied by the qrexec wrapper.
//! The graphical session socket always represents the configured GUI guest.
use super::*;

/// Private root-owned socket; applications never access the authority protocol directly.
pub(super) const CONTROL: &str = "/run/airlock-clipboard/authority.sock";

/// Group-readable GUI endpoint which can provision only the local GUI principal.
pub(super) const SESSION: &str = "/run/airlock-clipboard/session.sock";

/// Resolve a current Xen identity through the existing Qubes administration client.
fn domain(name: &str) -> Result<u16> {
    let output = process::run(
        Command::new("qvm-prefs").args(["--", name, "xid"]),
        None,
        Some(Duration::from_secs(10)),
    )?;
    ensure!(
        output.status.success(),
        "clipboard participant is not running"
    );
    let domain: u16 = std::str::from_utf8(&output.stdout)?.trim().parse()?;
    ensure!(
        domain > 0 && domain < 0x7ff0,
        "invalid clipboard participant domain"
    );
    Ok(domain)
}

#[derive(Clone, Copy)]
enum Route {
    Qrexec,
    Gui,
}

impl Route {
    fn listen(self) -> Result<(Self, UnixListener)> {
        let (path, mode) = match self {
            Self::Qrexec => (CONTROL, 0o600),
            Self::Gui => (SESSION, 0o660),
        };
        match fs::remove_file(path) {
            Ok(()) => (),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => (),
            Err(error) => return Err(error.into()),
        }
        let listener = UnixListener::bind(path)?;
        fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
        listener.set_nonblocking(true)?;
        Ok((self, listener))
    }

    fn caller(self, config: &ClipboardConnection, socket: impl Read) -> Result<(String, u64)> {
        let name = match self {
            Self::Gui => config.gui.to_string(),
            Self::Qrexec => {
                let mut name = String::new();
                socket.take(32).read_to_string(&mut name)?;
                name
            }
        };
        let principal = config
            .principal(&name)
            .context("caller outside clipboard membership")?;
        Ok((name, principal))
    }
}

struct Authority {
    // Boot-bound Hermit control connection, never a participant endpoint.
    client: Client,
    // Service identity returned by the trusted dom0 provisioning call.
    service: u16,
}

impl Authority {
    fn start(config: &ClipboardConnection) -> Result<Self> {
        ensure!(
            rustix::process::geteuid().is_root(),
            "clipboard authority must run as root"
        );
        // A new authority lifetime requires a fresh guest and new grant capabilities.
        // These calls are restricted by generated Qubes policy to this one service.
        let _ = process::run(
            Command::new("qvm-kill").args(["--", config.service.as_str()]),
            None,
            Some(Duration::from_secs(15)),
        )?;
        ensure!(
            process::run(
                Command::new("qvm-start").args([
                    "--skip-if-running",
                    "--",
                    config.service.as_str()
                ]),
                None,
                Some(Duration::from_secs(60))
            )?
            .status
            .success(),
            "cannot start clipboard service"
        );
        let start = Instant::now();
        let endpoint = loop {
            match rpc("dom0", "airlock.ClipboardEndpoint") {
                Ok(endpoint) => break endpoint,
                Err(error) if start.elapsed() >= Duration::from_secs(30) => return Err(error),
                Err(_) => std::thread::sleep(Duration::from_millis(200)),
            }
        };
        ensure!(
            endpoint.principal == 0,
            "clipboard bootstrap is not an authority endpoint"
        );
        let mut client = Client::open(&endpoint)?;
        ensure!(
            matches!(client.request(Request::Offer)?, Reply::Ok),
            "clipboard authority handshake failed"
        );

        Ok(Self {
            client,
            service: endpoint.domain,
        })
    }

    fn provision(
        &mut self,
        config: &ClipboardConnection,
        route: Route,
        mut socket: UnixStream,
    ) -> Result<()> {
        socket.set_read_timeout(Some(Duration::from_secs(2)))?;
        socket.set_write_timeout(Some(Duration::from_secs(2)))?;
        let (caller, principal) = route.caller(config, &mut socket)?;
        let xid = domain(&caller)?;
        let Reply::Connected { epoch, port, grant } = self.client.request(Request::Connect {
            principal,
            domain: xid,
        })?
        else {
            bail!("invalid clipboard provisioning reply")
        };
        serde_json::to_writer(
            socket,
            &ClipboardEndpoint {
                domain: self.service,
                epoch,
                port,
                grant,
                principal,
            },
        )?;
        Ok(())
    }
}

pub(super) fn run(config: &ClipboardConnection) -> Result<()> {
    let mut authority = Authority::start(config)?;
    let directory = Path::new(CONTROL)
        .parent()
        .context("clipboard control directory")?;
    fs::create_dir_all(directory)?;
    fs::set_permissions(directory, fs::Permissions::from_mode(0o750))?;
    let listeners = [Route::Qrexec.listen()?, Route::Gui.listen()?];
    let mut heartbeat = Instant::now();
    loop {
        for (route, listener) in &listeners {
            match listener.accept() {
                Ok((socket, _)) => {
                    if authority.provision(config, *route, socket).is_err() {
                        eprintln!("clipboard provisioning request failed");
                    }
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => (),
                Err(error) => return Err(error.into()),
            }
        }
        if heartbeat.elapsed() >= Duration::from_secs(1) {
            ensure!(
                matches!(authority.client.request(Request::Offer)?, Reply::Ok),
                "clipboard authority disconnected"
            );
            heartbeat = Instant::now();
        }
        std::thread::sleep(Duration::from_millis(25));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_control_socket_can_select_another_participant() -> Result<()> {
        let config = ClipboardConnection {
            gui: "sys-gui".parse()?,
            service: "sys-clipboard".parse()?,
            participants: vec!["app".parse()?, "sys-gui".parse()?],
        };
        assert!(config.validate());
        let claim = b"app".as_slice();
        assert_eq!(Route::Gui.caller(&config, claim)?, ("sys-gui".into(), 2));
        assert_eq!(Route::Qrexec.caller(&config, claim)?, ("app".into(), 1));
        assert!(Route::Qrexec.caller(&config, b"other".as_slice()).is_err());
        assert!(Route::Qrexec.caller(&config, b"app\n".as_slice()).is_err());
        Ok(())
    }
}
