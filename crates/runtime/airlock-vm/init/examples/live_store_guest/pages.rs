//! Test actual tab execution with a challenge served only over guest loopback.
//! Each observation needs fresh JavaScript execution after the last transition.

use std::{
    io::{self, BufRead, BufReader, Read, Write},
    net::{TcpListener, TcpStream},
    time::{Duration, Instant},
};

const PAGE: &str = r#"<!doctype html><title>Airlock</title><script>
if (location.pathname === '/old') localStorage.setItem('marker', 'original');
async function ping() {
    try {
        const token = await (await fetch('/challenge')).text();
        await fetch('/report' + location.pathname + '/' + token + '/' + (localStorage.getItem('marker') || 'empty'));
    } finally { setTimeout(ping, 300); }
}
ping();
</script>"#;

/// A single guest-local listener. No ports are forwarded to the host.
pub(super) struct Pages {
    // Only connections from this disposable guest can reach the fixture.
    listener: TcpListener,
    // Earlier responses cannot satisfy the next observation.
    token: u64,
}

impl Pages {
    /// Bind after bringing up loopback. The VM has no external network interface.
    pub(super) fn new() -> io::Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:8181")?;
        listener.set_nonblocking(true)?;
        Ok(Self { listener, token: 0 })
    }

    /// Return the browser major version that executed the requested page.
    pub(super) fn observe(&mut self, page: &str, marker: &str) -> io::Result<String> {
        self.token += 1;
        let expected = format!("/report/{page}/{}/{marker}", self.token);
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(20) {
            match self.listener.accept() {
                Ok((stream, _)) => match self.reply(stream, &expected) {
                    Ok(Some(version)) => {
                        println!("AIRLOCK_LIVE_PAGE {page} Firefox/{version} storage={marker}");
                        return Ok(version);
                    }
                    Ok(None) => (),
                    Err(e)
                        if matches!(
                            e.kind(),
                            io::ErrorKind::WouldBlock
                                | io::ErrorKind::ConnectionReset
                                | io::ErrorKind::BrokenPipe
                        ) =>
                    {
                        continue;
                    }
                    Err(e) => return Err(e),
                },
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(15))
                }
                Err(e) => return Err(e),
            }
        }
        Err(io::Error::other(format!(
            "no fresh browser response for {page}"
        )))
    }

    /// Bound speculative browser connections and accept only a matching fresh report.
    fn reply(&self, mut stream: TcpStream, expected: &str) -> io::Result<Option<String>> {
        stream.set_read_timeout(Some(Duration::from_millis(250)))?;
        stream.set_write_timeout(Some(Duration::from_secs(1)))?;
        let mut lines = BufReader::new((&stream).take(8192)).lines();
        let Some(first) = lines.next().transpose()? else {
            return Ok(None);
        };
        let path = first.split_ascii_whitespace().nth(1).unwrap_or_default();
        let mut browser = None;
        for line in lines {
            let line = line?;
            if line.is_empty() {
                break;
            }
            if line.starts_with("User-Agent:")
                && let Some((_, agent)) = line.split_once("Firefox/")
            {
                browser = agent.split('.').next().map(str::to_owned);
            }
        }
        let token = self.token.to_string();
        let body = match path {
            "/challenge" => &token,
            "/old" | "/normal" | "/reverse" | "/new" | "/rollback" => PAGE,
            _ => "",
        };
        write!(
            stream,
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nCache-Control: no-store\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )?;
        if path.starts_with("/report/")
            && path.rsplit_once('/').map(|v| v.0) == expected.rsplit_once('/').map(|v| v.0)
            && path != expected
        {
            return Err(io::Error::other(format!(
                "wrong profile {path}, expected {expected}"
            )));
        }
        Ok(if path == expected { browser } else { None })
    }
}
