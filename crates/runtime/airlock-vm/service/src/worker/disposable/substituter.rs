//! Adapt Nix's loopback HTTP requests to the single controller-owned job pipe.
//! The controller independently validates keys and chooses the actual source.
use airlock_nix_core::artifact::{read_message, write_message};
use anyhow::{Context, Result, ensure};
use std::{
    io::{self, BufRead, BufReader, Read, Write},
    net::{TcpListener, TcpStream},
    thread,
    time::Duration,
};

pub(super) fn with_cache<T: Send>(
    input: &mut impl BufRead,
    output: &mut impl Write,
    build: impl FnOnce(&str) -> Result<T> + Send,
) -> Result<T> {
    let listener = TcpListener::bind(("127.0.0.1", 0))?;
    listener.set_nonblocking(true)?;
    let url = format!("http://{}", listener.local_addr()?);
    let result = thread::scope(|scope| -> Result<T> {
        let task = scope.spawn(move || build(&url));
        while !task.is_finished() {
            match listener.accept() {
                Ok((socket, _)) => serve(socket, input, output)?,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(20))
                }
                Err(error) => return Err(error.into()),
            }
        }
        task.join()
            .map_err(|_| anyhow::anyhow!("build task failed"))?
    })?;
    write_message(output, &Option::<String>::None)?;
    Ok(result)
}

// One bounded request per connection. Headers, including cookies and
// authentication, never cross the worker boundary.
fn serve(mut socket: TcpStream, input: &mut impl BufRead, output: &mut impl Write) -> Result<()> {
    socket.set_read_timeout(Some(Duration::from_secs(10)))?;
    socket.set_write_timeout(Some(Duration::from_secs(60)))?;
    let mut reader = BufReader::new((&socket).take(16384));
    let mut line = String::new();
    reader.read_line(&mut line)?;
    let mut fields = line.split_ascii_whitespace();
    let method = fields.next().context("missing method")?;
    ensure!(matches!(method, "GET" | "HEAD"), "unexpected cache method");
    let path = fields
        .next()
        .and_then(|s| s.strip_prefix('/'))
        .context("missing cache key")?;
    let mut header = String::new();
    loop {
        header.clear();
        ensure!(
            reader.read_line(&mut header)? > 0,
            "incomplete cache request"
        );
        if header == "\r\n" {
            break;
        }
    }
    if path == "nix-cache-info" {
        let info = b"StoreDir: /nix/store\nWantMassQuery: 1\nPriority: 40\n";
        response(&mut socket, info.len() as u64)?;
        if method == "GET" {
            socket.write_all(info)?;
        }
        return Ok(());
    }
    write_message(output, &Some(path))?;
    let size: Option<u64> = read_message(input)?;
    let Some(size) = size else {
        socket.write_all(
            b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        )?;
        return Ok(());
    };
    // Even if Nix cancels, finish consuming the frame before reading the next.
    let mut frame = input.take(size);
    if response(&mut socket, size).is_ok() && method == "GET" {
        let _ = io::copy(&mut frame, &mut socket);
    }
    io::copy(&mut frame, &mut io::sink())?;
    ensure!(frame.limit() == 0, "truncated cache reply");
    Ok(())
}

fn response(socket: &mut TcpStream, bytes: u64) -> io::Result<()> {
    write!(
        socket,
        "HTTP/1.1 200 OK\r\nContent-Length: {bytes}\r\nConnection: close\r\n\r\n"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(address: &str, key: &str) -> Result<Vec<u8>> {
        let mut socket = TcpStream::connect(address)?;
        socket.set_read_timeout(Some(Duration::from_secs(5)))?;
        write!(
            socket,
            "GET /{key} HTTP/1.1\r\nHost: ignored\r\nCookie: never-forward\r\n\r\n"
        )?;
        let mut bytes = Vec::new();
        socket.read_to_end(&mut bytes)?;
        Ok(bytes)
    }

    #[test]
    fn cache_frames_do_not_leak_http_headers_or_consume_the_next_message() -> Result<()> {
        let mut input = &b"null\n3\na\0bnext\n"[..];
        let mut output = Vec::new();
        with_cache(&mut input, &mut output, |url| {
            let address = url.strip_prefix("http://").unwrap();
            assert!(request(address, "nix-cache-info")?.ends_with(b"Priority: 40\n"));
            assert!(request(address, "missing")?.starts_with(b"HTTP/1.1 404"));
            assert!(request(address, "object")?.ends_with(b"\r\n\r\na\0b"));
            Ok(())
        })?;
        assert_eq!(output, b"\"missing\"\n\"object\"\nnull\n");
        assert_eq!(input, b"next\n");
        Ok(())
    }
}
