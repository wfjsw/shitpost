//! A minimal memcached text-protocol client.
//!
//! Only the three commands the cache tier needs — `get`, `set`, `delete` — over
//! the ASCII protocol from memcached's `doc/protocol.txt`. Written here rather
//! than pulled from crates.io because `async-memcached` 0.8.0 does not compile
//! on Windows (it imports `tokio::net::UnixStream` unconditionally), and
//! because a cache client is not worth a dependency that is not portable.

use std::io;

use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::sync::Mutex;

/// A single connection to one memcached server.
///
/// Commands are serialized over the connection rather than pipelined. The
/// cache is not the bottleneck — it exists so that the database is not.
pub(crate) struct Client {
    stream: Mutex<BufReader<TcpStream>>,
}

impl Client {
    /// Connect to `host[:port]`, with or without a `memcached://` scheme.
    pub(crate) async fn connect(address: &str) -> io::Result<Self> {
        let address = address
            .strip_prefix("memcached://")
            .or_else(|| address.strip_prefix("memcache://"))
            .unwrap_or(address);
        let address = if address.contains(':') {
            address.to_owned()
        } else {
            format!("{address}:11211")
        };
        let stream = TcpStream::connect(address).await?;
        Ok(Self {
            stream: Mutex::new(BufReader::new(stream)),
        })
    }

    pub(crate) async fn get(&self, key: &str) -> io::Result<Option<Vec<u8>>> {
        let mut stream = self.stream.lock().await;
        stream
            .write_all(format!("get {key}\r\n").as_bytes())
            .await?;
        let line = read_line(&mut stream).await?;
        if line == "END" {
            return Ok(None);
        }
        let Some(rest) = line.strip_prefix("VALUE ") else {
            return Err(unexpected(&line));
        };
        // `VALUE <key> <flags> <bytes>` — only the length is wanted, and
        // the key is echoed back rather than trusted.
        let bytes = rest
            .rsplit(' ')
            .next()
            .and_then(|length| length.parse::<usize>().ok())
            .ok_or_else(|| unexpected(&line))?;
        let mut data = vec![0u8; bytes];
        stream.read_exact(&mut data).await?;
        let mut crlf = [0u8; 2];
        stream.read_exact(&mut crlf).await?;
        if &crlf != b"\r\n" {
            return Err(unexpected("value not terminated with CRLF"));
        }
        // One key was requested, so this `END` closes the response.
        let _ = read_line(&mut stream).await?;
        Ok(Some(data))
    }

    pub(crate) async fn set(&self, key: &str, value: &[u8], exptime: u64) -> io::Result<()> {
        let mut stream = self.stream.lock().await;
        stream
            .write_all(format!("set {key} 0 {exptime} {}\r\n", value.len()).as_bytes())
            .await?;
        stream.write_all(value).await?;
        stream.write_all(b"\r\n").await?;
        let response = read_line(&mut stream).await?;
        // `NOT_STORED` is a refusal to cache, not a protocol failure. The
        // entry is simply absent and will be recomputed on the next read.
        match response.as_str() {
            "STORED" | "NOT_STORED" => Ok(()),
            other => Err(unexpected(other)),
        }
    }

    /// `add`: store only if absent. Returns whether this call won the key —
    /// the single-flight lease primitive.
    pub(crate) async fn add(&self, key: &str, value: &[u8], exptime: u64) -> io::Result<bool> {
        let mut stream = self.stream.lock().await;
        stream
            .write_all(format!("add {key} 0 {exptime} {}\r\n", value.len()).as_bytes())
            .await?;
        stream.write_all(value).await?;
        stream.write_all(b"\r\n").await?;
        let response = read_line(&mut stream).await?;
        match response.as_str() {
            "STORED" => Ok(true),
            "NOT_STORED" => Ok(false),
            other => Err(unexpected(other)),
        }
    }
    pub(crate) async fn delete(&self, key: &str) -> io::Result<()> {
        let mut stream = self.stream.lock().await;
        stream
            .write_all(format!("delete {key}\r\n").as_bytes())
            .await?;
        let response = read_line(&mut stream).await?;
        match response.as_str() {
            "DELETED" | "NOT_FOUND" => Ok(()),
            other => Err(unexpected(other)),
        }
    }
}

async fn read_line(stream: &mut BufReader<TcpStream>) -> io::Result<String> {
    let mut line = Vec::new();
    if stream.read_until(b'\n', &mut line).await? == 0 {
        return Err(unexpected("connection closed"));
    }
    while matches!(line.last(), Some(b'\n') | Some(b'\r')) {
        line.pop();
    }
    Ok(String::from_utf8_lossy(&line).into_owned())
}

fn unexpected(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.to_owned())
}
