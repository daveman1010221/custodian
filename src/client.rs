//! A client of the custodian, over its socket.

use std::io::{BufReader, BufWriter, Write as _};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};

use crate::message::{Reply, Request};
use crate::protocol;

/// How long a reply may take.
pub const TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// The custodian's socket where nothing names another.
pub const DEFAULT_SOCKET: &str = "/run/custodian/custodian.sock";

#[derive(Debug, Clone)]
pub struct Client {
    socket: PathBuf,
}

impl Default for Client {
    /// The custodian at `CUSTODIAN_SOCKET`, or [`DEFAULT_SOCKET`].
    fn default() -> Self {
        Self::new(
            std::env::var_os("CUSTODIAN_SOCKET")
                .map(PathBuf::from)
                .unwrap_or_else(|| DEFAULT_SOCKET.into()),
        )
    }
}

impl Client {
    pub fn new(socket: impl AsRef<Path>) -> Self {
        Self {
            socket: socket.as_ref().to_path_buf(),
        }
    }

    /// The reply to `request`, on a connection of its own.
    pub fn ask(&self, request: &Request) -> Result<Reply, String> {
        let stream = UnixStream::connect(&self.socket)
            .map_err(|e| format!("the custodian at {}: {e}", self.socket.display()))?;
        let _ = stream.set_read_timeout(Some(TIMEOUT));
        let mut writer = BufWriter::new(stream.try_clone().map_err(|e| e.to_string())?);
        protocol::write_request(&mut writer, request).map_err(|e| e.to_string())?;
        writer.flush().map_err(|e| e.to_string())?;
        protocol::read_reply(&mut BufReader::new(stream)).map_err(|e| format!("the custodian's reply: {e}"))
    }
}
