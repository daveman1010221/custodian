//! The socket: who connects is what the kernel says (`SO_PEERCRED`), and each connection is served by one of a few
//! workers, its requests one after another. Requests that change the custody take it alone; the rest (signatures above all)
//! run side by side. A connection that sends nothing for [`IDLE`] is closed, and no more than [`CONNECTIONS`] wait for
//! one of the [`WORKERS`], so no caller can make the custodian hold more than a bounded amount.

use std::io::{BufReader, BufWriter, Write as _};
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::custody::{Custody, Reason, Reply};
use crate::protocol;

/// How long a connection may sit between requests, or within one.
pub const IDLE: Duration = Duration::from_secs(10);
/// How many connections wait for a worker at most; more are closed.
pub const CONNECTIONS: usize = 64;
/// The threads that serve connections, made once.
pub const WORKERS: usize = 4;
/// A worker's stack: what one request needs, a little more.
pub const STACK: usize = 256 * 1024;

/// The socket at `path`, a stale one removed first, read and written by its owner and `group` alone.
pub fn bind(path: &Path, group: Option<u32>) -> std::io::Result<UnixListener> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    match std::fs::remove_file(path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let listener = UnixListener::bind(path)?;
    std::os::unix::fs::chown(path, None, group)?;
    let mode = if group.is_some() { 0o660 } else { 0o600 };
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))?;
    Ok(listener)
}

/// The UID of the process at the other end of `stream`, as the kernel has it.
pub fn peer_uid(stream: &UnixStream) -> std::io::Result<u32> {
    let mut credentials = libc::ucred { pid: 0, uid: 0, gid: 0 };
    let mut length = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: `credentials` and `length` are this frame's, sized for SO_PEERCRED's answer.
    let got = unsafe {
        libc::getsockopt(
            std::os::fd::AsRawFd::as_raw_fd(stream),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&raw mut credentials).cast(),
            &raw mut length,
        )
    };
    if got != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(credentials.uid)
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Serves `listener` until it fails, on [`WORKERS`] threads made once: every page the custodian maps is locked, so a
/// thread per connection would lock a stack (and an allocator's arena) per caller. Connections past what the workers
/// and their queue hold are closed unanswered.
pub fn serve(listener: UnixListener, custody: Arc<RwLock<Custody>>) -> std::io::Result<()> {
    let (queue, taken) = std::sync::mpsc::sync_channel::<UnixStream>(CONNECTIONS);
    let taken = Arc::new(std::sync::Mutex::new(taken));
    for _ in 0..WORKERS {
        let custody = custody.clone();
        let taken = taken.clone();
        std::thread::Builder::new()
            .name("worker".into())
            .stack_size(STACK)
            .spawn(move || {
                loop {
                    let next = match taken.lock() {
                        Ok(taken) => taken.recv(),
                        Err(_) => return,
                    };
                    match next {
                        Ok(stream) => connection(stream, &custody),
                        Err(_) => return,
                    }
                }
            })?;
    }
    for stream in listener.incoming() {
        let stream = match stream {
            Ok(stream) => stream,
            Err(e) => {
                eprintln!("custodian: a connection not accepted: {e}");
                continue;
            }
        };
        if let Err(std::sync::mpsc::TrySendError::Full(_)) = queue.try_send(stream) {
            eprintln!("custodian: {CONNECTIONS} connections wait already; one is closed");
        }
    }
    Ok(())
}

fn connection(stream: UnixStream, custody: &RwLock<Custody>) {
    let uid = match peer_uid(&stream) {
        Ok(uid) => uid,
        Err(e) => {
            eprintln!("custodian: a caller the kernel cannot name: {e}");
            return;
        }
    };
    let _ = stream.set_read_timeout(Some(IDLE));
    let _ = stream.set_write_timeout(Some(IDLE));
    let Ok(writing) = stream.try_clone() else {
        return;
    };
    let mut reader = BufReader::new(stream);
    let mut writer = BufWriter::new(writing);
    loop {
        let request = match protocol::read_request(&mut reader) {
            Ok(Some(request)) => request,
            Ok(None) => return,
            Err(e) => {
                // Answered once, so a client learns why, then closed: what follows cannot be trusted to be framed.
                let reply = Reply::Refused(Reason::BadRequest, format!("the request does not read: {e}"));
                let _ = protocol::write_reply(&mut writer, &reply);
                let _ = writer.flush();
                return;
            }
        };
        let reply = if request.changes() {
            match custody.write() {
                Ok(mut custody) => custody.handle(uid, request, now()),
                Err(_) => return,
            }
        } else {
            match custody.read() {
                Ok(custody) => custody.read(uid, request),
                Err(_) => return,
            }
        };
        if let Reply::Refused(reason, detail) = &reply {
            eprintln!("custodian: refused uid {uid}: {reason:?}: {detail}");
        }
        if protocol::write_reply(&mut writer, &reply).is_err() || writer.flush().is_err() {
            return;
        }
    }
}
