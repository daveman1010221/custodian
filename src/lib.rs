//! custodian: a key custodian. It makes keys and holds them in its own locked memory, never writing them anywhere, and
//! signs with them for the callers a configuration names, as the kernel names them on its Unix socket. Each key lives in
//! a slot the configuration defines: its algorithm, who may sign with it, who may make its key and install its
//! certificate, and whether it signs anything or only TLS 1.3 handshakes. A slot's certificate is installed only for its
//! own key, the subject its request named, valid now, and under authorities pinned once.
//!
//! - [`config`]: the slots, and who may do what.
//! - [`key`]: the keys, made and wiped here.
//! - [`custody`]: what is asked of the slots, and the rules that answer it; no I/O.
//! - [`protocol`]: the requests and replies as protobuf messages (`proto/custodian.proto`).
//! - [`server`] and [`client`]: the socket, each end.
//! - [`harden`]: the custodian's hold on its own process.

pub mod client;
pub mod config;
pub mod custody;
pub mod harden;
pub mod key;
pub mod protocol;
pub mod server;
pub mod tls;

/// The protocol's messages, generated from `proto/custodian.proto`.
#[allow(clippy::all, missing_docs)]
pub mod wire {
    include!(concat!(env!("OUT_DIR"), "/custodian.v1.rs"));
}
