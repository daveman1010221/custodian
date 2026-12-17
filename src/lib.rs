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
//! - [`message`]: what is asked and answered, as Rust has it.
//! - [`server`] and [`client`]: the socket, each end.
//! - [`rustls`] (the `rustls` feature): a slot's key and certificate as a rustls client presents them.
//!
//! The custodian itself is the `server` feature, on by default; `default-features = false` is a client alone, with
//! nothing but protobuf beneath it.
//! - [`harden`]: the custodian's hold on its own process.

pub mod client;
#[cfg(feature = "server")]
pub mod config;
#[cfg(feature = "server")]
pub mod custody;
#[cfg(feature = "server")]
pub mod harden;
#[cfg(feature = "server")]
pub mod key;
pub mod message;
pub mod protocol;
#[cfg(feature = "rustls")]
pub mod rustls;
#[cfg(feature = "server")]
pub mod server;
pub mod tls;

/// The protocol's messages, generated from `proto/custodian.proto` (protoc-gen-prost) and committed, so nothing that
/// builds this crate needs protoc; the flake's schema check holds the file to the schema.
#[allow(clippy::all, missing_docs)]
#[rustfmt::skip]
pub mod wire;
