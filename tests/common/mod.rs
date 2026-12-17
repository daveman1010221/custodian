//! What the tests that run the custodian share: the binary started on a short socket path, its commands run, and a
//! test authority.
#![allow(dead_code)]

use std::io::Write as _;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

pub const BIN: &str = env!("CARGO_BIN_EXE_custodian");

pub struct Running(pub Child);

impl Drop for Running {
    /// Stops the custodian and shows what it logged, for a failing test to be read by.
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
        if let Some(mut stderr) = self.0.stderr.take() {
            let mut log = String::new();
            let _ = std::io::Read::read_to_string(&mut stderr, &mut log);
            eprintln!("the custodian logged:\n{log}");
        }
    }
}

/// A directory whose socket path fits a Unix socket's 108 bytes, whatever TMPDIR is.
pub fn short_dir() -> tempfile::TempDir {
    let temp = std::env::temp_dir();
    let base = if temp.as_os_str().len() < 60 {
        temp
    } else {
        std::path::PathBuf::from("/tmp")
    };
    tempfile::Builder::new().prefix("cu").tempdir_in(base).unwrap()
}

pub fn uid() -> u32 {
    // SAFETY: getuid takes nothing and cannot fail.
    unsafe { libc::getuid() }
}

/// The custodian serving `config` at `socket`, once its socket is there; `None` where this machine will not let it lock
/// its memory, which it refuses to run without (a build sandbox's small memlock limit).
pub fn start(dir: &std::path::Path, config: &str) -> Option<(Running, std::path::PathBuf)> {
    let socket = dir.join("custodian.sock");
    let path = dir.join("custodian.toml");
    std::fs::write(&path, config.replace("SOCKET", socket.to_str().unwrap())).unwrap();
    let mut child = Command::new(BIN)
        .args(["serve", "--config", path.to_str().unwrap()])
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    for _ in 0..200 {
        if socket.exists() {
            // Bound, then sealed and confined: let it finish before it is asked, and say why if it did not.
            std::thread::sleep(Duration::from_millis(100));
            if let Some(status) = child.try_wait().unwrap() {
                let mut why = String::new();
                std::io::Read::read_to_string(&mut child.stderr.take().unwrap(), &mut why).unwrap();
                panic!("the custodian ended after binding ({status}): {why}");
            }
            return Some((Running(child), socket));
        }
        if let Some(status) = child.try_wait().unwrap() {
            let mut why = String::new();
            std::io::Read::read_to_string(&mut child.stderr.take().unwrap(), &mut why).unwrap();
            if why.contains("cannot lock memory") {
                eprintln!("skipped: this machine's memlock limit is too small for the custodian ({why})");
                return None;
            }
            panic!("the custodian ended ({status}): {why}");
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    panic!("the custodian made no socket");
}

pub fn config() -> String {
    let me = uid();
    format!(
        r#"
        socket = "SOCKET"
        installers = [{me}]

        [[slot]]
        name = "kubelet-serving"
        algorithm = "p384"
        signers = [{me}]
        installers = [{me}]
        "#
    )
}

pub fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

pub fn authority() -> (rcgen::Issuer<'static, rcgen::KeyPair>, String) {
    let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "kubelet-serving-ca");
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Constrained(0));
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
    let pem = params.self_signed(&key).unwrap().pem();
    (rcgen::Issuer::new(params, key), pem)
}

pub fn run(socket: &std::path::Path, args: &[&str], stdin: &str) -> std::process::Output {
    let mut child = Command::new(BIN)
        .arg("--socket")
        .arg(socket)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(stdin.as_bytes()).unwrap();
    child.wait_with_output().unwrap()
}

/// The slot `slot` of the custodian at `socket` filled, as a join fills it: the authorities pinned, its key and request
/// made, and the certificate `issuer` signs installed. The certificate, PEM.
pub fn fill(socket: &std::path::Path, issuer: &rcgen::Issuer<'static, rcgen::KeyPair>, ca: &str, slot: &str) -> String {
    // Pinned once: a second slot filled finds them pinned already.
    let pinned = run(socket, &["anchors"], ca);
    assert!(pinned.status.success() || String::from_utf8_lossy(&pinned.stderr).contains("AnchorsPinned"));
    let made = run(
        socket,
        &["request", "--slot", slot, "--common-name", "system:kube-nftpolicy"],
        "",
    );
    assert!(made.status.success(), "{}", String::from_utf8_lossy(&made.stderr));
    let mut csr = rcgen::CertificateSigningRequestParams::from_pem(&String::from_utf8(made.stdout).unwrap()).unwrap();
    let epoch = rcgen::date_time_ymd(1970, 1, 1);
    csr.params.not_before = epoch + Duration::from_secs((now() - 60) as u64);
    csr.params.not_after = epoch + Duration::from_secs((now() + 3600) as u64);
    csr.params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
    let certificate = csr.signed_by(issuer).unwrap().pem();
    assert!(run(socket, &["install", "--slot", slot], &certificate).status.success());
    certificate
}
