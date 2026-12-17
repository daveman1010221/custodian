#![cfg(feature = "server")]
//! The custodian as it runs: the real binary, serving a real socket, hardened as it always is, filled by the join's
//! commands and signing for its signer; and the process itself seen from outside, locked, sealed and confined.

use std::io::Write as _;
use std::process::Command;
use std::time::Duration;

use custodian::client::Client;
use custodian::custody::{Reason, Reply, Request};
use custodian::tls::{SERVER_CONTEXT, certificate_verify_input};
use ring::signature::{ECDSA_P384_SHA384_ASN1, UnparsedPublicKey};
use x509_parser::prelude::*;

mod common;
use common::*;

#[test]
fn the_join_fills_a_slot_over_the_socket_and_the_signer_signs_with_it() {
    let dir = short_dir();
    let Some((_running, socket)) = start(dir.path(), &config()) else {
        return;
    };
    let (issuer, ca) = authority();
    assert!(run(&socket, &["anchors"], &ca).status.success());
    let made = run(
        &socket,
        &[
            "request",
            "--slot",
            "kubelet-serving",
            "--common-name",
            "system:node:w-1",
            "--dns-name",
            "w-1",
            "--address",
            "10.77.2.2",
        ],
        "",
    );
    assert!(made.status.success(), "{}", String::from_utf8_lossy(&made.stderr));
    let request = String::from_utf8(made.stdout).unwrap();
    assert!(request.contains("CERTIFICATE REQUEST") && !request.contains("PRIVATE KEY"));
    let mut csr = rcgen::CertificateSigningRequestParams::from_pem(&request).unwrap();
    let epoch = rcgen::date_time_ymd(1970, 1, 1);
    csr.params.not_before = epoch + Duration::from_secs((now() - 60) as u64);
    csr.params.not_after = epoch + Duration::from_secs((now() + 3600) as u64);
    let certificate = csr.signed_by(&issuer).unwrap().pem();
    assert!(
        run(&socket, &["install", "--slot", "kubelet-serving"], &certificate)
            .status
            .success()
    );
    let held = run(&socket, &["certificate", "--slot", "kubelet-serving"], "");
    assert_eq!(String::from_utf8(held.stdout).unwrap(), certificate);

    // The signer, through the library: a handshake signed with the key the certificate names; anything else refused.
    let client = Client::new(&socket);
    let handshake = certificate_verify_input(SERVER_CONTEXT, &[3; 48]);
    let Reply::Signature(signature) = client
        .ask(&Request::Sign {
            slot: "kubelet-serving".into(),
            message: handshake.clone(),
        })
        .unwrap()
    else {
        panic!("a signature");
    };
    let (_, pem) = x509_parser::pem::parse_x509_pem(certificate.as_bytes()).unwrap();
    let (_, leaf) = X509Certificate::from_der(&pem.contents).unwrap();
    let point = leaf.public_key().subject_public_key.data.to_vec();
    assert!(
        UnparsedPublicKey::new(&ECDSA_P384_SHA384_ASN1, point)
            .verify(&handshake, &signature)
            .is_ok()
    );
    let anything = client
        .ask(&Request::Sign {
            slot: "kubelet-serving".into(),
            message: b"a record".to_vec(),
        })
        .unwrap();
    assert!(matches!(anything, Reply::Refused(Reason::NotTls13, _)));
}

#[test]
fn a_caller_the_configuration_does_not_name_is_refused() {
    let dir = short_dir();
    let someone_else = uid() + 1;
    let config = format!(
        r#"
        socket = "SOCKET"
        installers = [{someone_else}]

        [[slot]]
        name = "kubelet-serving"
        algorithm = "p384"
        signers = [{someone_else}]
        installers = [{someone_else}]
        "#
    );
    let Some((_running, socket)) = start(dir.path(), &config) else {
        return;
    };
    let (_, ca) = authority();
    let refused = run(&socket, &["anchors"], &ca);
    assert!(!refused.status.success());
    assert!(String::from_utf8_lossy(&refused.stderr).contains("NotPermitted"));
}

#[test]
fn bytes_that_are_no_request_are_answered_and_the_connection_closed() {
    let dir = short_dir();
    let Some((_running, socket)) = start(dir.path(), &config()) else {
        return;
    };
    let mut stream = std::os::unix::net::UnixStream::connect(&socket).unwrap();
    // A length far past what the custodian holds (a varint of 2^35), with nothing behind it.
    stream.write_all(&[0x80, 0x80, 0x80, 0x80, 0x80, 0x01]).unwrap();
    let reply = custodian::protocol::read_reply(&mut stream).unwrap();
    assert!(matches!(reply, Reply::Refused(Reason::BadRequest, _)), "{reply:?}");
    // And the custodian still serves.
    assert!(matches!(
        Client::new(&socket)
            .ask(&Request::Certificate("kubelet-serving".into()))
            .unwrap(),
        Reply::Refused(Reason::NoKey, _)
    ));
}

/// What `/proc` says of the running custodian: its memory locked, no capability, no new privileges, seccomp's filter on,
/// and undumpable, so that not even its own user reads its memory or environment.
#[test]
fn the_running_custodian_is_locked_sealed_and_confined() {
    let dir = short_dir();
    let Some((running, socket)) = start(dir.path(), &config()) else {
        return;
    };
    // A key in memory, so there is something to have locked.
    let (_, ca) = authority();
    run(&socket, &["anchors"], &ca);
    run(
        &socket,
        &["request", "--slot", "kubelet-serving", "--common-name", "x"],
        "",
    );
    let pid = running.0.id();
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap();
    let field = |name: &str| {
        status
            .lines()
            .find_map(|l| l.strip_prefix(name))
            .map(str::trim)
            .unwrap_or_else(|| panic!("no {name}"))
            .to_string()
    };
    let locked_kb: u64 = field("VmLck:").trim_end_matches(" kB").trim().parse().unwrap();
    assert!(locked_kb > 0, "nothing locked");
    assert_eq!(field("CapEff:"), "0000000000000000");
    assert_eq!(field("CapPrm:"), "0000000000000000");
    if uid() == 0 {
        assert_eq!(field("CapBnd:"), "0000000000000000");
    }
    assert_eq!(field("NoNewPrivs:"), "1");
    assert_eq!(field("Seccomp:"), "2");
    assert!(
        std::fs::read(format!("/proc/{pid}/environ")).is_err(),
        "its environment is readable"
    );
    assert!(
        std::fs::read(format!("/proc/{pid}/mem")).is_err(),
        "its memory is readable"
    );
}

/// Under a memory-lock limit that cannot cover what it locks, the custodian refuses to start, naming both, rather than
/// failing an allocation later with keys held.
#[test]
fn a_memory_lock_limit_too_small_is_refused_at_start() {
    use std::os::unix::process::CommandExt as _;
    let dir = short_dir();
    let path = dir.path().join("custodian.toml");
    std::fs::write(
        &path,
        config().replace("SOCKET", dir.path().join("c.sock").to_str().unwrap()),
    )
    .unwrap();
    let mut command = Command::new(BIN);
    command.args(["serve", "--config", path.to_str().unwrap()]);
    // SAFETY: between fork and exec, setrlimit alone, on this child's own limits.
    unsafe {
        command.pre_exec(|| {
            let small = libc::rlimit {
                rlim_cur: 1 << 20,
                rlim_max: 1 << 20,
            };
            if libc::setrlimit(libc::RLIMIT_MEMLOCK, &small) == 0 {
                Ok(())
            } else {
                Err(std::io::Error::last_os_error())
            }
        });
    }
    let out = command.output().unwrap();
    assert!(!out.status.success());
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(said.contains("the memory-lock limit is 1024 KiB"), "{said}");
    assert!(
        !dir.path().join("c.sock").exists(),
        "it bound its socket before refusing"
    );
}

/// A slot bound to a program signs for that program alone: this test's own, which the custodian reads from the kernel
/// through its own confinement, and not for a process of the same user running anything else.
#[test]
fn a_slot_bound_to_a_program_signs_for_that_program_alone() {
    let dir = short_dir();
    let me = uid();
    let this = std::env::current_exe().unwrap();
    let config = format!(
        r#"
        socket = "SOCKET"
        installers = [{me}]

        [[slot]]
        name = "this-program"
        algorithm = "p384"
        signers = [{{ uid = {me}, program = "{}" }}]
        installers = [{me}]

        [[slot]]
        name = "another-program"
        algorithm = "p384"
        signers = [{{ uid = {me}, program = "/nix/store/0000-not-this/bin/not-this" }}]
        installers = [{me}]
        "#,
        this.display()
    );
    let Some((_running, socket)) = start(dir.path(), &config) else {
        return;
    };
    let (issuer, ca) = authority();
    for slot in ["this-program", "another-program"] {
        fill(&socket, &issuer, &ca, slot);
    }
    let client = Client::new(&socket);
    let handshake = certificate_verify_input(SERVER_CONTEXT, &[5; 48]);
    let sign = |slot: &str| {
        client
            .ask(&Request::Sign {
                slot: slot.into(),
                message: handshake.clone(),
            })
            .unwrap()
    };
    assert!(
        matches!(sign("this-program"), Reply::Signature(_)),
        "{:?}",
        sign("this-program")
    );
    assert!(matches!(
        sign("another-program"),
        Reply::Refused(Reason::NotPermitted, _)
    ));
}
