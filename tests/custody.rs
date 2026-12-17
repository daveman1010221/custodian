#![cfg(feature = "server")]
//! The custody's rules, end to end without a socket: a test authority signs what the slots request, as a cluster's PKI
//! would, and each rule is shown holding.

use custodian::config::Config;
use custodian::custody::{Custody, Reason, Reply, Request};
use custodian::tls::{CLIENT_CONTEXT, certificate_verify_input};
use proptest::prelude::*;
use ring::signature::{ECDSA_P384_SHA384_ASN1, UnparsedPublicKey};

const INSTALLER: u32 = 971;
const SIGNER: u32 = 0;
const STRANGER: u32 = 1000;

const CONFIG: &str = r#"
    socket = "/run/custodian/custodian.sock"
    installers = [971]

    [[slot]]
    name = "kubelet-client"
    algorithm = "p384"
    signers = [0]
    installers = [971]

    [[slot]]
    name = "documents"
    algorithm = "p256"
    signers = [0]
    installers = [971]
    signs = "anything"
"#;

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

struct Authority {
    issuer: rcgen::Issuer<'static, rcgen::KeyPair>,
    pem: String,
}

fn authority(name: &str) -> Authority {
    let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    params.distinguished_name.push(rcgen::DnType::CommonName, name);
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Constrained(0));
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
    let pem = params.self_signed(&key).unwrap().pem();
    Authority {
        issuer: rcgen::Issuer::new(params, key),
        pem,
    }
}

/// The authority's certificate for `request`, valid from `from` to `to` seconds around now; the subject is the
/// request's unless `subject` says another.
fn certify(ca: &Authority, request: &str, from: i64, to: i64, subject: Option<&str>) -> String {
    let mut csr = rcgen::CertificateSigningRequestParams::from_pem(request).unwrap();
    let epoch = rcgen::date_time_ymd(1970, 1, 1);
    csr.params.not_before = epoch + std::time::Duration::from_secs((now() + from) as u64);
    csr.params.not_after = epoch + std::time::Duration::from_secs((now() + to) as u64);
    if let Some(subject) = subject {
        csr.params.distinguished_name = rcgen::DistinguishedName::new();
        csr.params.distinguished_name.push(rcgen::DnType::CommonName, subject);
    }
    csr.signed_by(&ca.issuer).unwrap().pem()
}

fn custody() -> Custody {
    Custody::new(Config::parse(CONFIG).unwrap())
}

fn make(custody: &mut Custody, slot: &str) -> String {
    match custody.handle(
        INSTALLER,
        Request::MakeRequest {
            slot: slot.into(),
            common_name: "system:node:w-1".into(),
            organizations: vec!["system:nodes".into()],
            dns_names: vec!["w-1".into()],
            addresses: vec!["10.77.2.2".into()],
        },
        now(),
    ) {
        Reply::Request(request) => request,
        other => panic!("a request, not {other:?}"),
    }
}

fn reason(reply: Reply) -> Reason {
    match reply {
        Reply::Refused(reason, _) => reason,
        other => panic!("a refusal, not {other:?}"),
    }
}

fn handshake() -> Vec<u8> {
    certificate_verify_input(CLIENT_CONTEXT, &[7; 48])
}

#[test]
fn a_slot_filled_by_its_installer_signs_for_its_signer() {
    let ca = authority("kubernetes");
    let mut custody = custody();
    assert_eq!(
        custody.handle(INSTALLER, Request::Anchors(ca.pem.clone()), now()),
        Reply::Done
    );
    let request = make(&mut custody, "kubelet-client");
    assert!(!request.contains("PRIVATE KEY"));
    let certificate = certify(&ca, &request, -60, 3600, None);
    let install = Request::Install {
        slot: "kubelet-client".into(),
        chain: certificate.clone(),
    };
    assert_eq!(custody.handle(INSTALLER, install, now()), Reply::Done);
    assert_eq!(
        custody.read(SIGNER, Request::Certificate("kubelet-client".into())),
        Reply::Certificate(certificate)
    );
    let Reply::PublicKey(spki) = custody.read(SIGNER, Request::PublicKey("kubelet-client".into())) else {
        panic!("a public key");
    };
    let Reply::Signature(signature) = custody.read(
        SIGNER,
        Request::Sign {
            slot: "kubelet-client".into(),
            message: handshake(),
        },
    ) else {
        panic!("a signature");
    };
    let (_, spki) =
        <x509_parser::x509::SubjectPublicKeyInfo as x509_parser::prelude::FromDer<_>>::from_der(&spki).unwrap();
    let point = spki.subject_public_key.data.to_vec();
    assert!(
        UnparsedPublicKey::new(&ECDSA_P384_SHA384_ASN1, point)
            .verify(&handshake(), &signature)
            .is_ok()
    );
}

#[test]
fn each_role_does_only_its_own() {
    let ca = authority("kubernetes");
    let mut custody = custody();
    // A signer pins nothing, makes no key and installs nothing; a stranger does nothing at all.
    for who in [SIGNER, STRANGER] {
        assert_eq!(
            reason(custody.handle(who, Request::Anchors(ca.pem.clone()), now())),
            Reason::NotPermitted
        );
        let made = Request::MakeRequest {
            slot: "kubelet-client".into(),
            common_name: "x".into(),
            organizations: vec![],
            dns_names: vec![],
            addresses: vec![],
        };
        assert_eq!(reason(custody.handle(who, made, now())), Reason::NotPermitted);
    }
    custody.handle(INSTALLER, Request::Anchors(ca.pem.clone()), now());
    let request = make(&mut custody, "kubelet-client");
    let chain = certify(&ca, &request, -60, 3600, None);
    for who in [SIGNER, STRANGER] {
        let install = Request::Install {
            slot: "kubelet-client".into(),
            chain: chain.clone(),
        };
        assert_eq!(reason(custody.handle(who, install, now())), Reason::NotPermitted);
    }
    custody.handle(
        INSTALLER,
        Request::Install {
            slot: "kubelet-client".into(),
            chain,
        },
        now(),
    );
    // An installer does not sign; a stranger neither signs nor reads.
    for who in [INSTALLER, STRANGER] {
        let sign = Request::Sign {
            slot: "kubelet-client".into(),
            message: handshake(),
        };
        assert_eq!(reason(custody.read(who, sign)), Reason::NotPermitted);
    }
    assert_eq!(
        reason(custody.read(STRANGER, Request::Certificate("kubelet-client".into()))),
        Reason::NotPermitted
    );
}

#[test]
fn the_authorities_are_pinned_once_and_must_be_authorities() {
    let ca = authority("kubernetes");
    let mut custody = custody();
    assert_eq!(
        reason(custody.handle(INSTALLER, Request::Anchors("not PEM".into()), now())),
        Reason::BadRequest
    );
    let request = {
        let mut other = custody_with_anchor(&ca);
        make(&mut other, "kubelet-client")
    };
    let leaf = certify(&ca, &request, -60, 3600, None);
    assert_eq!(
        reason(custody.handle(INSTALLER, Request::Anchors(leaf), now())),
        Reason::BadRequest
    );
    assert_eq!(
        custody.handle(INSTALLER, Request::Anchors(ca.pem.clone()), now()),
        Reply::Done
    );
    let other = authority("another");
    assert_eq!(
        reason(custody.handle(INSTALLER, Request::Anchors(other.pem), now())),
        Reason::AnchorsPinned
    );
}

fn custody_with_anchor(ca: &Authority) -> Custody {
    let mut custody = custody();
    custody.handle(INSTALLER, Request::Anchors(ca.pem.clone()), now());
    custody
}

#[test]
fn a_certificate_is_installed_only_for_its_key_subject_time_and_authority() {
    let ca = authority("kubernetes");
    let stranger_ca = authority("kubernetes");
    let mut custody = custody_with_anchor(&ca);
    let request = make(&mut custody, "kubelet-client");
    let other_request = make(&mut custody_with_anchor(&ca), "kubelet-client");
    for (chain, why) in [
        (certify(&ca, &other_request, -60, 3600, None), "another key's"),
        (
            certify(&ca, &request, -60, 3600, Some("system:node:w-2")),
            "another subject",
        ),
        (certify(&ca, &request, -7200, -3600, None), "expired"),
        (certify(&ca, &request, 3600, 7200, None), "not yet valid"),
        (
            certify(&stranger_ca, &request, -60, 3600, None),
            "an authority not pinned, of the same name",
        ),
        ("not a certificate".to_string(), "no certificate"),
    ] {
        let install = Request::Install {
            slot: "kubelet-client".into(),
            chain,
        };
        assert_eq!(
            reason(custody.handle(INSTALLER, install, now())),
            Reason::BadCertificate,
            "{why} was taken"
        );
    }
    let chain = certify(&ca, &request, -60, 3600, None);
    assert_eq!(
        custody.handle(
            INSTALLER,
            Request::Install {
                slot: "kubelet-client".into(),
                chain
            },
            now()
        ),
        Reply::Done
    );
}

#[test]
fn nothing_is_installed_before_the_authorities_are_pinned() {
    let mut custody = custody();
    make(&mut custody, "kubelet-client");
    let install = Request::Install {
        slot: "kubelet-client".into(),
        chain: String::new(),
    };
    assert_eq!(reason(custody.handle(INSTALLER, install, now())), Reason::NoAnchors);
}

#[test]
fn a_key_signs_only_once_certified_and_a_handshake_slot_only_handshakes() {
    let ca = authority("kubernetes");
    let mut custody = custody_with_anchor(&ca);
    for slot in ["kubelet-client", "documents"] {
        make(&mut custody, slot);
        let sign = Request::Sign {
            slot: slot.into(),
            message: handshake(),
        };
        assert_eq!(
            reason(custody.read(SIGNER, sign)),
            Reason::NoCertificate,
            "{slot} signed uncertified"
        );
    }
    for slot in ["kubelet-client", "documents"] {
        let request = make(&mut custody, slot);
        let chain = certify(&ca, &request, -60, 3600, None);
        assert_eq!(
            custody.handle(
                INSTALLER,
                Request::Install {
                    slot: slot.into(),
                    chain
                },
                now()
            ),
            Reply::Done
        );
    }
    let anything = Request::Sign {
        slot: "kubelet-client".into(),
        message: b"a record".to_vec(),
    };
    assert_eq!(reason(custody.read(SIGNER, anything)), Reason::NotTls13);
    let anything = Request::Sign {
        slot: "documents".into(),
        message: b"a record".to_vec(),
    };
    assert!(matches!(custody.read(SIGNER, anything), Reply::Signature(_)));
}

#[test]
fn a_new_key_drops_the_old_certificate() {
    let ca = authority("kubernetes");
    let mut custody = custody_with_anchor(&ca);
    let request = make(&mut custody, "kubelet-client");
    let chain = certify(&ca, &request, -60, 3600, None);
    custody.handle(
        INSTALLER,
        Request::Install {
            slot: "kubelet-client".into(),
            chain: chain.clone(),
        },
        now(),
    );
    make(&mut custody, "kubelet-client");
    assert_eq!(
        reason(custody.read(SIGNER, Request::Certificate("kubelet-client".into()))),
        Reason::NoCertificate
    );
    // And the old certificate is not the new key's.
    let install = Request::Install {
        slot: "kubelet-client".into(),
        chain,
    };
    assert_eq!(
        reason(custody.handle(INSTALLER, install, now())),
        Reason::BadCertificate
    );
}

#[test]
fn an_unknown_slot_is_named_so() {
    let mut custody = custody();
    assert_eq!(
        reason(custody.read(SIGNER, Request::Certificate("nope".into()))),
        Reason::NoSuchSlot
    );
    let made = Request::MakeRequest {
        slot: "nope".into(),
        common_name: "x".into(),
        organizations: vec![],
        dns_names: vec![],
        addresses: vec![],
    };
    assert_eq!(reason(custody.handle(INSTALLER, made, now())), Reason::NoSuchSlot);
}

proptest! {
    /// A caller the configuration names nowhere is refused whatever it asks, and changes nothing.
    #[test]
    fn a_stranger_is_refused_everything(
        uid in (1u32..).prop_filter("not configured", |uid| *uid != INSTALLER),
        slot in prop_oneof![Just("kubelet-client".to_string()), Just("documents".to_string())],
        message in proptest::collection::vec(any::<u8>(), 0..120),
    ) {
        let ca = authority("kubernetes");
        let mut custody = custody_with_anchor(&ca);
        let request = make(&mut custody, &slot);
        let chain = certify(&ca, &request, -60, 3600, None);
        custody.handle(INSTALLER, Request::Install { slot: slot.clone(), chain: chain.clone() }, now());
        for asked in [
            Request::Anchors(ca.pem.clone()),
            Request::MakeRequest { slot: slot.clone(), common_name: "x".into(), organizations: vec![], dns_names: vec![], addresses: vec![] },
            Request::Install { slot: slot.clone(), chain: chain.clone() },
            Request::Certificate(slot.clone()),
            Request::Sign { slot: slot.clone(), message: message.clone() },
            Request::PublicKey(slot.clone()),
        ] {
            let reply = if asked.changes() { custody.handle(uid, asked, now()) } else { custody.read(uid, asked) };
            prop_assert!(matches!(reply, Reply::Refused(Reason::NotPermitted | Reason::AnchorsPinned, _)), "{:?}", reply);
        }
        prop_assert_eq!(custody.read(SIGNER, Request::Certificate(slot)), Reply::Certificate(chain));
    }
}

/// A bundle is pinned whole or not at all: two authorities run together, with no line between them, are refused, not
/// pinned as the first alone; on lines of their own, both are, and a certificate under the second installs.
#[test]
fn a_bundle_of_authorities_is_pinned_whole_or_refused() {
    let (first, second) = (authority("kubernetes"), authority("kubelet-serving-ca"));
    let mut custody = custody();
    let run_together = format!("{}{}", first.pem.trim_end(), second.pem);
    assert_eq!(
        reason(custody.handle(INSTALLER, Request::Anchors(run_together), now())),
        Reason::BadRequest
    );
    let bundle = format!("{}{}", first.pem, second.pem);
    assert_eq!(custody.handle(INSTALLER, Request::Anchors(bundle), now()), Reply::Done);
    let request = make(&mut custody, "kubelet-client");
    let chain = certify(&second, &request, -60, 3600, None);
    assert_eq!(
        custody.handle(
            INSTALLER,
            Request::Install {
                slot: "kubelet-client".into(),
                chain
            },
            now()
        ),
        Reply::Done
    );
}
