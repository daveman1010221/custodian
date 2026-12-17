#![cfg(all(feature = "server", feature = "rustls"))]
//! A rustls client whose only key is the custodian's: a TLS 1.3 handshake, in memory, against a server that requires a
//! client certificate under the cluster's authority, which sees the slot's subject.

mod common;
use common::*;

use std::sync::Arc;

use custodian::client::Client;
use custodian::rustls::ClientCertificate;
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};

fn kube_nftpolicy_config() -> String {
    config().replace("kubelet-serving", "kube-nftpolicy")
}

#[test]
fn a_rustls_client_presents_the_custodians_certificate_and_signs_through_it() {
    // The test's own provider, for its server and its client's handshake: what is under test is the client's key.
    #[allow(
        deprecated,
        reason = "ring's provider lacks post-quantum key exchange, which this test does not concern"
    )]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let dir = short_dir();
    let Some((_running, socket)) = start(dir.path(), &kube_nftpolicy_config()) else {
        return;
    };
    let (issuer, ca) = authority();
    fill(&socket, &issuer, &ca, "kube-nftpolicy");

    // The API server's side: its own key, and the cluster's authority for its clients.
    let server_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
    let server_cert = rcgen::CertificateParams::new(vec!["apiserver".to_string()])
        .unwrap()
        .signed_by(&server_key, &issuer)
        .unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from_pem_slice(ca.as_bytes()).unwrap())
        .unwrap();
    let roots = Arc::new(roots);
    let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(roots.clone(), provider.clone())
        .build()
        .unwrap();
    let server_config = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_client_cert_verifier(verifier)
        .with_single_cert(
            vec![server_cert.der().clone()],
            PrivateKeyDer::from_pem_slice(server_key.serialize_pem().as_bytes()).unwrap(),
        )
        .unwrap();

    // The client: nothing of its key but the slot's name.
    let client_config = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_client_cert_resolver(Arc::new(ClientCertificate::new(Client::new(&socket), "kube-nftpolicy")));

    let mut client =
        rustls::ClientConnection::new(Arc::new(client_config), ServerName::try_from("apiserver").unwrap()).unwrap();
    let mut server = rustls::ServerConnection::new(Arc::new(server_config)).unwrap();
    for _ in 0..10 {
        let mut bytes = Vec::new();
        client.write_tls(&mut bytes).unwrap();
        server.read_tls(&mut bytes.as_slice()).unwrap();
        server.process_new_packets().unwrap();
        let mut bytes = Vec::new();
        server.write_tls(&mut bytes).unwrap();
        client.read_tls(&mut bytes.as_slice()).unwrap();
        client.process_new_packets().unwrap();
        if !client.is_handshaking() && !server.is_handshaking() {
            break;
        }
    }
    assert!(!server.is_handshaking(), "the handshake did not finish");
    let presented = server.peer_certificates().expect("a client certificate");
    let (_, leaf) = x509_parser::parse_x509_certificate(presented[0].as_ref()).unwrap();
    assert_eq!(
        leaf.subject().iter_common_name().next().unwrap().as_str().unwrap(),
        "system:kube-nftpolicy"
    );
}
