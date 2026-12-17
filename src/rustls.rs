//! A slot's key and certificate as a rustls client presents them: a certificate resolver that asks the custodian for
//! the slot's chain at each handshake (so one renewed is presented from the next on), and a signing key that asks the
//! custodian to sign, only a TLS 1.3 CertificateVerify input. No key is held here.

use std::sync::Arc;

use rustls::client::ResolvesClientCert;
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject as _;
use rustls::sign::{CertifiedKey, Signer, SigningKey};
use rustls::{SignatureAlgorithm, SignatureScheme};

use crate::client::Client;
use crate::message::{Reply, Request};

/// The SubjectPublicKeyInfo of a P-256 key, up to its point: what every one begins with (DER is canonical).
const P256_SPKI: &[u8] = &[
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce,
    0x3d, 0x03, 0x01, 0x07,
];
/// The same for a P-384 key.
const P384_SPKI: &[u8] = &[
    0x30, 0x76, 0x30, 0x10, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x05, 0x2b, 0x81, 0x04, 0x00,
    0x22,
];

/// The TLS scheme a key signs in, by its SubjectPublicKeyInfo.
pub fn scheme_of(spki: &[u8]) -> Option<SignatureScheme> {
    if spki.starts_with(P384_SPKI) {
        Some(SignatureScheme::ECDSA_NISTP384_SHA384)
    } else if spki.starts_with(P256_SPKI) {
        Some(SignatureScheme::ECDSA_NISTP256_SHA256)
    } else {
        None
    }
}

/// A slot's key, signing through the custodian.
#[derive(Debug, Clone)]
pub struct SlotKey {
    client: Client,
    slot: String,
    scheme: SignatureScheme,
}

impl SigningKey for SlotKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        offered
            .contains(&self.scheme)
            .then(|| Box::new(self.clone()) as Box<dyn Signer>)
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::ECDSA
    }
}

impl Signer for SlotKey {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rustls::Error> {
        if !crate::tls::is_certificate_verify(message) {
            return Err(rustls::Error::General(
                "a slot's key signs only a TLS 1.3 CertificateVerify input".into(),
            ));
        }
        match self.client.ask(&Request::Sign {
            slot: self.slot.clone(),
            message: message.to_vec(),
        }) {
            Ok(Reply::Signature(signature)) => Ok(signature),
            Ok(Reply::Refused(reason, detail)) => Err(rustls::Error::General(format!(
                "the custodian refused ({reason:?}): {detail}"
            ))),
            Ok(other) => Err(rustls::Error::General(format!("the custodian answered {other:?}"))),
            Err(why) => Err(rustls::Error::General(why)),
        }
    }

    fn scheme(&self) -> SignatureScheme {
        self.scheme
    }
}

/// The slot's certificate and key, as the custodian holds them now.
pub fn certified_key(client: &Client, slot: &str) -> Result<CertifiedKey, String> {
    let chain = match client.ask(&Request::Certificate(slot.to_string()))? {
        Reply::Certificate(pem) => CertificateDer::pem_slice_iter(pem.as_bytes())
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("the slot's certificate does not read: {e}"))?,
        Reply::Refused(reason, detail) => return Err(format!("the custodian refused ({reason:?}): {detail}")),
        other => return Err(format!("the custodian answered {other:?}")),
    };
    if chain.is_empty() {
        return Err("the slot holds no certificate".to_string());
    }
    let scheme = match client.ask(&Request::PublicKey(slot.to_string()))? {
        Reply::PublicKey(spki) => scheme_of(&spki).ok_or("the slot's key is of no kind this signs TLS with")?,
        Reply::Refused(reason, detail) => return Err(format!("the custodian refused ({reason:?}): {detail}")),
        other => return Err(format!("the custodian answered {other:?}")),
    };
    Ok(CertifiedKey::new(
        chain,
        Arc::new(SlotKey {
            client: client.clone(),
            slot: slot.to_string(),
            scheme,
        }),
    ))
}

/// A client certificate asked of the custodian at each handshake.
#[derive(Debug)]
pub struct ClientCertificate {
    client: Client,
    slot: String,
}

impl ClientCertificate {
    pub fn new(client: Client, slot: impl Into<String>) -> Self {
        Self {
            client,
            slot: slot.into(),
        }
    }
}

impl ResolvesClientCert for ClientCertificate {
    fn resolve(&self, _: &[&[u8]], _: &[SignatureScheme]) -> Option<Arc<CertifiedKey>> {
        match certified_key(&self.client, &self.slot) {
            Ok(key) => Some(Arc::new(key)),
            Err(why) => {
                eprintln!("custodian: no client certificate from `{}`: {why}", self.slot);
                None
            }
        }
    }

    fn has_certs(&self) -> bool {
        true
    }
}

/// The slot a key reference names, if it is one: `custodian:<slot>`, as a kubeconfig's client key or a key file holds
/// it in place of a key.
pub fn slot_of(reference: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(reference).ok()?.trim();
    let slot = text.strip_prefix("custodian:")?;
    let plain = !slot.is_empty()
        && slot
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    plain.then(|| slot.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_reference_names_its_slot_and_a_key_does_not() {
        assert_eq!(
            slot_of(b"custodian:kube-nftpolicy\n").as_deref(),
            Some("kube-nftpolicy")
        );
        for not in [
            &b"custodian:"[..],
            b"custodian:Kube",
            b"-----BEGIN EC PRIVATE KEY-----",
            b"\xff",
        ] {
            assert_eq!(slot_of(not), None);
        }
    }
}
