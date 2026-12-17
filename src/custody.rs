//! The slots and the rules that answer what is asked of them; no I/O. Who asks is a UID the caller of [`Custody`] has
//! from the kernel. The rules:
//!
//! - the authorities are pinned once, by an installer of the custodian, before any certificate is installed;
//! - a slot's key and its request are made by an installer of the slot, which replaces whatever the slot held;
//! - a certificate is installed only for the slot's own key, the subject its request named exactly, valid now, not a CA,
//!   and signed by a pinned authority;
//! - a signer of the slot signs with its key, and a slot limited to handshakes signs only a TLS 1.3 CertificateVerify
//!   input. The custodian judges who may use a key, and what kind of thing it signs; what a handshake is for is its
//!   caller's.

use std::collections::BTreeMap;
use std::net::IpAddr;

use x509_parser::prelude::*;

use crate::config::{Config, Signs};
use crate::key::Key;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Request {
    Anchors(String),
    MakeRequest {
        slot: String,
        common_name: String,
        organizations: Vec<String>,
        dns_names: Vec<String>,
        addresses: Vec<String>,
    },
    Install {
        slot: String,
        chain: String,
    },
    Certificate(String),
    Sign {
        slot: String,
        message: Vec<u8>,
    },
    PublicKey(String),
}

impl Request {
    /// Whether answering it changes the custody (and so must not run beside another that does).
    pub fn changes(&self) -> bool {
        matches!(
            self,
            Self::Anchors(_) | Self::MakeRequest { .. } | Self::Install { .. }
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reply {
    Done,
    Request(String),
    Certificate(String),
    Signature(Vec<u8>),
    PublicKey(Vec<u8>),
    Refused(Reason, String),
}

/// Why a request was refused (the schema's `Refusal.Reason`, in its order).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    NotPermitted,
    NoSuchSlot,
    NoKey,
    NoCertificate,
    BadCertificate,
    BadRequest,
    NotTls13,
    NoAnchors,
    AnchorsPinned,
}

fn refused(reason: Reason, detail: impl Into<String>) -> Reply {
    Reply::Refused(reason, detail.into())
}

/// What a slot holds once its key is made.
struct Held {
    key: Key,
    /// The subject its request named: its common name, and its organizations.
    common_name: String,
    organizations: Vec<String>,
    /// The installed chain, PEM, the leaf first.
    chain: Option<String>,
}

pub struct Custody {
    config: Config,
    /// The pinned authorities, DER.
    anchors: Vec<Vec<u8>>,
    held: BTreeMap<String, Held>,
}

impl Custody {
    /// A custody of `config`'s slots: no authority pinned, no key made.
    pub fn new(config: Config) -> Self {
        Self {
            config,
            anchors: Vec::new(),
            held: BTreeMap::new(),
        }
    }

    pub fn config(&self) -> &Config {
        &self.config
    }

    /// The reply to `request` from `uid`, at `now` (Unix seconds).
    pub fn handle(&mut self, uid: u32, request: Request, now: i64) -> Reply {
        match request {
            Request::Anchors(pem) => self.pin(uid, &pem),
            Request::MakeRequest {
                slot,
                common_name,
                organizations,
                dns_names,
                addresses,
            } => self.make_request(
                uid,
                &slot,
                common_name,
                organizations,
                &dns_names,
                &addresses,
            ),
            Request::Install { slot, chain } => self.install(uid, &slot, chain, now),
            read => self.read(uid, read),
        }
    }

    /// The reply to a request that changes nothing (a certificate, a signature, a public key), which may run beside
    /// others; one that would change the custody is refused here.
    pub fn read(&self, uid: u32, request: Request) -> Reply {
        match request {
            Request::Certificate(slot) => match self.may_read(uid, &slot) {
                Err(reply) => reply,
                Ok(held) => match &held.chain {
                    Some(chain) => Reply::Certificate(chain.clone()),
                    None => refused(
                        Reason::NoCertificate,
                        format!("`{slot}` has no certificate yet"),
                    ),
                },
            },
            Request::PublicKey(slot) => match self.may_read(uid, &slot) {
                Err(reply) => reply,
                Ok(held) => Reply::PublicKey(held.key.spki_der()),
            },
            Request::Sign { slot, message } => self.sign(uid, &slot, &message),
            _ => refused(Reason::BadRequest, "that request changes the custody"),
        }
    }

    fn pin(&mut self, uid: u32, pem: &str) -> Reply {
        if !self.config.installers.contains(&uid) {
            return refused(
                Reason::NotPermitted,
                "only an installer pins the authorities",
            );
        }
        if !self.anchors.is_empty() {
            return refused(Reason::AnchorsPinned, "the authorities are pinned already");
        }
        let anchors = match certificates_of(pem) {
            Ok(anchors) if !anchors.is_empty() => anchors,
            Ok(_) => return refused(Reason::BadRequest, "no certificate in the authorities"),
            Err(why) => return refused(Reason::BadRequest, why),
        };
        for der in &anchors {
            match X509Certificate::from_der(der) {
                Ok((_, ca)) if matches!(ca.basic_constraints(), Ok(Some(bc)) if bc.value.ca) => {}
                Ok(_) => return refused(Reason::BadRequest, "an authority that is not a CA"),
                Err(e) => {
                    return refused(
                        Reason::BadRequest,
                        format!("an authority does not parse: {e}"),
                    );
                }
            }
        }
        self.anchors = anchors;
        Reply::Done
    }

    fn make_request(
        &mut self,
        uid: u32,
        slot: &str,
        common_name: String,
        organizations: Vec<String>,
        dns_names: &[String],
        addresses: &[String],
    ) -> Reply {
        let Some(config) = self.config.slot(slot) else {
            return refused(Reason::NoSuchSlot, format!("no slot `{slot}`"));
        };
        if !config.installers.contains(&uid) {
            return refused(
                Reason::NotPermitted,
                format!("only an installer of `{slot}` makes its key"),
            );
        }
        let addresses = match addresses
            .iter()
            .map(|a| {
                a.parse::<IpAddr>()
                    .map_err(|_| format!("`{a}` is no address"))
            })
            .collect::<Result<Vec<_>, _>>()
        {
            Ok(addresses) => addresses,
            Err(why) => return refused(Reason::BadRequest, why),
        };
        let key = match Key::generate(config.algorithm) {
            Ok(key) => key,
            Err(why) => return refused(Reason::BadRequest, why),
        };
        let request = match key.request(&common_name, &organizations, dns_names, &addresses) {
            Ok(request) => request,
            Err(why) => return refused(Reason::BadRequest, why),
        };
        // A new key: whatever the slot held goes, its certificate with it.
        self.held.insert(
            slot.to_string(),
            Held {
                key,
                common_name,
                organizations,
                chain: None,
            },
        );
        Reply::Request(request)
    }

    fn install(&mut self, uid: u32, slot: &str, chain: String, now: i64) -> Reply {
        let Some(config) = self.config.slot(slot) else {
            return refused(Reason::NoSuchSlot, format!("no slot `{slot}`"));
        };
        if !config.installers.contains(&uid) {
            return refused(
                Reason::NotPermitted,
                format!("only an installer of `{slot}` installs its certificate"),
            );
        }
        if self.anchors.is_empty() {
            return refused(Reason::NoAnchors, "no authority is pinned yet");
        }
        let Some(held) = self.held.get_mut(slot) else {
            return refused(Reason::NoKey, format!("`{slot}` has no key yet"));
        };
        let leaf = match certificates_of(&chain) {
            Ok(certificates) => match certificates.into_iter().next() {
                Some(leaf) => leaf,
                None => return refused(Reason::BadCertificate, "no certificate"),
            },
            Err(why) => return refused(Reason::BadCertificate, why),
        };
        if let Err(why) = judge(
            &leaf,
            &held.key.spki_der(),
            &held.common_name,
            &held.organizations,
            &self.anchors,
            now,
        ) {
            return refused(Reason::BadCertificate, why);
        }
        held.chain = Some(chain);
        Reply::Done
    }

    fn may_read(&self, uid: u32, slot: &str) -> Result<&Held, Reply> {
        let Some(config) = self.config.slot(slot) else {
            return Err(refused(Reason::NoSuchSlot, format!("no slot `{slot}`")));
        };
        if !config.signers.contains(&uid) && !config.installers.contains(&uid) {
            return Err(refused(
                Reason::NotPermitted,
                format!("not a signer or installer of `{slot}`"),
            ));
        }
        self.held
            .get(slot)
            .ok_or_else(|| refused(Reason::NoKey, format!("`{slot}` has no key yet")))
    }

    fn sign(&self, uid: u32, slot: &str, message: &[u8]) -> Reply {
        let Some(config) = self.config.slot(slot) else {
            return refused(Reason::NoSuchSlot, format!("no slot `{slot}`"));
        };
        if !config.signers.contains(&uid) {
            return refused(Reason::NotPermitted, format!("not a signer of `{slot}`"));
        }
        if config.signs == Signs::Tls13 && !crate::tls::is_certificate_verify(message) {
            return refused(
                Reason::NotTls13,
                format!("`{slot}` signs only TLS 1.3 handshakes"),
            );
        }
        let Some(held) = self.held.get(slot) else {
            return refused(Reason::NoKey, format!("`{slot}` has no key yet"));
        };
        // A key signs only once its certificate is installed: until then nothing could check what it signs.
        if held.chain.is_none() {
            return refused(
                Reason::NoCertificate,
                format!("`{slot}` has no certificate yet"),
            );
        }
        match held.key.sign(message) {
            Ok(signature) => Reply::Signature(signature),
            Err(why) => refused(Reason::BadRequest, why),
        }
    }
}

/// The certificates in `pem`, DER, in order; an error if a block is not one.
fn certificates_of(pem: &str) -> Result<Vec<Vec<u8>>, String> {
    let mut out = Vec::new();
    for block in Pem::iter_from_buffer(pem.as_bytes()) {
        let block = block.map_err(|e| format!("the PEM does not read: {e}"))?;
        if block.label != "CERTIFICATE" {
            return Err(format!("a `{}` where a certificate was due", block.label));
        }
        out.push(block.contents);
    }
    Ok(out)
}

/// Whether `leaf` (DER) may be installed for a key whose SubjectPublicKeyInfo is `spki`, requested as `common_name` of
/// `organizations`: for that key, named exactly so, valid at `now`, not a CA, signed by one of `anchors`.
fn judge(
    leaf: &[u8],
    spki: &[u8],
    common_name: &str,
    organizations: &[String],
    anchors: &[Vec<u8>],
    now: i64,
) -> Result<(), String> {
    let (_, leaf) = X509Certificate::from_der(leaf).map_err(|e| format!("does not parse: {e}"))?;
    if leaf.public_key().raw != spki {
        return Err("it is not for this slot's key".to_string());
    }
    let subject = leaf.subject();
    let commons: Vec<&str> = subject
        .iter_common_name()
        .filter_map(|c| c.as_str().ok())
        .collect();
    let mut groups: Vec<&str> = subject
        .iter_organization()
        .filter_map(|o| o.as_str().ok())
        .collect();
    let mut wanted: Vec<&str> = organizations.iter().map(String::as_str).collect();
    groups.sort_unstable();
    wanted.sort_unstable();
    if commons != [common_name] || groups != wanted {
        return Err(format!(
            "its subject is not `{common_name}` of {organizations:?}"
        ));
    }
    let at = ASN1Time::from_timestamp(now).map_err(|e| e.to_string())?;
    if !leaf.validity().is_valid_at(at) {
        return Err("it is not valid now".to_string());
    }
    if matches!(leaf.basic_constraints(), Ok(Some(bc)) if bc.value.ca) {
        return Err("it is a CA certificate".to_string());
    }
    let signed = anchors.iter().any(|anchor| {
        X509Certificate::from_der(anchor).is_ok_and(|(_, ca)| {
            leaf.issuer() == ca.subject() && leaf.verify_signature(Some(ca.public_key())).is_ok()
        })
    });
    if !signed {
        return Err("it was not signed by a pinned authority".to_string());
    }
    Ok(())
}
