//! The requests and replies on the wire: Cap'n Proto messages (`schema/custodian.capnp`) in the standard stream
//! framing. A message is read under limits, so a caller cannot make the custodian hold more than [`MAX_WORDS`].

use std::io::{Read, Write};

use capnp::message::{Builder, ReaderOptions};
use capnp::serialize;

use crate::custodian_capnp::{refusal, reply, request};
use crate::custody::{Reason, Reply, Request};

/// The most a message may be, in eight-byte words: 1 MiB, far more than a chain of certificates.
pub const MAX_WORDS: usize = 1 << 17;

fn options() -> ReaderOptions {
    let mut options = ReaderOptions::new();
    options
        .traversal_limit_in_words(Some(MAX_WORDS))
        .nesting_limit(8);
    options
}

fn text(reader: capnp::text::Reader<'_>) -> capnp::Result<String> {
    Ok(reader.to_str()?.to_string())
}

fn texts(reader: capnp::text_list::Reader<'_>) -> capnp::Result<Vec<String>> {
    reader.iter().map(|t| text(t?)).collect()
}

/// Reads one request; `Ok(None)` when the caller has closed the connection between requests.
pub fn read_request(from: &mut impl Read) -> capnp::Result<Option<Request>> {
    let Some(message) = serialize::try_read_message(from, options())? else {
        return Ok(None);
    };
    let root: request::Reader<'_> = message.get_root()?;
    Ok(Some(match root.which()? {
        request::Anchors(pem) => Request::Anchors(text(pem?)?),
        request::MakeRequest(made) => {
            let made = made?;
            Request::MakeRequest {
                slot: text(made.get_slot()?)?,
                common_name: text(made.get_common_name()?)?,
                organizations: texts(made.get_organizations()?)?,
                dns_names: texts(made.get_dns_names()?)?,
                addresses: texts(made.get_addresses()?)?,
            }
        }
        request::Install(install) => {
            let install = install?;
            Request::Install {
                slot: text(install.get_slot()?)?,
                chain: text(install.get_chain()?)?,
            }
        }
        request::Certificate(slot) => Request::Certificate(text(slot?)?),
        request::Sign(sign) => {
            let sign = sign?;
            Request::Sign {
                slot: text(sign.get_slot()?)?,
                message: sign.get_message()?.to_vec(),
            }
        }
        request::PublicKey(slot) => Request::PublicKey(text(slot?)?),
    }))
}

fn set_texts(mut list: capnp::text_list::Builder<'_>, values: &[String]) {
    for (i, value) in values.iter().enumerate() {
        list.set(i as u32, value.as_str());
    }
}

/// Writes one request.
pub fn write_request(to: &mut impl Write, request: &Request) -> capnp::Result<()> {
    let mut message = Builder::new_default();
    let mut root = message.init_root::<request::Builder<'_>>();
    match request {
        Request::Anchors(pem) => root.set_anchors(pem.as_str()),
        Request::MakeRequest {
            slot,
            common_name,
            organizations,
            dns_names,
            addresses,
        } => {
            let mut made = root.init_make_request();
            made.set_slot(slot.as_str());
            made.set_common_name(common_name.as_str());
            set_texts(
                made.reborrow()
                    .init_organizations(organizations.len() as u32),
                organizations,
            );
            set_texts(
                made.reborrow().init_dns_names(dns_names.len() as u32),
                dns_names,
            );
            set_texts(
                made.reborrow().init_addresses(addresses.len() as u32),
                addresses,
            );
        }
        Request::Install { slot, chain } => {
            let mut install = root.init_install();
            install.set_slot(slot.as_str());
            install.set_chain(chain.as_str());
        }
        Request::Certificate(slot) => root.set_certificate(slot.as_str()),
        Request::Sign { slot, message } => {
            let mut sign = root.init_sign();
            sign.set_slot(slot.as_str());
            sign.set_message(message);
        }
        Request::PublicKey(slot) => root.set_public_key(slot.as_str()),
    }
    serialize::write_message(to, &message)
}

const REASONS: [(Reason, refusal::Reason); 9] = [
    (Reason::NotPermitted, refusal::Reason::NotPermitted),
    (Reason::NoSuchSlot, refusal::Reason::NoSuchSlot),
    (Reason::NoKey, refusal::Reason::NoKey),
    (Reason::NoCertificate, refusal::Reason::NoCertificate),
    (Reason::BadCertificate, refusal::Reason::BadCertificate),
    (Reason::BadRequest, refusal::Reason::BadRequest),
    (Reason::NotTls13, refusal::Reason::NotTls13),
    (Reason::NoAnchors, refusal::Reason::NoAnchors),
    (Reason::AnchorsPinned, refusal::Reason::AnchorsPinned),
];

/// Writes one reply.
pub fn write_reply(to: &mut impl Write, reply: &Reply) -> capnp::Result<()> {
    let mut message = Builder::new_default();
    let mut root = message.init_root::<reply::Builder<'_>>();
    match reply {
        Reply::Done => root.set_done(()),
        Reply::Request(pem) => root.set_request(pem.as_str()),
        Reply::Certificate(pem) => root.set_certificate(pem.as_str()),
        Reply::Signature(signature) => root.set_signature(signature),
        Reply::PublicKey(spki) => root.set_public_key(spki),
        Reply::Refused(reason, detail) => {
            let mut refused = root.init_refused();
            let wire = REASONS
                .iter()
                .find(|(r, _)| r == reason)
                .map(|(_, w)| *w)
                .unwrap_or(refusal::Reason::BadRequest);
            refused.set_reason(wire);
            refused.set_detail(detail.as_str());
        }
    }
    serialize::write_message(to, &message)
}

/// Reads one reply.
pub fn read_reply(from: &mut impl Read) -> capnp::Result<Reply> {
    let message = serialize::read_message(from, options())?;
    let root: reply::Reader<'_> = message.get_root()?;
    Ok(match root.which()? {
        reply::Done(()) => Reply::Done,
        reply::Request(pem) => Reply::Request(text(pem?)?),
        reply::Certificate(pem) => Reply::Certificate(text(pem?)?),
        reply::Signature(signature) => Reply::Signature(signature?.to_vec()),
        reply::PublicKey(spki) => Reply::PublicKey(spki?.to_vec()),
        reply::Refused(refused) => {
            let refused = refused?;
            let wire = refused.get_reason()?;
            let reason = REASONS
                .iter()
                .find(|(_, w)| *w == wire)
                .map(|(r, _)| *r)
                .unwrap_or(Reason::BadRequest);
            Reply::Refused(reason, text(refused.get_detail()?)?)
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn a_string() -> impl Strategy<Value = String> {
        "[ -~]{0,40}"
    }

    fn a_request() -> impl Strategy<Value = Request> {
        prop_oneof![
            a_string().prop_map(Request::Anchors),
            (
                a_string(),
                a_string(),
                proptest::collection::vec(a_string(), 0..2),
                proptest::collection::vec(a_string(), 0..3),
                proptest::collection::vec(a_string(), 0..3)
            )
                .prop_map(
                    |(slot, common_name, organizations, dns_names, addresses)| {
                        Request::MakeRequest {
                            slot,
                            common_name,
                            organizations,
                            dns_names,
                            addresses,
                        }
                    }
                ),
            (a_string(), a_string()).prop_map(|(slot, chain)| Request::Install { slot, chain }),
            a_string().prop_map(Request::Certificate),
            (a_string(), proptest::collection::vec(any::<u8>(), 0..200))
                .prop_map(|(slot, message)| Request::Sign { slot, message }),
            a_string().prop_map(Request::PublicKey),
        ]
    }

    fn a_reply() -> impl Strategy<Value = Reply> {
        let reason = proptest::sample::select(REASONS.iter().map(|(r, _)| *r).collect::<Vec<_>>());
        prop_oneof![
            Just(Reply::Done),
            a_string().prop_map(Reply::Request),
            a_string().prop_map(Reply::Certificate),
            proptest::collection::vec(any::<u8>(), 0..120).prop_map(Reply::Signature),
            proptest::collection::vec(any::<u8>(), 0..120).prop_map(Reply::PublicKey),
            (reason, a_string()).prop_map(|(reason, detail)| Reply::Refused(reason, detail)),
        ]
    }

    proptest! {
        #[test]
        fn a_request_reads_back_as_written(request in a_request()) {
            let mut bytes = Vec::new();
            write_request(&mut bytes, &request).unwrap();
            prop_assert_eq!(read_request(&mut bytes.as_slice()).unwrap(), Some(request));
        }

        #[test]
        fn a_reply_reads_back_as_written(reply in a_reply()) {
            let mut bytes = Vec::new();
            write_reply(&mut bytes, &reply).unwrap();
            prop_assert_eq!(read_reply(&mut bytes.as_slice()).unwrap(), reply);
        }

        /// Whatever bytes arrive, reading them says what is wrong rather than panicking.
        #[test]
        fn any_bytes_are_read_or_refused(bytes in proptest::collection::vec(any::<u8>(), 0..256)) {
            let _ = read_request(&mut bytes.as_slice());
            let _ = read_reply(&mut bytes.as_slice());
        }
    }

    #[test]
    fn a_message_larger_than_the_limit_is_refused_before_it_is_held() {
        // A segment table that claims one segment of twice the limit, and nothing behind it.
        let mut bytes = vec![0u8; 8];
        bytes[4..8].copy_from_slice(&((MAX_WORDS as u32) * 2).to_le_bytes());
        assert!(read_request(&mut bytes.as_slice()).is_err());
    }

    #[test]
    fn a_closed_connection_between_requests_is_no_request() {
        assert_eq!(read_request(&mut [].as_slice()).unwrap(), None);
    }
}
