//! The requests and replies on the wire: protobuf messages (`proto/custodian.proto`), each preceded by its length as a
//! varint, the standard length-delimited form. A length is read before anything is held, and one over [`MAX_BYTES`] is
//! refused, so a caller cannot make the custodian hold more than that for a message.

use std::io::{Read, Write};

use prost::Message as _;

use crate::custody::{Reason, Reply, Request};
use crate::wire;

/// The most a message may be: 1 MiB, far more than a chain of certificates.
pub const MAX_BYTES: usize = 1 << 20;

/// Why a message was not read.
#[derive(Debug)]
pub enum Error {
    Io(std::io::Error),
    /// Its length is over [`MAX_BYTES`], or not a varint.
    Length(String),
    /// Its bytes are not the message, or not one this side knows.
    Malformed(String),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "{e}"),
            Self::Length(why) | Self::Malformed(why) => f.write_str(why),
        }
    }
}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

/// The next message's bytes; `None` when the connection ends before its first byte.
fn read_delimited(from: &mut impl Read) -> Result<Option<Vec<u8>>, Error> {
    let mut length: u64 = 0;
    for i in 0..10 {
        let mut byte = [0u8];
        match from.read(&mut byte)? {
            0 if i == 0 => return Ok(None),
            0 => return Err(Error::Io(std::io::ErrorKind::UnexpectedEof.into())),
            _ => {}
        }
        length |= u64::from(byte[0] & 0x7f) << (7 * i);
        if byte[0] & 0x80 == 0 {
            let length = usize::try_from(length).unwrap_or(usize::MAX);
            if length > MAX_BYTES {
                return Err(Error::Length(format!(
                    "a message of {length} bytes, more than {MAX_BYTES}"
                )));
            }
            let mut message = vec![0u8; length];
            from.read_exact(&mut message)?;
            return Ok(Some(message));
        }
    }
    Err(Error::Length("a length that is no varint".to_string()))
}

fn write_delimited(to: &mut impl Write, message: &impl prost::Message) -> Result<(), Error> {
    to.write_all(&message.encode_length_delimited_to_vec())?;
    Ok(())
}

fn malformed(what: &str) -> Error {
    Error::Malformed(format!("{what} names nothing this custodian knows"))
}

/// Reads one request; `Ok(None)` when the caller has closed the connection between requests.
pub fn read_request(from: &mut impl Read) -> Result<Option<Request>, Error> {
    let Some(bytes) = read_delimited(from)? else {
        return Ok(None);
    };
    let message = wire::Request::decode(bytes.as_slice()).map_err(|e| Error::Malformed(e.to_string()))?;
    use wire::request::Request as R;
    Ok(Some(match message.request.ok_or_else(|| malformed("the request"))? {
        R::Anchors(pem) => Request::Anchors(pem),
        R::MakeRequest(made) => Request::MakeRequest {
            slot: made.slot,
            common_name: made.common_name,
            organizations: made.organizations,
            dns_names: made.dns_names,
            addresses: made.addresses,
        },
        R::Install(install) => Request::Install {
            slot: install.slot,
            chain: install.chain,
        },
        R::Certificate(slot) => Request::Certificate(slot),
        R::Sign(sign) => Request::Sign {
            slot: sign.slot,
            message: sign.message,
        },
        R::PublicKey(slot) => Request::PublicKey(slot),
    }))
}

/// Writes one request.
pub fn write_request(to: &mut impl Write, request: &Request) -> Result<(), Error> {
    use wire::request::Request as R;
    let request = match request.clone() {
        Request::Anchors(pem) => R::Anchors(pem),
        Request::MakeRequest {
            slot,
            common_name,
            organizations,
            dns_names,
            addresses,
        } => R::MakeRequest(wire::MakeRequest {
            slot,
            common_name,
            organizations,
            dns_names,
            addresses,
        }),
        Request::Install { slot, chain } => R::Install(wire::Install { slot, chain }),
        Request::Certificate(slot) => R::Certificate(slot),
        Request::Sign { slot, message } => R::Sign(wire::Sign { slot, message }),
        Request::PublicKey(slot) => R::PublicKey(slot),
    };
    write_delimited(to, &wire::Request { request: Some(request) })
}

const REASONS: [(Reason, wire::refusal::Reason); 9] = [
    (Reason::NotPermitted, wire::refusal::Reason::NotPermitted),
    (Reason::NoSuchSlot, wire::refusal::Reason::NoSuchSlot),
    (Reason::NoKey, wire::refusal::Reason::NoKey),
    (Reason::NoCertificate, wire::refusal::Reason::NoCertificate),
    (Reason::BadCertificate, wire::refusal::Reason::BadCertificate),
    (Reason::BadRequest, wire::refusal::Reason::BadRequest),
    (Reason::NotTls13, wire::refusal::Reason::NotTls13),
    (Reason::NoAnchors, wire::refusal::Reason::NoAnchors),
    (Reason::AnchorsPinned, wire::refusal::Reason::AnchorsPinned),
];

/// Writes one reply.
pub fn write_reply(to: &mut impl Write, reply: &Reply) -> Result<(), Error> {
    use wire::reply::Reply as R;
    let reply = match reply.clone() {
        Reply::Done => R::Done(wire::Done {}),
        Reply::Request(pem) => R::Request(pem),
        Reply::Certificate(pem) => R::Certificate(pem),
        Reply::Signature(signature) => R::Signature(signature),
        Reply::PublicKey(spki) => R::PublicKey(spki),
        Reply::Refused(reason, detail) => {
            let wire = REASONS
                .iter()
                .find(|(r, _)| *r == reason)
                .map(|(_, w)| *w)
                .unwrap_or(wire::refusal::Reason::BadRequest);
            R::Refused(wire::Refusal {
                reason: wire as i32,
                detail,
            })
        }
    };
    write_delimited(to, &wire::Reply { reply: Some(reply) })
}

/// Reads one reply.
pub fn read_reply(from: &mut impl Read) -> Result<Reply, Error> {
    let bytes = read_delimited(from)?.ok_or(Error::Io(std::io::ErrorKind::UnexpectedEof.into()))?;
    let message = wire::Reply::decode(bytes.as_slice()).map_err(|e| Error::Malformed(e.to_string()))?;
    use wire::reply::Reply as R;
    Ok(match message.reply.ok_or_else(|| malformed("the reply"))? {
        R::Done(_) => Reply::Done,
        R::Request(pem) => Reply::Request(pem),
        R::Certificate(pem) => Reply::Certificate(pem),
        R::Signature(signature) => Reply::Signature(signature),
        R::PublicKey(spki) => Reply::PublicKey(spki),
        R::Refused(refused) => {
            let reason = REASONS
                .iter()
                .find(|(_, w)| *w as i32 == refused.reason)
                .map(|(r, _)| *r)
                .ok_or_else(|| malformed("the refusal's reason"))?;
            Reply::Refused(reason, refused.detail)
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
                .prop_map(|(slot, common_name, organizations, dns_names, addresses)| {
                    Request::MakeRequest {
                        slot,
                        common_name,
                        organizations,
                        dns_names,
                        addresses,
                    }
                }),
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
        // A length of twice the limit, and nothing behind it.
        let mut bytes = Vec::new();
        prost::encoding::encode_varint((MAX_BYTES * 2) as u64, &mut bytes);
        assert!(matches!(read_request(&mut bytes.as_slice()), Err(Error::Length(_))));
    }

    #[test]
    fn an_empty_request_or_an_unknown_reason_is_malformed() {
        let mut bytes = Vec::new();
        write_delimited(&mut bytes, &wire::Request { request: None }).unwrap();
        assert!(matches!(read_request(&mut bytes.as_slice()), Err(Error::Malformed(_))));
        let mut bytes = Vec::new();
        let refused = wire::Refusal {
            reason: 99,
            detail: String::new(),
        };
        write_delimited(
            &mut bytes,
            &wire::Reply {
                reply: Some(wire::reply::Reply::Refused(refused)),
            },
        )
        .unwrap();
        assert!(matches!(read_reply(&mut bytes.as_slice()), Err(Error::Malformed(_))));
    }

    #[test]
    fn a_closed_connection_between_requests_is_no_request() {
        assert_eq!(read_request(&mut [].as_slice()).unwrap(), None);
    }
}
