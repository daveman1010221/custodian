//! What a TLS 1.3 handshake signs (RFC 8446, 4.4.3): a slot limited to handshakes signs only this.

pub const CLIENT_CONTEXT: &[u8] = b"TLS 1.3, client CertificateVerify";
pub const SERVER_CONTEXT: &[u8] = b"TLS 1.3, server CertificateVerify";
/// The transcript hashes TLS 1.3's suites make: SHA-256 and SHA-384.
const HASH_LENGTHS: [usize; 2] = [32, 48];

/// Whether `message` is a CertificateVerify input: 64 spaces, a client's or server's context, a zero byte, and a
/// transcript hash.
pub fn is_certificate_verify(message: &[u8]) -> bool {
    let spaces = 64;
    if message.len() < spaces || !message[..spaces].iter().all(|b| *b == b' ') {
        return false;
    }
    let rest = &message[spaces..];
    [CLIENT_CONTEXT, SERVER_CONTEXT].iter().any(|context| {
        rest.len() > context.len()
            && rest.starts_with(context)
            && rest[context.len()] == 0
            && HASH_LENGTHS.contains(&(rest.len() - context.len() - 1))
    })
}

/// The CertificateVerify input over `transcript_hash` in `context`.
pub fn certificate_verify_input(context: &[u8], transcript_hash: &[u8]) -> Vec<u8> {
    let mut message = vec![b' '; 64];
    message.extend_from_slice(context);
    message.push(0);
    message.extend_from_slice(transcript_hash);
    message
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn a_handshake_of_either_side_and_hash_is_one() {
        for context in [CLIENT_CONTEXT, SERVER_CONTEXT] {
            for length in HASH_LENGTHS {
                assert!(is_certificate_verify(&certificate_verify_input(
                    context,
                    &vec![7; length]
                )));
            }
        }
    }

    proptest! {
        /// Nothing but a CertificateVerify input passes: any change to one's spaces, context, separator or hash length
        /// fails it.
        #[test]
        fn anything_else_is_not(at in 0usize..160, flip in 1u8..) {
            let mut message = certificate_verify_input(CLIENT_CONTEXT, &[9; 48]);
            let at = at % message.len();
            message[at] ^= flip;
            // A flip inside the hash leaves it a CertificateVerify input; anywhere else it is not.
            let in_hash = at > 64 + CLIENT_CONTEXT.len();
            prop_assert_eq!(is_certificate_verify(&message), in_hash);
        }
    }
}
