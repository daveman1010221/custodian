//! A slot's key: ECDSA on P-256 or P-384, made by ring from the system's random source, held on the heap and wiped when
//! it goes. Nothing here writes a key anywhere or hands its secret out.

use std::mem::MaybeUninit;

use ring::rand::SystemRandom;
use ring::signature::{
    ECDSA_P256_SHA256_ASN1_SIGNING, ECDSA_P384_SHA384_ASN1_SIGNING, EcdsaKeyPair,
    EcdsaSigningAlgorithm, KeyPair as _,
};
use serde::Deserialize;
use zeroize::Zeroize as _;

/// What a slot's key is made in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Algorithm {
    /// ECDSA on P-256, signing with SHA-256.
    P256,
    /// ECDSA on P-384, signing with SHA-384.
    P384,
}

impl Algorithm {
    fn signing(self) -> &'static EcdsaSigningAlgorithm {
        match self {
            Self::P256 => &ECDSA_P256_SHA256_ASN1_SIGNING,
            Self::P384 => &ECDSA_P384_SHA384_ASN1_SIGNING,
        }
    }

    fn rcgen(self) -> &'static rcgen::SignatureAlgorithm {
        match self {
            Self::P256 => &rcgen::PKCS_ECDSA_P256_SHA256,
            Self::P384 => &rcgen::PKCS_ECDSA_P384_SHA384,
        }
    }
}

/// A key, made here and never anywhere else.
pub struct Key {
    algorithm: Algorithm,
    /// ring keeps the scalar (and the nonce key made from it) in plain arrays and never wipes them, so the pair is kept
    /// where it can be: on the heap, so it is not moved again, and in a `MaybeUninit`, so `Drop` may zero it. Initialised
    /// by `generate` until `Drop`.
    pair: Box<MaybeUninit<EcdsaKeyPair>>,
    random: SystemRandom,
    /// The public point, uncompressed: what a request carries.
    public_point: Vec<u8>,
}

impl std::fmt::Debug for Key {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Key")
            .field("algorithm", &self.algorithm)
            .field("key", &"<withheld>")
            .finish()
    }
}

impl Drop for Key {
    fn drop(&mut self) {
        self.pair.zeroize();
    }
}

impl Key {
    pub fn generate(algorithm: Algorithm) -> Result<Self, String> {
        let random = SystemRandom::new();
        // The PKCS#8 is the secret too, and ring does not wipe it either.
        let mut document = MaybeUninit::new(
            EcdsaKeyPair::generate_pkcs8(algorithm.signing(), &random)
                .map_err(|_| "cannot make a key".to_string())?,
        );
        // SAFETY: initialised on the line above; read only before it is wiped below.
        let pkcs8 = unsafe { document.assume_init_ref() }.as_ref();
        let pair = EcdsaKeyPair::from_pkcs8(algorithm.signing(), pkcs8, &random)
            .map(|pair| Box::new(MaybeUninit::new(pair)));
        document.zeroize();
        let pair = pair.map_err(|e| format!("cannot read the key made: {e}"))?;
        // SAFETY: initialised on the line above.
        let public_point = unsafe { pair.assume_init_ref() }
            .public_key()
            .as_ref()
            .to_vec();
        Ok(Self {
            algorithm,
            pair,
            random,
            public_point,
        })
    }

    fn pair(&self) -> &EcdsaKeyPair {
        // SAFETY: initialised in `generate`, wiped only by `Drop`.
        unsafe { self.pair.assume_init_ref() }
    }

    pub fn algorithm(&self) -> Algorithm {
        self.algorithm
    }

    /// The SubjectPublicKeyInfo, DER: what a certificate for this key carries.
    pub fn spki_der(&self) -> Vec<u8> {
        rcgen::PublicKeyData::subject_public_key_info(self)
    }

    /// A signature over `message`, whole (SHA-256 on P-256, SHA-384 on P-384), DER-encoded as TLS and X.509 carry it.
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, String> {
        self.pair()
            .sign(&self.random, message)
            .map(|signature| signature.as_ref().to_vec())
            .map_err(|_| "the system's random source failed".to_string())
    }

    /// A certificate request for this key, PEM, naming `common_name` of `organizations` (one at most: rcgen holds one
    /// value of each kind in a subject, so a second would replace the first unsaid), with these names and addresses.
    pub fn request(
        &self,
        common_name: &str,
        organizations: &[String],
        dns_names: &[String],
        addresses: &[std::net::IpAddr],
    ) -> Result<String, String> {
        if organizations.len() > 1 {
            return Err("a request names one organization at most".to_string());
        }
        let mut params =
            rcgen::CertificateParams::new(Vec::<String>::new()).map_err(|e| e.to_string())?;
        let mut subject = rcgen::DistinguishedName::new();
        subject.push(rcgen::DnType::CommonName, common_name);
        for organization in organizations {
            subject.push(rcgen::DnType::OrganizationName, organization.as_str());
        }
        params.distinguished_name = subject;
        params.subject_alt_names = dns_names
            .iter()
            .map(|name| {
                rcgen::string::Ia5String::try_from(name.as_str())
                    .map(rcgen::SanType::DnsName)
                    .map_err(|e| e.to_string())
            })
            .chain(
                addresses
                    .iter()
                    .map(|ip| Ok(rcgen::SanType::IpAddress(*ip))),
            )
            .collect::<Result<Vec<_>, _>>()?;
        params
            .serialize_request(self)
            .and_then(|request| request.pem())
            .map_err(|e| e.to_string())
    }
}

impl rcgen::PublicKeyData for Key {
    fn der_bytes(&self) -> &[u8] {
        &self.public_point
    }

    fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
        self.algorithm.rcgen()
    }
}

impl rcgen::SigningKey for Key {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
        Key::sign(self, message).map_err(|_| rcgen::Error::RingUnspecified)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::PublicKeyData as _;
    use ring::signature::{ECDSA_P256_SHA256_ASN1, ECDSA_P384_SHA384_ASN1, UnparsedPublicKey};

    #[test]
    fn each_algorithm_signs_with_the_key_its_request_names() {
        for (algorithm, verifying) in [
            (Algorithm::P256, &ECDSA_P256_SHA256_ASN1),
            (Algorithm::P384, &ECDSA_P384_SHA384_ASN1),
        ] {
            let key = Key::generate(algorithm).unwrap();
            let request = key
                .request(
                    "system:node:w-1",
                    &["system:nodes".into()],
                    &["w-1".into()],
                    &[],
                )
                .unwrap();
            let parsed = rcgen::CertificateSigningRequestParams::from_pem(&request).unwrap();
            assert_eq!(parsed.public_key.der_bytes(), key.public_point.as_slice());
            let signature = key.sign(b"a message").unwrap();
            assert!(
                UnparsedPublicKey::new(verifying, &key.public_point)
                    .verify(b"a message", &signature)
                    .is_ok()
            );
        }
    }

    #[test]
    fn a_request_names_one_organization_at_most() {
        let key = Key::generate(Algorithm::P384).unwrap();
        assert!(
            key.request("x", &["a".into(), "b".into()], &[], &[])
                .is_err()
        );
    }

    #[test]
    fn a_key_never_shows_itself() {
        let key = Key::generate(Algorithm::P256).unwrap();
        assert!(format!("{key:?}").contains("<withheld>"));
    }
}
