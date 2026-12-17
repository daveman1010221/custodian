//! What is asked of the custodian, and what it answers: the protocol's messages as Rust has them, apart from the rules
//! that answer them, so that a client needs none of the custodian's own.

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
        matches!(self, Self::Anchors(_) | Self::MakeRequest { .. } | Self::Install { .. })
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
