//! The custodian's configuration (TOML): its socket, who may pin its authorities, and its slots, each with its
//! algorithm, who may sign with it, who may make its key and install its certificate, and what it may sign.
//!
//! ```toml
//! socket = "/run/custodian/custodian.sock"
//! socket-group = 971
//! installers = [971]
//!
//! [[slot]]
//! name = "kubelet-client"
//! algorithm = "p384"
//! signers = [0]
//! installers = [971]
//! signs = "tls13"
//! ```

use std::collections::BTreeSet;
use std::path::PathBuf;

use serde::Deserialize;

use crate::key::Algorithm;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct Config {
    /// Where the custodian listens.
    pub socket: PathBuf,
    /// The group that reaches the socket beside its owner; with none, its owner alone does.
    #[serde(default)]
    pub socket_group: Option<u32>,
    /// Who may pin the authorities every slot's certificate must chain to, by UID.
    pub installers: Vec<u32>,
    #[serde(rename = "slot")]
    pub slots: Vec<SlotConfig>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct SlotConfig {
    /// The slot's name, as callers ask for it: lower-case letters, digits and `-`.
    pub name: String,
    pub algorithm: Algorithm,
    /// Who may sign with the slot's key and read its certificate, by UID.
    pub signers: Vec<u32>,
    /// Who may make the slot's key and install its certificate, by UID.
    pub installers: Vec<u32>,
    /// What the slot's key signs: only TLS 1.3 handshakes (the default), or anything a signer asks.
    #[serde(default)]
    pub signs: Signs,
}

/// What a slot's key may sign.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Signs {
    /// Only a TLS 1.3 CertificateVerify input, so that nothing it signs can pass as anything but a handshake.
    #[default]
    Tls13,
    /// Whatever a signer asks.
    Anything,
}

impl Config {
    /// The configuration in `text`, checked: at least one slot, each named plainly and once, and each with someone to
    /// make its key and someone to use it.
    pub fn parse(text: &str) -> Result<Self, String> {
        let config: Config = toml::from_str(text).map_err(|e| e.to_string())?;
        if config.slots.is_empty() {
            return Err("no slot is configured".to_string());
        }
        if config.installers.is_empty() {
            return Err("nobody may pin the authorities (`installers`)".to_string());
        }
        let mut names = BTreeSet::new();
        for slot in &config.slots {
            let plain = !slot.name.is_empty()
                && slot
                    .name
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
            if !plain {
                return Err(format!(
                    "the slot name `{}` is not lower-case letters, digits and `-`",
                    slot.name
                ));
            }
            if !names.insert(slot.name.as_str()) {
                return Err(format!("the slot `{}` is configured twice", slot.name));
            }
            if slot.signers.is_empty() || slot.installers.is_empty() {
                return Err(format!(
                    "the slot `{}` needs signers and installers",
                    slot.name
                ));
            }
        }
        Ok(config)
    }

    pub fn slot(&self, name: &str) -> Option<&SlotConfig> {
        self.slots.iter().find(|slot| slot.name == name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NODE: &str = r#"
        socket = "/run/custodian/custodian.sock"
        socket-group = 971
        installers = [971]

        [[slot]]
        name = "kubelet-client"
        algorithm = "p384"
        signers = [0]
        installers = [971]

        [[slot]]
        name = "document-signer"
        algorithm = "p256"
        signers = [1002]
        installers = [971]
        signs = "anything"
    "#;

    #[test]
    fn a_node_configuration_reads() {
        let config = Config::parse(NODE).unwrap();
        assert_eq!(config.socket_group, Some(971));
        let client = config.slot("kubelet-client").unwrap();
        assert_eq!(
            (client.algorithm, client.signs),
            (Algorithm::P384, Signs::Tls13)
        );
        assert_eq!(
            config.slot("document-signer").unwrap().signs,
            Signs::Anything
        );
    }

    #[test]
    fn a_configuration_that_is_not_plain_is_refused() {
        for (wrong, why) in [
            (
                NODE.replace("\"kubelet-client\"", "\"Kubelet\""),
                "a name not plain",
            ),
            (
                NODE.replace("\"document-signer\"", "\"kubelet-client\""),
                "a name twice",
            ),
            (
                NODE.replace("signers = [1002]", "signers = []"),
                "no signer",
            ),
            (
                NODE.replacen("installers = [971]", "installers = []", 1),
                "nobody to pin",
            ),
            (
                NODE.replace("algorithm = \"p256\"", "algorithm = \"rsa\""),
                "an algorithm not made here",
            ),
            (
                NODE.replace("socket-group", "socket-grup"),
                "a key not known",
            ),
        ] {
            assert!(Config::parse(&wrong).is_err(), "{why} was taken");
        }
    }
}
