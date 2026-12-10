//! Networks: ask the node for the members of a `Service.Network` (`ResolveNetwork`).
//!
//! A service declares networks in its `.service`. The node resolves them at the start, unless
//! a `${VAR}` in the `formal` field was not set: then the service finishes the network later
//! with [`crate::gateway::Gateway::resolve_network`], or asks again for the members of a
//! domain.

use celaut_proto::celaut::service::Network;
use celaut_proto::celaut::{Descriptor, Instance, Layer, Policy};

use crate::Error;

/// The value of the domain of a network, built the way nodo does
/// (`src/utils/network_domain.py`: `encode_value`): the lines `key=value` sorted by key, in
/// UTF-8, joined with `\n`, and nothing else (no final newline). The node compares this
/// value byte for byte with the one that the service declared.
///
/// A value that is still `${...}` is refused: the node refuses it too, and the caller must
/// give the real value. So is a key or a value that cannot be one line, an empty key, or a
/// key given twice.
pub fn formal(pairs: &[(&str, &str)]) -> Result<Vec<u8>, Error> {
    let mut sorted: Vec<(&str, &str)> = pairs.to_vec();
    sorted.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    for (i, (key, value)) in sorted.iter().enumerate() {
        if key.is_empty() || key.contains(['=', '\n', '\r']) {
            return Err(Error::Protocol(format!(
                "{key:?} is not a key of a network (it is empty, or has '=' or a line break)"
            )));
        }
        if value.contains(['\n', '\r']) {
            return Err(Error::Protocol(format!(
                "the value of {key} is not on one line"
            )));
        }
        if value.contains("${") {
            return Err(Error::Protocol(format!(
                "the value of {key} is still a ${{...}} variable: give its value"
            )));
        }
        if i > 0 && sorted[i - 1].0 == *key {
            return Err(Error::Protocol(format!("the key {key} is given twice")));
        }
    }
    Ok(sorted
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("\n")
        .into_bytes())
}

/// The kinds of a domain: the files of `contract/descriptors/networks/` of nodo 5c66f185
/// (`network_domain.KINDS`). A node knows a kind only by the bytes of its formal: the tags
/// and the prose never decide.
const ALL_ADDRESSES: &[u8] =
    include_bytes!("../contract/descriptors/networks/all-addresses.descriptor");
const HOST_NAME: &[u8] = include_bytes!("../contract/descriptors/networks/host-name.descriptor");
const CELAUT_INSTANCES: &[u8] =
    include_bytes!("../contract/descriptors/networks/celaut-instances.descriptor");
const PROOF_OF_WORK: &[u8] =
    include_bytes!("../contract/descriptors/networks/proof-of-work.descriptor");
/// The root of the tree of a network or of a slot (nodo `transport_stack.transport_descriptor`).
const TCP: &[u8] = include_bytes!("../contract/descriptors/protocols/address/tcp.descriptor");
/// The tags of the transports of nodo (`transport_stack._layer_rel`): a root, not a protocol
/// above it.
const TRANSPORTS: [&str; 3] = ["tcp", "udp", "tor-onion-v3"];

/// The chains of a `pow:<chain>` tag, the concept that gives the rules of each one
/// (`network_domain._POW_RULES`) and the first block of its main chain
/// (`network_domain._FIRST_BLOCKS`).
const POW_CHAINS: [(&str, &[u8], &str); 2] = [
    (
        "ergo",
        include_bytes!("../contract/descriptors/concepts/ergo-proof-of-work.descriptor"),
        "b0244dfc267baca974a4caee06120321562784303a8a688976ae56170e4d175b",
    ),
    (
        "bitcoin",
        include_bytes!("../contract/descriptors/concepts/bitcoin-proof-of-work.descriptor"),
        "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f",
    ),
];

/// The descriptor of a vendored file with no prose (`network_domain.kind_descriptor`).
fn kind(file: &[u8]) -> Descriptor {
    let message =
        crate::schema::parse(file).expect("a vendored file of the contract is a descriptor file");
    Descriptor {
        prose: String::new(),
        ..message
    }
}

/// Python `str.islower()` for the tags that this library can tell apart: at least one
/// lower case character and no upper case one.
fn is_lower(tag: &str) -> bool {
    tag.chars().any(char::is_lowercase) && !tag.chars().any(char::is_uppercase)
}

/// Sets `key` to `value`; an existing key keeps its value unless `replace`.
fn set(pairs: &mut Vec<(String, String)>, key: &str, value: &str, replace: bool) {
    match pairs.iter_mut().find(|(k, _)| k == key) {
        Some(pair) if replace => pair.1 = value.to_string(),
        Some(_) => {}
        None => pairs.push((key.to_string(), value.to_string())),
    }
}

/// The domain of one tag of `service.json` and its `key=value` pairs, built as nodo does
/// (`src/utils/network_domain.py`: `from_service_json`), so that its formal and its value
/// have the bytes of the domain that the service declared:
///
/// * `*`: all the addresses, with no pairs (`all-addresses`).
/// * `pow:<chain>` (`ergo`, `bitcoin`): a proof-of-work network. `pow.chain`, if given, must
///   be the chain of the tag and is removed; `pow.rules` is the id of the concept of the
///   chain; `pow.first_block`, if not given, is the first block of the main chain, the one
///   of a node whose configuration has no `ledgers.<chain>.GENESIS_BLOCK_ID`
///   (`network_domain.first_block_of`). The node that packed the service writes the block
///   of its configuration: if it was another one, give it as `pow.first_block`.
/// * a lowercase tag with a `.`: a host name, with the key `host` (`port` is optional).
/// * any other tag: a domain of celaut instances, with the key `name` (the tag) if the pairs
///   do not give one.
///
/// The descriptor has the tags and the formal of the file of the kind and no prose
/// (`kind_descriptor`); the value is [`formal`] of the pairs. An empty tag, an unknown chain
/// or pairs for `*` are refused, as nodo refuses them.
pub fn domain(tag: &str, pairs: &[(&str, &str)]) -> Result<Policy, Error> {
    if tag.trim().is_empty() {
        return Err(Error::Protocol(
            "the tag of a network is empty: a tag names a destination".into(),
        ));
    }
    let mut pairs: Vec<(String, String)> = pairs
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    let file = if tag == "*" {
        if !pairs.is_empty() {
            return Err(Error::Protocol(
                "the domain all-addresses (tag *) has an empty value".into(),
            ));
        }
        ALL_ADDRESSES
    } else if let Some(chain) = tag.strip_prefix("pow:") {
        let (_, rules, first_block) = POW_CHAINS
            .iter()
            .find(|(name, _, _)| *name == chain)
            .ok_or_else(|| {
                Error::Protocol(format!("the node knows no rules for the chain {chain:?}"))
            })?;
        if let Some(i) = pairs.iter().position(|(k, _)| k == "pow.chain") {
            let (_, given) = pairs.remove(i);
            if given != chain {
                return Err(Error::Protocol(format!(
                    "pow.chain {given:?} is not the chain of the tag {tag:?}"
                )));
            }
        }
        let rules_id = crate::schema::formal_id(&kind(rules).formal);
        set(&mut pairs, "pow.rules", &rules_id, true);
        set(&mut pairs, "pow.first_block", first_block, false);
        PROOF_OF_WORK
    } else if is_lower(tag) && tag.contains('.') {
        set(&mut pairs, "host", tag, true);
        HOST_NAME
    } else {
        set(&mut pairs, "name", tag, false);
        CELAUT_INSTANCES
    };
    let pairs: Vec<(&str, &str)> = pairs
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    Ok(Policy {
        descriptor: Some(kind(file)),
        value: formal(&pairs)?,
    })
}

/// A `Service.Network` for [`crate::gateway::Gateway::resolve_network`]: the [`domain`] of
/// `tag` and `pairs`, and `protocols`, the tags of the protocols that the peers must speak,
/// bottom to top. As the packer of nodo builds a network of `service.json`, the tree starts
/// at the `tcp` transport (its descriptor, with its formal) and the protocols are one path
/// above it, each with its tags only (`transport_stack.layers_of_stack([transport_descriptor
/// ("tcp"), *stack])`); no protocol gives no tree. The node answers with the members whose
/// slot has that tree (`layer_subset`): a slot on `udp` or on onion is not one. The layers
/// above the root have tags and no formal, as the packer writes them, and nodo ignores a
/// layer with no formal: the tags of `protocols` do not filter the members. A transport
/// tag (`tcp`, `udp`, `tor-onion-v3`) in `protocols` is refused: the root is always `tcp`.
/// The node grants the request only if the formal of its domain is the one of a network that
/// the service declared and every key that the declaration fixed is kept; variables are
/// filled and keys may be added.
pub fn request(tag: &str, pairs: &[(&str, &str)], protocols: &[&str]) -> Result<Network, Error> {
    if let Some(t) = protocols.iter().find(|p| TRANSPORTS.contains(p)) {
        return Err(Error::Protocol(format!(
            "{t:?} is a transport, not a protocol: the tree of a request starts at tcp, as \
             nodo builds it; give the protocols above it"
        )));
    }
    let protocol = if protocols.is_empty() {
        Vec::new()
    } else {
        let above = protocols.iter().rev().fold(Vec::new(), |above, p| {
            vec![Layer {
                protocol: Some(Descriptor {
                    tags: vec![p.to_string()],
                    ..Default::default()
                }),
                above,
            }]
        });
        vec![Layer {
            protocol: Some(kind(TCP)),
            above,
        }]
    };
    Ok(Network {
        domain: Some(domain(tag, pairs)?),
        protocol,
        policies: Vec::new(),
    })
}

/// The tags of each layer of the first path of a tree of layers, from its root up (nodo
/// `src/identity/transport_stack.py`: `layer_paths`, first path).
fn first_path(layers: &[Layer]) -> Vec<Vec<String>> {
    let mut out = Vec::new();
    let mut next = layers.first();
    while let Some(layer) = next {
        out.push(
            layer
                .protocol
                .as_ref()
                .map(|p| p.tags.clone())
                .unwrap_or_default(),
        );
        next = layer.above.first();
    }
    out
}

/// One port of a member and where to reach it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Slot {
    /// The port inside the member. The caller picks the one of the protocol it needs.
    pub internal_port: u32,
    /// The tags of the transport that the member declares for this port (`tcp`, `udp`): the
    /// tags of the roots of `Slot.protocol` (nodo `transport_stack.transport_tags`).
    /// Empty if the member declares none, or no port of its interface matches.
    pub transport: Vec<String>,
    /// The protocols on the transport that the member declares for this port, bottom to
    /// top, each layer with its tags (`[["postgresql"]]`): the layers above the root on the
    /// first path of `Slot.protocol`. The caller reads the protocol here: the number of the
    /// port says nothing, because nobody agrees on it.
    pub protocol_stack: Vec<Vec<String>>,
    /// The addresses, as `ip:port`. Empty if the node cannot give one.
    pub uris: Vec<String>,
}

/// All the ports of `instance` with their addresses and the protocols that the member
/// declares for each one (`api.slot` with the same port), in the order of the node. Unlike
/// [`crate::config::grpc_uri`], it does not look for a gRPC port: a member can speak
/// another protocol.
pub fn slots(instance: &Instance) -> Vec<Slot> {
    instance
        .uri_slot
        .iter()
        .map(|s| {
            let declared = instance
                .api
                .as_ref()
                .and_then(|a| a.slot.iter().find(|d| d.port == s.internal_port));
            Slot {
                internal_port: s.internal_port,
                transport: declared
                    .map(|d| {
                        let mut tags: Vec<String> = Vec::new();
                        for root in &d.protocol {
                            for tag in root.protocol.iter().flat_map(|p| &p.tags) {
                                if !tags.contains(tag) {
                                    tags.push(tag.clone());
                                }
                            }
                        }
                        tags
                    })
                    .unwrap_or_default(),
                protocol_stack: declared
                    .map(|d| first_path(&d.protocol).into_iter().skip(1).collect())
                    .unwrap_or_default(),
                uris: s
                    .uri
                    .iter()
                    .map(|u| format!("{}:{}", u.ip, u.port))
                    .collect(),
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_body_is_sorted_lines_without_a_final_newline() {
        let body = formal(&[
            ("db.schema", "personal-nutrition"),
            ("db.cluster", "abc"),
            ("db.engine", "postgresql"),
        ])
        .unwrap();
        assert_eq!(
            body,
            b"db.cluster=abc\ndb.engine=postgresql\ndb.schema=personal-nutrition"
        );
    }

    #[test]
    fn no_pairs_is_no_bytes() {
        assert!(formal(&[]).unwrap().is_empty());
    }

    #[test]
    fn a_value_keeps_its_equals_signs() {
        assert_eq!(formal(&[("k", "a=b")]).unwrap(), b"k=a=b");
    }

    #[test]
    fn a_variable_that_is_not_filled_is_refused() {
        assert!(formal(&[("db.cluster", "${NUTRITION_DB_CLUSTER}")]).is_err());
        assert!(formal(&[("db.cluster", "x${A}")]).is_err());
    }

    #[test]
    fn a_bad_key_or_value_is_refused() {
        assert!(formal(&[("", "v")]).is_err());
        assert!(formal(&[("a=b", "v")]).is_err());
        assert!(formal(&[("a\nb", "v")]).is_err());
        assert!(formal(&[("a", "x\ny")]).is_err());
        assert!(formal(&[("a", "1"), ("a", "2")]).is_err());
    }

    #[test]
    fn a_slot_has_the_protocols_that_the_member_declares_for_its_port() {
        use celaut_proto::celaut::instance::UriSlot;
        use celaut_proto::celaut::service::{api::Slot as Declared, Api};
        use celaut_proto::celaut::Uri;
        let layer = |t: &str, above: Vec<Layer>| Layer {
            protocol: Some(Descriptor {
                tags: vec![t.into()],
                ..Default::default()
            }),
            above,
        };
        let uri_slot = |port: u32| UriSlot {
            internal_port: port,
            uri: vec![Uri {
                ip: "10.0.0.9".into(),
                port: 40000 + port,
                ..Default::default()
            }],
        };
        let instance = Instance {
            api: Some(Api {
                slot: vec![Declared {
                    // Not the usual port: the protocol comes from the declaration.
                    port: 7777,
                    protocol: vec![layer("tcp", vec![layer("postgresql", vec![])])],
                    ..Default::default()
                }],
                ..Default::default()
            }),
            uri_slot: vec![uri_slot(7777), uri_slot(5432)],
        };
        let s = slots(&instance);
        assert_eq!(s[0].transport, ["tcp"]);
        assert_eq!(s[0].protocol_stack, [["postgresql"]]);
        assert_eq!(s[0].uris, ["10.0.0.9:47777"]);
        // A port that the interface does not declare has no protocol: it is not guessed.
        assert!(s[1].transport.is_empty() && s[1].protocol_stack.is_empty());
    }

    #[test]
    fn the_request_has_the_kind_the_body_and_the_protocols() {
        let n = request("postgres:x", &[("a", "1")], &["postgresql"]).unwrap();
        let domain = n.domain.unwrap();
        let descriptor = domain.descriptor.unwrap();
        assert_eq!(descriptor, kind(CELAUT_INSTANCES));
        assert!(!descriptor.formal.is_empty() && descriptor.prose.is_empty());
        assert_eq!(domain.value, b"a=1\nname=postgres:x");
        let root = &n.protocol[0];
        assert_eq!(root.protocol, Some(kind(TCP)));
        assert_eq!(root.protocol.as_ref().unwrap().tags, ["tcp"]);
        assert_eq!(
            root.above[0].protocol.as_ref().unwrap().tags,
            ["postgresql"]
        );
        assert!(root.above[0].above.is_empty());
        assert!(request("x", &[], &[]).unwrap().protocol.is_empty());
        assert!(request("x", &[], &["tcp", "postgresql"]).is_err());
    }

    #[test]
    fn the_tag_picks_the_kind() {
        let formal = |tag: &str| domain(tag, &[]).unwrap().descriptor.unwrap().formal;
        assert_eq!(formal("*"), kind(ALL_ADDRESSES).formal);
        assert_eq!(formal("db.example.com"), kind(HOST_NAME).formal);
        assert_eq!(formal("Db.Example.com"), kind(CELAUT_INSTANCES).formal);
        assert_eq!(formal("pow:ergo"), kind(PROOF_OF_WORK).formal);
        assert!(domain("", &[]).is_err());
        assert!(domain("pow:doge", &[]).is_err());
        assert!(domain("*", &[("port", "1")]).is_err());
    }
}
