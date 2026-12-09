//! The tree of protocols of a request, checked against the code of nodo.
//!
//! `tests/data/node_slot_trees.json` is made by `tests/data/gen_node_vectors.py` with the
//! packer of nodo c2a61f6f (`ZipContainerPacker.parseApi` and `_parsed_networks`, which root
//! each tree at `transport_stack.transport_descriptor("tcp")`) and `networks._slot_exposes`.
//! A request must be the network that the packer builds for the same protocols, so that the
//! node finds the members whose slot speaks them.

use celaut_proto::celaut::{service::api::Slot, Descriptor, Layer};
use prost::Message;
use serde_json::Value;
use service_library::network;

fn trees() -> Value {
    serde_json::from_str(include_str!("data/node_slot_trees.json")).unwrap()
}

fn bytes(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap()).unwrap()
}

fn strings(v: &Value) -> Vec<&str> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|t| t.as_str().unwrap())
        .collect()
}

/// nodo `transport_stack.same_layer_protocol`.
fn same(a: &Descriptor, b: &Descriptor) -> bool {
    if !a.formal.is_empty() || !b.formal.is_empty() {
        return a.formal == b.formal;
    }
    let set = |d: &Descriptor| {
        let mut t = d.tags.clone();
        t.sort();
        t.dedup();
        t
    };
    set(a) == set(b)
}

/// nodo `transport_stack.layer_subset` (the trees here are far below `MAX_PATH_LAYERS`).
fn subset(a: &[Layer], b: &[Layer]) -> bool {
    let p = |l: &Layer| l.protocol.clone().unwrap_or_default();
    a.iter().all(|x| {
        b.iter()
            .any(|y| same(&p(x), &p(y)) && subset(&x.above, &y.above))
    })
}

#[test]
fn a_request_is_the_network_that_the_packer_builds() {
    let t = trees();
    let networks = t["networks"].as_array().unwrap();
    assert_eq!(networks.len(), 5);
    for n in networks {
        let protocols = strings(&n["protocols"]);
        let request = network::request(n["tag"].as_str().unwrap(), &[], &protocols).unwrap();
        assert_eq!(
            hex::encode(request.encode_to_vec()),
            n["bytes"].as_str().unwrap(),
            "{protocols:?}"
        );
    }
}

#[test]
fn a_request_reaches_the_slots_that_nodo_finds() {
    let t = trees();
    let slots: Vec<(&str, Slot)> = t["slots"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| {
            let slot = Slot::decode(bytes(&s["bytes"]).as_slice()).unwrap();
            (s["name"].as_str().unwrap(), slot)
        })
        .collect();
    let mut reached = 0;
    for n in t["networks"].as_array().unwrap() {
        let protocols = strings(&n["protocols"]);
        let request = network::request(n["tag"].as_str().unwrap(), &[], &protocols).unwrap();
        let found: Vec<&str> = slots
            .iter()
            .filter(|(_, slot)| subset(&request.protocol, &slot.protocol))
            .map(|(name, _)| *name)
            .collect();
        assert_eq!(found, strings(&n["exposed_by"]), "{protocols:?}");
        reached += found.len();
    }
    // Members are found: the tree starts at the transport of the slot, as in nodo.
    assert_eq!(reached, 3);
}
