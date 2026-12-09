//! The domain of a network, checked against the code of nodo.
//!
//! `tests/data/node_domains.json` is made by `tests/data/gen_node_vectors.py` with
//! `network_domain.from_service_json` of nodo c2a61f6f, the way its packer builds the
//! `Service.Network.domain` of a service. A member of a network is an instance whose declared
//! domain is `same_domain` with the request: equal formals and equal values.

use celaut_proto::celaut::Policy;
use prost::Message;
use serde_json::Value;
use service_library::network;

fn domains() -> Value {
    serde_json::from_str(include_str!("data/node_domains.json")).unwrap()
}

fn policy(hex_bytes: &Value) -> Policy {
    Policy::decode(hex::decode(hex_bytes.as_str().unwrap()).unwrap().as_slice()).unwrap()
}

fn pairs(v: &Value) -> Vec<(&str, &str)> {
    v.as_object()
        .unwrap()
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str().unwrap()))
        .collect()
}

/// nodo `network_domain.same_domain`.
fn same_domain(a: &Policy, b: &Policy) -> bool {
    let formal = |p: &Policy| p.descriptor.as_ref().map(|d| d.formal.clone());
    formal(a) == formal(b) && a.value == b.value
}

#[test]
fn each_kind_has_the_bytes_of_nodo() {
    let d = domains();
    let cases = d["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 9);
    for case in cases {
        let tag = case["tag"].as_str().unwrap();
        let built = network::domain(tag, &pairs(&case["pairs"])).unwrap();
        assert_eq!(
            hex::encode(built.encode_to_vec()),
            case["bytes"].as_str().unwrap(),
            "{tag} ({})",
            case["kind"]
        );
    }
}

#[test]
fn a_request_is_the_same_domain_as_the_declaration() {
    let d = domains();
    for case in d["cases"].as_array().unwrap() {
        let tag = case["tag"].as_str().unwrap();
        let declared = policy(&case["bytes"]);
        let request = network::request(tag, &pairs(&case["pairs"]), &[]).unwrap();
        assert!(
            same_domain(&declared, request.domain.as_ref().unwrap()),
            "{tag}"
        );
    }
}

#[test]
fn same_domain_reads_the_formal_and_the_value_only() {
    let d = domains();
    for case in d["same_domain"].as_array().unwrap() {
        let (a, b) = (policy(&case["a"]), policy(&case["b"]));
        assert_eq!(same_domain(&a, &b), case["same"].as_bool().unwrap());
    }
}

#[test]
fn what_nodo_refuses_is_refused() {
    let d = domains();
    for case in d["errors"].as_array().unwrap() {
        let tag = case["tag"].as_str().unwrap();
        assert!(
            network::domain(tag, &pairs(&case["pairs"])).is_err(),
            "{tag}"
        );
    }
}
