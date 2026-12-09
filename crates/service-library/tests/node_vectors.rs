//! Digests and signatures of nodo, checked against the code of nodo.
//!
//! `tests/data/node_vectors.json` and `tests/data/node_receipts.json` are made by
//! `tests/data/gen_node_vectors.py`, which runs the real digest and signature functions of nodo
//! (celaut-project/nodo c2a61f6f, the commit of `celaut-proto/protos/SOURCE`) with the fixed key
//! `000102..1f`. Each message is stored as protobuf bytes, so the test also reads the wire of
//! nodo with the prost types of this library: a field with a different number gives a
//! different digest, and fails here.
//!
//! Every check is a cross-check: the expected value comes from Python, and this crate computes
//! it again, or verifies the signature that Python made.

use std::collections::BTreeMap;

use celaut_proto::celaut::{
    Amount, BalanceMovement, BalanceStatement, Configuration, Descriptor, FaultEvidence, Policy,
    Signed,
};
use prost::Message;
use serde_json::Value;
use service_library::offer::{self, OfferFault};
use service_library::{descriptors, peer, receipt, reputation, signing, statement};

fn vectors() -> Value {
    serde_json::from_str(include_str!("data/node_vectors.json")).unwrap()
}

fn text<'a>(v: &'a Value, key: &str) -> &'a str {
    v[key].as_str().unwrap_or_else(|| panic!("no {key}"))
}

fn decode<M: Message + Default>(v: &Value) -> M {
    M::decode(hex::decode(text(v, "bytes")).unwrap().as_slice()).unwrap()
}

/// A copy of `signed` with one more byte in its body: the signature no longer covers it.
fn tampered(signed: &Signed) -> Signed {
    let mut t = signed.clone();
    t.body.push(0);
    t
}

const SEED: [u8; 32] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25,
    26, 27, 28, 29, 30, 31,
];

#[test]
fn the_key_of_the_vectors_is_the_seed_of_the_tests() {
    let v = vectors();
    assert_eq!(text(&v, "seed"), hex::encode(SEED));
    assert_eq!(
        statement::sign_with_seed(&BalanceStatement::default(), &SEED)
            .unwrap()
            .0,
        text(&v, "peer_id")
    );
}

#[test]
fn the_balance_statements_of_the_node_digest_and_verify() {
    let v = vectors();
    for case in v["statements"].as_array().unwrap() {
        let name = text(case, "name");
        let signed: Signed = decode(case);
        let peer_id = text(case, "peer_id");
        assert!(statement::signature_verifies(&signed, peer_id), "{name}");
        let s = statement::open_statement(&signed, peer_id).unwrap();
        let account = statement::hex_of(&s.account_ref);
        assert_eq!(account, text(case, "account_ref"), "{name}");
        assert_eq!(
            statement::account_ref(text(case, "account")),
            text(case, "account_ref"),
            "{name}"
        );
        assert_eq!(
            statement::genesis_hash(&account),
            text(case, "genesis_hash"),
            "{name}"
        );
        let hashes: Vec<String> = s.movements.iter().map(statement::movement_hash).collect();
        let expected: Vec<&str> = case["movement_hashes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|h| h.as_str().unwrap())
            .collect();
        assert_eq!(hashes, expected, "{name}");
        // A change of the signed bytes breaks the signature.
        assert!(
            !statement::signature_verifies(&tampered(&signed), peer_id),
            "{name}"
        );
    }
}

#[test]
fn the_statements_of_the_node_pass_the_chain_checks() {
    // The plain statement is a whole account: its chain, head and balance hold.
    let v = vectors();
    let case = &v["statements"][0];
    let signed: Signed = decode(case);
    let s = statement::open_statement(&signed, text(case, "peer_id")).unwrap();
    let request = statement::StatementRequest {
        token: String::new(),
        instance_ref: String::new(),
        from_seq: 1,
        to_seq: s.head_seq,
        remaining_hops: 0,
    };
    let now = i64::try_from(s.ts).unwrap();
    let verified = statement::verify(&request, text(case, "peer_id"), &signed, None, now)
        .unwrap_or_else(|e| panic!("{e:?}"));
    assert_eq!(verified.balance, 0);
    assert_eq!(verified.movements.len(), 6);
}

/// The kind of a movement with the formal of `stem` and the value `value`.
fn kind(stem: &str, value: &[u8]) -> Option<Policy> {
    let formal = descriptors::MOVEMENT_KINDS
        .iter()
        .find(|(s, _)| *s == stem)
        .unwrap()
        .1;
    Some(Policy {
        descriptor: Some(Descriptor {
            formal: formal.as_bytes().to_vec(),
            ..Default::default()
        }),
        value: value.to_vec(),
    })
}

#[test]
fn the_hashes_and_references_of_the_node_match() {
    let v = vectors();
    let r = &v["refs"];
    let token = text(r, "token");
    let peer_id = text(r, "peer_id");
    assert_eq!(statement::instance_ref(token), text(r, "instance_ref"));
    assert_eq!(statement::account_ref(token), text(r, "account_ref"));
    assert_eq!(
        statement::genesis_hash(&statement::account_ref(token)),
        text(r, "genesis_hash")
    );
    assert_eq!(
        receipt::execution_name(token, peer_id).unwrap(),
        text(r, "execution_name")
    );
    assert_eq!(
        receipt::execution_name_by_ref(text(r, "instance_ref"), peer_id).unwrap(),
        text(r, "execution_name_by_ref")
    );
    let m = BalanceMovement {
        seq: 7,
        ts: 1798329600,
        amount: Some(Amount { n: "-15".into() }),
        balance_after: Some(Amount { n: "985".into() }),
        kind: kind("tunnel", b"open=1\n"),
        instance_ref: statement::to_hash(&"bb".repeat(32)),
        prev_hash: statement::to_hash(&"aa".repeat(32)),
    };
    assert_eq!(statement::movement_hash(&m), text(r, "movement_hash"));
    let stop = BalanceMovement {
        seq: 1,
        ts: 5,
        amount: Some(Amount { n: "0".into() }),
        balance_after: Some(Amount { n: "0".into() }),
        kind: kind("stop", b""),
        prev_hash: statement::to_hash(&"aa".repeat(32)),
        ..Default::default()
    };
    assert_eq!(
        statement::movement_hash(&stop),
        text(r, "movement_hash_empty")
    );
}

#[test]
fn the_envs_and_the_chains_of_the_node_match() {
    let v = vectors();
    let r = &v["refs"];
    let entries: Vec<celaut_proto::celaut::BytesKeyValue> = r["envs"]
        .as_object()
        .unwrap()
        .iter()
        .map(|(k, val)| celaut_proto::celaut::BytesKeyValue {
            key: k.clone(),
            value: Some(hex::decode(val.as_str().unwrap()).unwrap()),
        })
        .collect();
    let envs = receipt::service_envs(&entries);
    let origins: BTreeMap<String, receipt::Origin> = r["origins"]
        .as_object()
        .unwrap()
        .iter()
        .map(|(k, o)| {
            assert_eq!(o, "node");
            (k.clone(), receipt::Origin::Node)
        })
        .collect();
    let salt = hex::decode(text(r, "salt")).unwrap();
    assert_eq!(
        receipt::canonical_envs(&envs, &origins),
        text(r, "canonical_envs")
    );
    assert_eq!(
        receipt::envs_digest(&envs, &salt, &origins),
        text(r, "envs_digest")
    );
    assert_eq!(receipt::payload_digest(b"hello"), text(r, "payload_digest"));
    for (name, direction) in [
        ("chain_in", receipt::DIRECTION_IN),
        ("chain_out", receipt::DIRECTION_OUT),
    ] {
        let c = &r[name];
        let events: Vec<Vec<u8>> = c["events"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| hex::decode(e.as_str().unwrap()).unwrap())
            .collect();
        let chain = receipt::replay_chain(events.iter().map(|e| e.as_slice()), direction);
        assert_eq!(chain.events, c["count"].as_u64().unwrap(), "{name}");
        assert_eq!(chain.bytes, c["bytes"].as_u64().unwrap(), "{name}");
        assert_eq!(chain.head, text(c, "head"), "{name}");
    }
}

#[test]
fn the_receipts_of_the_node_digest_and_verify_through_the_wire() {
    let all: Value = serde_json::from_str(include_str!("data/node_receipts.json")).unwrap();
    for (name, case) in all.as_object().unwrap() {
        let r: Signed = decode(case);
        assert_eq!(receipt::receipt_digest(&r), text(case, "digest"), "{name}");
        // Read as `execution_receipt.read` reads it, the ObserveCheckpoint too.
        let read = receipt::read(&r).unwrap();
        assert_eq!(read.kind, text(case, "kind"), "{name}");
        assert_eq!(read.plane, text(case, "plane"), "{name}");
        assert_eq!(read.coverage, text(case, "coverage"), "{name}");
        assert_eq!(read.execution_name, text(case, "execution_name"), "{name}");
        assert_eq!(
            receipt::problems(&r, None, None, None),
            Vec::<String>::new(),
            "{name}"
        );
        let peer_id = signing::signer_hex(&r).unwrap();
        assert!(receipt::verify(&r, Some(&peer_id), None), "{name}");
        assert!(!receipt::verify(&tampered(&r), None, None), "{name}");
    }
}

#[test]
fn the_offers_of_the_node_digest_and_verify() {
    let v = vectors();
    for case in v["offers"].as_array().unwrap() {
        let name = text(case, "name");
        let o: Signed = decode(case);
        let peer_id = text(case, "peer_id");
        assert_eq!(
            offer::committed_until(&o, peer_id),
            case["committed_until"].as_u64().unwrap(),
            "{name}"
        );
        assert!(offer::verify(&o, peer_id).is_some(), "{name}");
        assert!(offer::verify(&tampered(&o), peer_id).is_none(), "{name}");
    }
}

#[test]
fn an_offer_is_checked_as_the_node_checks_it() {
    let v = vectors();
    let peer_id = text(&v, "peer_id").to_string();
    let signed: Signed = decode(&v["offers"][0]);
    let until = offer::content(&signed).unwrap().valid_until;
    let now = i64::try_from(until).unwrap();
    assert!(offer::check(&signed, &peer_id, now).is_ok());
    assert_eq!(
        offer::check(&signed, &peer_id, now + 1),
        Err(OfferFault::Expired {
            valid_until: until,
            now: now + 1
        })
    );
    let cost = offer::content(&signed).unwrap();
    assert!(offer::is_current(&cost, now) && !offer::is_current(&cost, now + 1));
    // Another node did not sign it.
    assert_eq!(
        offer::check(&signed, &"ab".repeat(32), now - 1),
        Err(OfferFault::NotSigned)
    );
    // A time that was moved after the signature.
    let mut moved = cost.clone();
    moved.valid_until += 1000;
    let mut body = celaut_proto::celaut::signed::Body::decode(signed.body.as_slice()).unwrap();
    body.content = moved.encode_to_vec();
    let moved = Signed {
        body: body.encode_to_vec(),
        signature: signed.signature.clone(),
    };
    assert_eq!(
        offer::check(&moved, &peer_id, now),
        Err(OfferFault::NotSigned)
    );
    assert_eq!(offer::committed_until(&moved, &peer_id), 0);
    // An offer with no promise.
    let none: Signed = decode(&v["offers"][3]);
    assert_eq!(offer::check(&none, &peer_id, 0), Err(OfferFault::NoPromise));
}

#[test]
fn an_offer_goes_in_field_four_of_the_configuration() {
    let v = vectors();
    let signed: Signed = decode(&v["offers"][0]);
    let configuration = offer::with_offer(Configuration::default(), signed.clone());
    let bytes = configuration.encode_to_vec();
    // key 4, class 2: byte 0x22, then the length and the bytes of the offer.
    assert_eq!(bytes[0], 0x22);
    let back = Configuration::decode(bytes.as_slice()).unwrap();
    assert_eq!(back.offer, Some(signed));
}

#[test]
fn the_peers_of_the_node_verify() {
    let v = vectors();
    for case in v["peers"].as_array().unwrap() {
        let name = text(case, "name");
        let p: Signed = decode(case);
        assert_eq!(
            peer::verify(&p).map(|(id, _)| id),
            Ok(text(case, "peer_id").to_string()),
            "{name}"
        );
        // The signature covers the exact bytes of the body.
        assert_eq!(
            peer::verify(&tampered(&p)),
            Err(peer::PeerFault::Unsigned),
            "{name}"
        );
    }
}

#[test]
fn a_peer_with_another_scheme_or_no_signature_is_refused() {
    let v = vectors();
    let p: Signed = decode(&v["peers"][0]);
    let mut body = celaut_proto::celaut::signed::Body::decode(p.body.as_slice()).unwrap();
    body.scheme.as_mut().unwrap().formal = b"algorithm=other".to_vec();
    let other = signing::sign_body(&SEED, body.encode_to_vec()).unwrap();
    assert_eq!(peer::verify(&other), Err(peer::PeerFault::Unsigned));
    let mut unsigned = p.clone();
    unsigned.signature.clear();
    assert_eq!(peer::verify(&unsigned), Err(peer::PeerFault::Unsigned));
}

#[test]
fn the_reputation_proofs_of_the_node_verify() {
    let v = vectors();
    for case in v["proofs"].as_array().unwrap() {
        let name = text(case, "name");
        let p: Signed = decode(case);
        let (publisher, proof) = reputation::verify(&p).unwrap();
        assert_eq!(publisher, text(&v, "peer_id"), "{name}");
        assert_eq!(
            proof.pow_nonce,
            case["pow_nonce"].as_u64().unwrap(),
            "{name}"
        );
        assert_eq!(
            u64::from(reputation::pow_bits(&p)),
            case["pow_bits"].as_u64().unwrap(),
            "{name}"
        );
        assert!(reputation::verify(&tampered(&p)).is_none(), "{name}");
    }
    // A mined proof has the work that was asked for.
    let mined: Signed = decode(&v["proofs"][2]);
    assert!(reputation::pow_bits(&mined) >= 8);
}

#[test]
fn the_digest_of_a_fault_evidence_matches() {
    let v = vectors();
    let e: FaultEvidence = decode(&v["fault_evidence"]);
    assert_eq!(
        reputation::evidence_digest(&e),
        text(&v["fault_evidence"], "digest")
    );
    // Its messages are signed by the accused: they verify on their own, with one signer.
    let signers: Vec<String> = e
        .evidence
        .iter()
        .map(|m| {
            assert!(signing::verify(m));
            signing::signer_hex(m).unwrap()
        })
        .collect();
    assert!(!signers.is_empty());
    assert!(signers.iter().all(|s| *s == signers[0]));
}

#[test]
fn the_hash_of_a_service_is_the_sha3_256_of_nodo() {
    let v = vectors();
    let r = &v["refs"];
    assert_eq!(
        hex::encode(service_library::gateway::SHA3_256_TYPE),
        text(r, "sha3_256_id")
    );
    assert_eq!(
        hex::encode(bee_rpc::hash::HashAlgorithm::Sha3_256.digest(b"hello")),
        text(r, "sha3_256_hello")
    );
}

/// The first message of a tunnel, with the port and the setting `receipts`, is the one that
/// nodo writes (`rpc_tunnel.tunnel_request("tok", 8080, receipts=True)`).
#[test]
fn the_tunnel_request_is_the_one_of_nodo() {
    let v = vectors();
    let t = &v["tunnel_request"];
    let port = u16::try_from(t["port"].as_u64().unwrap()).unwrap();
    let request = service_library::tunnel::handshake(text(t, "token"), port);
    assert_eq!(hex::encode(request.encode_to_vec()), text(t, "bytes"));
    assert_eq!(request.port, 8080);
}

/// `descriptor_file.formal_id`: the id of a formal.
fn formal_id(formal: &[u8]) -> String {
    format!(
        "{}:{}",
        receipt::blake2b_256_hex(b""),
        receipt::blake2b_256_hex(formal)
    )
}

/// A signed Peer whose architectures name their documents by id (nodo#702): its
/// bibliography is the one of nodo (`signed.signed_bibliography`: the documents are left
/// out, the message names them by id), and the verifier of the Peer accepts it.
#[test]
fn a_peer_with_documents_by_id_verifies() {
    let v = vectors();
    let case = v["peers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["name"] == "documents_by_id")
        .unwrap();
    let signed: Signed = decode(case);
    let (peer_id, peer) = peer::verify(&signed).unwrap();
    assert_eq!(peer_id, text(case, "peer_id"));
    // `Peer.resources` announces the formal of each architecture.
    let ids: Vec<String> = peer
        .resources
        .iter()
        .map(|r| formal_id(&r.architecture.as_ref().unwrap().formal))
        .collect();
    let expected: Vec<&str> = case["architecture_ids"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i.as_str().unwrap())
        .collect();
    assert_eq!(ids, expected);
    let body = celaut_proto::celaut::signed::Body::decode(signed.body.as_slice()).unwrap();
    let bibliography: Vec<String> = body
        .bibliography
        .iter()
        .map(|d| formal_id(&d.formal))
        .collect();
    let expected: Vec<&str> = case["bibliography_ids"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i.as_str().unwrap())
        .collect();
    assert_eq!(bibliography, expected);
    // Each architecture names a document by an id that is not in the bibliography.
    let named_only: Vec<&str> = peer
        .resources
        .iter()
        .flat_map(|r| {
            std::str::from_utf8(&r.architecture.as_ref().unwrap().formal)
                .unwrap()
                .split(|c: char| !(c.is_ascii_hexdigit() || c == ':'))
                .filter(|t| t.len() == 129 && !bibliography.iter().any(|b| b == t))
                .collect::<Vec<_>>()
        })
        .collect();
    assert!(!named_only.is_empty());
}

/// The `FaultEvidence` of nodo c2a61f6f: its digest (`fault_proofs.digest`) and its signer
/// (`fault_proofs.accused_of`). nodo#704: a page with an amount that is not a canonical
/// integer proves nothing (`fault_proofs.check` gives None), and this library refuses the
/// same page by the same rule of `integer_text`; a page whose chain breaks is proven, and
/// refused here too.
#[test]
fn the_fault_evidences_of_the_node_read_as_nodo_reads_them() {
    let v = vectors();
    for (name, refused) in [
        ("fault_evidence", None),
        ("fault_unreadable", Some("integer")),
        ("fault_chain", Some("does not hang")),
    ] {
        let case = &v[name];
        let bytes = hex::decode(text(case, "bytes")).unwrap();
        let (e, digest) = reputation::read_evidence(&bytes).unwrap();
        assert_eq!(digest, text(case, "digest"), "{name}");
        assert_eq!(reputation::evidence_digest(&e), digest, "{name}");
        for m in &e.evidence {
            assert!(signing::verify(m), "{name}");
            assert_eq!(
                signing::signer_hex(m).unwrap(),
                text(case, "accused"),
                "{name}"
            );
        }
        assert_eq!(
            case["proven"].as_bool().unwrap(),
            name == "fault_chain",
            "{name}"
        );
        // The statement of the evidence, through the checks of this library.
        let page = e
            .evidence
            .iter()
            .find(|m| signing::content::<BalanceStatement>(m).is_some_and(|s| s.head_seq > 0))
            .unwrap();
        let s = signing::content::<BalanceStatement>(page).unwrap();
        let request = statement::StatementRequest {
            token: String::new(),
            instance_ref: String::new(),
            from_seq: 1,
            to_seq: s.head_seq,
            remaining_hops: 0,
        };
        let now = i64::try_from(s.ts).unwrap();
        let result = statement::verify(&request, text(case, "accused"), page, None, now);
        match refused {
            None => assert!(result.is_ok(), "{name}: {result:?}"),
            Some(word) => {
                let e = result.unwrap_err().to_string();
                assert!(e.contains(word), "{name}: {e}");
            }
        }
    }
}
