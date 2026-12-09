//! Balance statements with `instance_ref` (nodo#631).
//!
//! The references of the fixture below were computed by the Python of nodo
//! (`ledger.instance_ref`, `account_ref` and `genesis_hash`, with the key `000102..1f`).
//! `node_vectors.rs` checks more statements, from the same code, through the bytes of the
//! protobuf.
//!
//! `HASHES` are the hashes of the movements of `vector_movements` by nodo c2a61f6f
//! (`ledger.message_hash` of the same `BalanceMovement`, the kind with only the formal of its
//! file). A statement is a `Signed` (`statement_signature.py`).

use celaut_proto::celaut::{
    Amount, BalanceMovement, BalanceStatement, BalanceStatementRequest, Descriptor, Peer, Policy,
    Rate, Signed,
};
use prost::Message;
use service_library::descriptors;
use service_library::statement::{
    self, account_ref, genesis_hash, hex_of, instance_ref, movement_hash, to_hash, KeptHead, Kind,
    Rates, StatementError, StatementRequest,
};

const SEED: [u8; 32] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25,
    26, 27, 28, 29, 30, 31,
];
const PEER_ID: &str = "03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8";
const CHILD: &str = "407e5db0b61e39e7eeeef075270dbf0d1f60f8cb6f9a56493fca5a6f464cfa61";
const ACCOUNT: &str = "707f5710da5b6e024393aa806427f0331905f9fc894d205a365c0b79bf3fc481";
const GENESIS: &str = "4e3977840f3f19220cb66feb8cde682426b9a59759d5bf3f5136b8e9b712774a";
const HASHES: [&str; 4] = [
    "bacaff58750df513f44924c38f5d88f9031f4587b3f58d94c0a29f6d33f6c163",
    "6d165438407c5a02b0df264c2bbf2e7b63f3093250195b6d76754a1bf6be686f",
    "3598d35d0a071fff335739c7f9e419e517856e0b17d46f8c58b824510bcbf5e6",
    "bc595cedc4bfb18f748973775cfbd99c6412051c7545123bafdba7e70de59cb8",
];
const NOW: i64 = 1700001001;

fn service() -> String {
    "cd".repeat(32)
}

fn amount(n: &str) -> Option<Amount> {
    Some(Amount { n: n.into() })
}

/// The kind of a movement: the formal of `balance_movements/<stem>` (with `_` for `-`), or
/// `kind` itself as a formal that nodo does not know, and the value `detail`.
fn kind_policy(kind: &str, detail: &str) -> Option<Policy> {
    let stem = kind.replace('_', "-");
    let formal = descriptors::MOVEMENT_KINDS
        .iter()
        .find(|(s, _)| *s == stem)
        .map_or(kind, |(_, f)| f);
    Some(Policy {
        descriptor: Some(Descriptor {
            formal: formal.as_bytes().to_vec(),
            ..Default::default()
        }),
        value: detail.as_bytes().to_vec(),
    })
}

fn movement(
    seq: u64,
    ts: u64,
    amt: &str,
    bal: &str,
    kind: &str,
    iref: &str,
    detail: &str,
) -> BalanceMovement {
    BalanceMovement {
        seq,
        ts,
        amount: amount(amt),
        balance_after: amount(bal),
        kind: kind_policy(kind, detail),
        instance_ref: to_hash(iref),
        prev_hash: None,
    }
}

/// The four movements of the vectors, chained from the genesis hash. They are for the
/// hash tests only: the first one does not start from 0, so the chain check refuses it.
fn vector_movements() -> Vec<BalanceMovement> {
    let mut list = vec![
        movement(
            1,
            1700000000,
            "-5000",
            "995000",
            "child_start",
            "",
            "start_ref=ab\n",
        ),
        movement(
            2,
            1700000001,
            "0",
            "995000",
            "child_bound",
            CHILD,
            &format!("service_id={}\nstarts_seq=1\n", service()),
        ),
        movement(
            3,
            1700000900,
            "-30",
            "994970",
            "statement_query",
            "",
            "from_seq=0\nrows=0\nto_seq=0\n",
        ),
        movement(
            4,
            1700001000,
            "0",
            "994970",
            "stop",
            "",
            "leftover=0\nreason=stopped\n",
        ),
    ];
    let mut prev = GENESIS.to_string();
    for m in &mut list {
        m.prev_hash = to_hash(&prev);
        prev = movement_hash(m);
    }
    list
}

/// The statement of the vectors, with `service_id` and `instance_ref`, not signed. For the
/// hash tests only (see `vector_movements`).
fn vector_unsigned() -> BalanceStatement {
    BalanceStatement {
        account_ref: to_hash(ACCOUNT),
        from_seq: 1,
        to_seq: 4,
        movements: vector_movements(),
        balance: amount("994970"),
        head_seq: 4,
        head_hash: to_hash(HASHES[3]),
        oldest_seq: 1,
        retention_days: 0,
        ts: 1700001001,
        relayed: false,
        service_id: to_hash(&service()),
        instance_ref: to_hash(CHILD),
        receipts: Vec::new(),
    }
}

/// The movements of a valid chain: as the vectors, but the first one is a `credit` that
/// starts from 0, so that the chain check accepts it. Chained from the genesis hash.
fn movements() -> Vec<BalanceMovement> {
    let mut list = vector_movements();
    list[0] = movement(1, 1700000000, "995000", "995000", "credit", "", "");
    rechain(&mut list);
    list
}

fn rechain(list: &mut [BalanceMovement]) {
    let mut prev = GENESIS.to_string();
    for m in list.iter_mut() {
        m.prev_hash = to_hash(&prev);
        prev = movement_hash(m);
    }
}

/// The hash of movement `i` (0 to 3) of the valid chain.
fn h(i: usize) -> String {
    movement_hash(&movements()[i])
}

/// A statement that passes every check, not signed.
fn unsigned() -> BalanceStatement {
    BalanceStatement {
        movements: movements(),
        head_hash: to_hash(&h(3)),
        ..vector_unsigned()
    }
}

fn signed(s: BalanceStatement) -> Signed {
    let (peer_id, signed) = statement::sign_with_seed(&s, &SEED).unwrap();
    assert_eq!(peer_id, PEER_ID);
    signed
}

/// `signed` with the content `s` in its body and the signature of the old body: a change
/// after the signature.
fn changed(signed: &Signed, s: &BalanceStatement) -> Signed {
    let mut body = celaut_proto::celaut::signed::Body::decode(signed.body.as_slice()).unwrap();
    body.content = s.encode_to_vec();
    Signed {
        body: body.encode_to_vec(),
        signature: signed.signature.clone(),
    }
}

/// The hashes of the movements of `s` again, each from the one before, and the head.
fn rehash(s: &mut BalanceStatement) {
    let mut prev = String::new();
    for m in &mut s.movements {
        if !prev.is_empty() {
            m.prev_hash = to_hash(&prev);
        }
        prev = movement_hash(m);
    }
    s.head_hash = to_hash(&prev);
}

fn request() -> StatementRequest {
    StatementRequest {
        token: "parent-token-1".into(),
        instance_ref: CHILD.into(),
        from_seq: 1,
        to_seq: 4,
        remaining_hops: 16,
    }
}

fn invalid(result: Result<statement::VerifiedStatement, StatementError>) -> String {
    match result {
        Err(StatementError::Invalid(text)) => text,
        other => panic!("expected Invalid, got {other:?}"),
    }
}

#[test]
fn the_hashes_match_the_vectors() {
    assert_eq!(instance_ref("child-token-1"), CHILD);
    assert_eq!(account_ref("parent-token-1"), ACCOUNT);
    assert_eq!(genesis_hash(ACCOUNT), GENESIS);
    let hashes: Vec<String> = vector_movements().iter().map(movement_hash).collect();
    assert_eq!(hashes, HASHES);
}

#[test]
fn a_good_statement_is_verified_and_typed() {
    let v = statement::verify(&request(), PEER_ID, &signed(unsigned()), None, NOW).unwrap();
    assert_eq!(v.movements.len(), 4);
    assert_eq!(v.balance, 994970);
    assert!(!v.relayed);
    assert_eq!(v.service_id, service());
    assert_eq!(v.signed, signed(unsigned()));
    assert_eq!(v.head, KeptHead { seq: 4, hash: h(3) });
    assert_eq!(v.next_from_seq, None);
    assert_eq!(v.movements[0].amount, 995000);
    assert_eq!(v.movements[0].kind, Kind::Credit);
    assert_eq!(v.movements[2].kind, Kind::StatementQuery);
    let children: Vec<_> = v.children().collect();
    assert_eq!(children.len(), 1);
    assert_eq!(children[0].0, CHILD);
    assert_eq!(children[0].1.starts_seq, Some(1));
    assert_eq!(
        children[0].1.service_id.as_deref(),
        Some(service().as_str())
    );
    let stop = v.stop().unwrap();
    assert_eq!(
        (stop.reason.as_str(), stop.leftover, stop.tick.as_deref()),
        ("stopped", 0, None)
    );
}

#[test]
fn a_relayed_statement_shows_relayed() {
    let mut s = unsigned();
    s.relayed = true;
    let v = statement::verify(&request(), PEER_ID, &signed(s), None, NOW).unwrap();
    assert!(v.relayed);
}

#[test]
fn a_stop_with_a_tick_and_a_leftover_is_parsed() {
    let mut s = unsigned();
    s.movements[3].kind = kind_policy("stop", "leftover=12\nreason=out_of_balance\ntick=3\n");
    rehash(&mut s);
    let v = statement::verify(&request(), PEER_ID, &signed(s), None, NOW).unwrap();
    let stop = v.stop().unwrap();
    assert_eq!(stop.reason, "out_of_balance");
    assert_eq!(stop.leftover, 12);
    assert_eq!(stop.tick.as_deref(), Some("3"));
}

#[test]
fn a_kind_that_is_not_known_is_kept() {
    let mut s = unsigned();
    s.movements[2].kind = kind_policy("something_new", "");
    rehash(&mut s);
    let v = statement::verify(&request(), PEER_ID, &signed(s), None, NOW).unwrap();
    // A formal that nodo does not know reads as the kind "" (`ledger.kind_of`).
    assert_eq!(v.movements[2].kind, Kind::Unknown(String::new()));
}

// ─── Tampered answers ─────────────────────────────────────────────────────

#[test]
fn a_bad_signature_is_refused() {
    let mut s = signed(unsigned());
    s.signature[0] ^= 1;
    assert!(invalid(statement::verify(&request(), PEER_ID, &s, None, NOW)).contains("signature"));
    // No signature.
    let mut s = signed(unsigned());
    s.signature.clear();
    assert!(
        invalid(statement::verify(&request(), PEER_ID, &s, None, NOW)).contains("no signature")
    );
    // A signature with one more byte.
    let mut s = signed(unsigned());
    s.signature.push(0);
    assert!(invalid(statement::verify(&request(), PEER_ID, &s, None, NOW)).contains("signature"));
    // Signed by another node than the node of the connection.
    let other = "00".repeat(32);
    let s = signed(unsigned());
    assert!(invalid(statement::verify(&request(), &other, &s, None, NOW)).contains("signature"));
}

#[test]
fn another_instance_ref_is_refused() {
    let mut s = unsigned();
    s.instance_ref = to_hash(&instance_ref("another-child"));
    let s = signed(s);
    assert!(
        invalid(statement::verify(&request(), PEER_ID, &s, None, NOW)).contains("instance_ref")
    );
}

#[test]
fn an_answer_with_no_instance_ref_means_that_the_node_ignores_the_field() {
    let mut s = unsigned();
    s.instance_ref = None;
    s.service_id = None;
    let s = signed(s);
    let result = statement::verify(&request(), PEER_ID, &s, None, NOW);
    assert!(
        matches!(result, Err(StatementError::NoDescendants)),
        "{result:?}"
    );
    let e = result.unwrap_err();
    assert_eq!(e.to_string(), "node does not support descendants");
    assert!(e.may_have_charged());
}

#[test]
fn an_instance_ref_in_the_answer_to_a_read_without_one_is_refused() {
    let mut r = request();
    r.instance_ref.clear();
    let s = signed(unsigned());
    assert!(invalid(statement::verify(&r, PEER_ID, &s, None, NOW)).contains("instance_ref"));
}

#[test]
fn a_changed_instance_ref_after_the_signature_is_refused() {
    let mut s = unsigned();
    s.instance_ref = to_hash(&instance_ref("another-child"));
    let s2 = changed(&signed(unsigned()), &s);
    let mut r = request();
    r.instance_ref = hex_of(&s.instance_ref);
    assert!(invalid(statement::verify(&r, PEER_ID, &s2, None, NOW)).contains("signature"));
}

#[test]
fn a_flipped_relayed_breaks_the_signature() {
    let mut s = unsigned();
    s.relayed = true;
    let t = changed(&signed(unsigned()), &s);
    assert!(invalid(statement::verify(&request(), PEER_ID, &t, None, NOW)).contains("signature"));
    let t = changed(&signed(s), &unsigned());
    assert!(invalid(statement::verify(&request(), PEER_ID, &t, None, NOW)).contains("signature"));
}

#[test]
fn a_changed_service_id_breaks_the_signature() {
    let mut s = unsigned();
    s.service_id = to_hash(&"ab".repeat(32));
    let t = changed(&signed(unsigned()), &s);
    assert!(invalid(statement::verify(&request(), PEER_ID, &t, None, NOW)).contains("signature"));
}

#[test]
fn a_changed_movement_breaks_the_signature() {
    let mut s = unsigned();
    s.movements[0].amount = amount("-1");
    let t = changed(&signed(unsigned()), &s);
    assert!(invalid(statement::verify(&request(), PEER_ID, &t, None, NOW)).contains("signature"));
}

#[test]
fn a_broken_chain_that_is_signed_is_refused() {
    // The node signs a statement whose movement 3 does not hang from movement 2.
    let mut s = unsigned();
    s.movements[2].prev_hash = to_hash(&h(0));
    let s = signed(s);
    assert!(invalid(statement::verify(&request(), PEER_ID, &s, None, NOW)).contains("hang"));
    // A gap in the seq.
    let mut s = unsigned();
    s.movements.remove(2);
    let s = signed(s);
    assert!(
        invalid(statement::verify(&request(), PEER_ID, &s, None, NOW)).contains("does not follow")
    );
    // The first movement of the account does not hang from the genesis hash.
    let mut s = unsigned();
    s.movements[0].prev_hash = to_hash(&h(3));
    let s = signed(s);
    assert!(invalid(statement::verify(&request(), PEER_ID, &s, None, NOW)).contains("hang"));
    // The head is not the hash of the last movement.
    let mut s = unsigned();
    s.head_hash = to_hash(&h(2));
    let s = signed(s);
    assert!(invalid(statement::verify(&request(), PEER_ID, &s, None, NOW)).contains("head_hash"));
    // The balance is not the balance after the last movement.
    let mut s = unsigned();
    s.balance = amount("1");
    let s = signed(s);
    assert!(invalid(statement::verify(&request(), PEER_ID, &s, None, NOW)).contains("balance"));
}

#[test]
fn a_movement_after_a_stop_is_refused() {
    let mut s = unsigned();
    let mut extra = movement(5, 1700001001, "-1", "994969", "statement_query", "", "");
    extra.prev_hash = to_hash(&h(3));
    s.movements.push(extra);
    s.head_seq = 5;
    s.head_hash = to_hash(&movement_hash(&s.movements[4]));
    s.balance = amount("994969");
    let mut r = request();
    r.to_seq = 0;
    s.to_seq = 0;
    let s = signed(s);
    assert!(invalid(statement::verify(&r, PEER_ID, &s, None, NOW)).contains("after a stop"));
}

#[test]
fn a_child_bound_that_moves_mu_or_has_no_ref_is_refused() {
    let mut s = unsigned();
    s.movements[1].amount = amount("-1");
    rehash(&mut s);
    assert!(invalid(statement::verify(
        &request(),
        PEER_ID,
        &signed(s),
        None,
        NOW
    ))
    .contains("moves MU"));
    let mut s = unsigned();
    s.movements[1].instance_ref = None;
    rehash(&mut s);
    assert!(invalid(statement::verify(
        &request(),
        PEER_ID,
        &signed(s),
        None,
        NOW
    ))
    .contains("instance_ref"));
    let mut s = unsigned();
    s.movements[1].kind = kind_policy("child_bound", "starts_seq=x\n");
    rehash(&mut s);
    assert!(invalid(statement::verify(
        &request(),
        PEER_ID,
        &signed(s),
        None,
        NOW
    ))
    .contains("starts_seq"));
}

#[test]
fn the_range_of_the_answer_must_be_the_range_of_the_request() {
    let mut s = unsigned();
    s.from_seq = 2;
    let s = signed(s);
    assert!(invalid(statement::verify(&request(), PEER_ID, &s, None, NOW)).contains("range"));
    let mut s = unsigned();
    s.to_seq = 3;
    let s = signed(s);
    assert!(invalid(statement::verify(&request(), PEER_ID, &s, None, NOW)).contains("range"));
}

#[test]
fn a_truncated_answer_is_refused() {
    // Movements dropped after the signature.
    let mut s = unsigned();
    s.movements.truncate(2);
    let t = changed(&signed(unsigned()), &s);
    assert!(invalid(statement::verify(&request(), PEER_ID, &t, None, NOW)).contains("signature"));
    // An answer with no movement for a range that the head covers, even when signed.
    let mut s = unsigned();
    s.movements.clear();
    let s = signed(s);
    assert!(invalid(statement::verify(&request(), PEER_ID, &s, None, NOW)).contains("no movement"));
}

#[test]
fn fewer_movements_than_the_range_is_paging_and_gives_the_next_seq() {
    // The node gives the first 2 rows of 1..4 and signs the head.
    let mut s = unsigned();
    s.movements.truncate(2);
    let s = signed(s);
    let v = statement::verify(&request(), PEER_ID, &s, None, NOW).unwrap();
    assert_eq!(v.movements.len(), 2);
    assert_eq!(v.next_from_seq, Some(3));
}

#[test]
fn a_head_that_goes_back_or_changes_is_refused() {
    let s = signed(unsigned());
    let ok = KeptHead { seq: 2, hash: h(1) };
    assert!(statement::verify(&request(), PEER_ID, &s, Some(&ok), NOW).is_ok());
    let back = KeptHead {
        seq: 9,
        hash: "11".repeat(32),
    };
    assert!(
        invalid(statement::verify(&request(), PEER_ID, &s, Some(&back), NOW)).contains("below")
    );
    let other = KeptHead {
        seq: 4,
        hash: "11".repeat(32),
    };
    assert!(invalid(statement::verify(
        &request(),
        PEER_ID,
        &s,
        Some(&other),
        NOW
    ))
    .contains("another hash"));
    let other = KeptHead {
        seq: 3,
        hash: "11".repeat(32),
    };
    assert!(invalid(statement::verify(
        &request(),
        PEER_ID,
        &s,
        Some(&other),
        NOW
    ))
    .contains("3"));
}

#[test]
fn a_head_only_read_checks_the_genesis_of_an_empty_account() {
    let mut r = request();
    r.from_seq = 0;
    r.to_seq = 0;
    let mut s = unsigned();
    s.from_seq = 0;
    s.to_seq = 0;
    s.movements.clear();
    s.head_seq = 0;
    s.head_hash = to_hash(GENESIS);
    s.balance = amount("0");
    assert!(statement::verify(&r, PEER_ID, &signed(s.clone()), None, NOW).is_ok());
    s.head_hash = to_hash(&h(0));
    assert!(invalid(statement::verify(&r, PEER_ID, &signed(s), None, NOW)).contains("genesis"));
    // A read for the head that comes with movements.
    let s = signed({
        let mut s = unsigned();
        s.from_seq = 0;
        s.to_seq = 0;
        s
    });
    assert!(invalid(statement::verify(&r, PEER_ID, &s, None, NOW)).contains("asked for none"));
}

// ─── The request and its cost ─────────────────────────────────────────────

/// A `Peer` with a rate for each `(formal, amount)`.
fn peer(entries: &[(&str, &str)]) -> Peer {
    Peer {
        rates: entries
            .iter()
            .map(|(formal, v)| Rate {
                descriptor: Some(Descriptor {
                    formal: formal.as_bytes().to_vec(),
                    ..Default::default()
                }),
                value: amount(v),
                ..Default::default()
            })
            .collect(),
        ..Default::default()
    }
}

const QUERY: &str = descriptors::STATEMENT_QUERY_RATE;
const ROW: &str = descriptors::STATEMENT_ROW_RATE;

#[test]
fn the_rates_come_from_the_peer() {
    let p = peer(&[(QUERY, "100"), (ROW, "1"), ("class=price\nname=other", "5")]);
    assert_eq!(
        Rates::from_peer(&p),
        Some(Rates {
            query_mu: 100,
            row_mu: 1
        })
    );
    assert_eq!(Rates::from_peer(&peer(&[(QUERY, "100")])), None);
    assert_eq!(Rates::from_peer(&peer(&[(QUERY, "x"), (ROW, "1")])), None);
    assert_eq!(Rates::from_peer(&Peer::default()), None);
}

#[test]
fn the_maximum_cost_follows_the_doc() {
    let rates = Rates {
        query_mu: 100,
        row_mu: 1,
    };
    // 4 rows, 16 hops: 15 reads of 104.
    assert_eq!(request().max_mu_needed(&rates), 15 * 104);
    // A head only read has no row.
    let mut r = request();
    r.from_seq = 0;
    r.to_seq = 0;
    assert_eq!(r.max_mu_needed(&rates), 15 * 100);
    // 1 and 2 hops are one read.
    r.remaining_hops = 1;
    assert_eq!(r.max_mu_needed(&rates), 100);
    r.remaining_hops = 2;
    assert_eq!(r.max_mu_needed(&rates), 100);
    r.remaining_hops = 3;
    assert_eq!(r.max_mu_needed(&rates), 200);
    // An open range is the limit of the node.
    let mut r = request();
    r.to_seq = 0;
    r.remaining_hops = 2;
    assert_eq!(r.max_mu_needed(&rates), 100 + 1000);
    // A range above the limit is the limit.
    r.from_seq = 1;
    r.to_seq = 5000;
    assert_eq!(r.max_mu_needed(&rates), 100 + 1000);
}

#[test]
fn the_request_is_built_with_all_the_fields() {
    let m = request().to_proto();
    assert_eq!(
        m,
        BalanceStatementRequest {
            token: "parent-token-1".into(),
            from_seq: 1,
            to_seq: 4,
            instance_ref: to_hash(CHILD),
            policies: vec![statement::remaining_hops(16)],
        }
    );
    let mut bad = request();
    bad.instance_ref = "not a ref".into();
    assert!(matches!(bad.check(), Err(StatementError::BadRequest(_))));
    let mut bad = request();
    bad.remaining_hops = 0;
    assert!(matches!(bad.check(), Err(StatementError::BadRequest(_))));
    let mut bad = request();
    bad.from_seq = 5;
    bad.to_seq = 2;
    assert!(matches!(bad.check(), Err(StatementError::BadRequest(_))));
}

/// `s` signed by SEED, with its movements written after the other fields, each as the
/// bytes that `raw` gives for it (the canonical encoding, or with more fields).
fn signed_with_raw_movements(
    s: &BalanceStatement,
    raw: impl Fn(usize, &celaut_proto::celaut::BalanceMovement) -> Vec<u8>,
) -> Signed {
    use prost::encoding::{encode_key, encode_varint, WireType};
    let mut content = BalanceStatement {
        movements: vec![],
        ..s.clone()
    }
    .encode_to_vec();
    for (i, m) in s.movements.iter().enumerate() {
        let bytes = raw(i, m);
        encode_key(8, WireType::LengthDelimited, &mut content);
        encode_varint(bytes.len() as u64, &mut content);
        content.extend(bytes);
    }
    let body = service_library::signing::body_with_seed(&SEED, "celaut.BalanceStatement", content)
        .unwrap();
    service_library::signing::sign_body(&SEED, body.encode_to_vec()).unwrap()
}

#[test]
fn the_movements_are_read_from_their_exact_bytes() {
    // The movements after the other fields: another order of the statement, the same bytes
    // for each movement, so the same hashes. It verifies.
    let s = signed_with_raw_movements(&unsigned(), |_, m| m.encode_to_vec());
    let v = statement::verify(&request(), PEER_ID, &s, None, NOW).unwrap();
    assert_eq!(v.movements.len(), 4);
    assert_eq!(
        statement::exact_movements(&s).unwrap(),
        unsigned().movements
    );
}

#[test]
fn a_movement_with_a_field_that_this_library_does_not_know_is_refused() {
    // Field 99 (varint 1) in the second movement: nodo hashes it, prost drops it.
    let s = signed_with_raw_movements(&unsigned(), |i, m| {
        let mut bytes = m.encode_to_vec();
        if i == 1 {
            bytes.extend([0x98, 0x06, 0x01]);
        }
        bytes
    });
    let error = statement::verify(&request(), PEER_ID, &s, None, NOW).unwrap_err();
    assert!(error.may_have_charged());
    let text = error.to_string();
    assert!(
        text.contains("movement 1") && text.contains("does not know"),
        "{text}"
    );
    assert!(statement::exact_movements(&s).is_err());
}

/// The movement `m` with `extra` at the end of its `Amount` (field 3), in field order.
fn with_extra_in_amount(m: &celaut_proto::celaut::BalanceMovement, extra: &[u8]) -> Vec<u8> {
    use celaut_proto::celaut::BalanceMovement;
    use prost::encoding::{encode_key, encode_varint, WireType};
    let mut amount = m.amount.clone().unwrap_or_default().encode_to_vec();
    amount.extend(extra);
    let mut bytes = BalanceMovement {
        seq: m.seq,
        ts: m.ts,
        ..Default::default()
    }
    .encode_to_vec();
    encode_key(3, WireType::LengthDelimited, &mut bytes);
    encode_varint(amount.len() as u64, &mut bytes);
    bytes.extend(amount);
    bytes.extend(
        BalanceMovement {
            seq: 0,
            ts: 0,
            amount: None,
            ..m.clone()
        }
        .encode_to_vec(),
    );
    bytes
}

#[test]
fn a_movement_with_an_unknown_field_inside_its_amount_is_refused() {
    // Written field by field with nothing more, the movement is its canonical encoding.
    let m = &unsigned().movements[0];
    assert_eq!(with_extra_in_amount(m, &[]), m.encode_to_vec());
    // Field 2 (varint 1) inside the `Amount` of the first movement.
    let s = signed_with_raw_movements(&unsigned(), |i, m| match i {
        0 => with_extra_in_amount(m, &[0x10, 0x01]),
        _ => m.encode_to_vec(),
    });
    let error = statement::verify(&request(), PEER_ID, &s, None, NOW).unwrap_err();
    assert!(error.to_string().contains("movement 0"), "{error}");
}
