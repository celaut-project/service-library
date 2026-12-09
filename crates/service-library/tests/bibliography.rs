//! The bibliography of a signed receipt, statement and fault evidence: complete, or left out
//! by the writer (REASON 2.9; the owner applies to these messages the rule of a Peer, nodo#702).
//!
//! `tests/data/node_bibliography.json` is made by `tests/data/gen_node_vectors.py`
//! (`bibliography_forms`) with nodo c2a61f6f. Each message is in three forms:
//! - `complete`: `signed.wrap_with`, with the whole bibliography of `signed.body_for`;
//! - `omitted`: the same body with no bibliography, signed by the writer: it verifies, and its
//!   hash is the hash of that other body;
//! - `stripped`: the bibliography taken out of the complete body, with its signature kept: the
//!   signed hash cannot be verified without the whole bibliography, and nodo refuses it
//!   (`signed.open_signed` gives None, `fault_proofs.check` proves nothing).

use celaut_proto::celaut::signed::Body;
use celaut_proto::celaut::{BalanceStatement, Signed, StartReceipt};
use prost::Message;
use serde_json::Value;
use service_library::schema::Schema;
use service_library::signing::{self, SignedFault};
use service_library::{receipt, reputation, statement};

const SEED: [u8; 32] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25,
    26, 27, 28, 29, 30, 31,
];
const FORMS: [&str; 3] = ["complete", "omitted", "stripped"];

fn forms() -> Value {
    serde_json::from_str(include_str!("data/node_bibliography.json")).unwrap()
}

fn bytes(v: &Value) -> Vec<u8> {
    hex::decode(v["bytes"].as_str().unwrap()).unwrap()
}

fn signed(v: &Value) -> Signed {
    Signed::decode(bytes(v).as_slice()).unwrap()
}

fn entries(s: &Signed) -> usize {
    Body::decode(s.body.as_slice()).unwrap().bibliography.len()
}

fn peer_id() -> String {
    signing::sign(&SEED, "").unwrap().0
}

/// The outcome that each form must give: the complete and the omitted bibliography verify,
/// the stripped one is not verifiable.
fn expected(form: &str) -> Result<(), SignedFault> {
    match form {
        "stripped" => Err(SignedFault::NotVerifiable),
        _ => Ok(()),
    }
}

#[test]
fn the_fixtures_hold_a_whole_bibliography_and_none() {
    let v = forms();
    for kind in ["receipt", "statement"] {
        let complete = signed(&v["complete"][kind]);
        assert!(entries(&complete) > 0, "{kind}");
        for form in ["omitted", "stripped"] {
            assert_eq!(entries(&signed(&v[form][kind])), 0, "{kind} {form}");
        }
    }
}

#[test]
fn a_receipt_verifies_with_its_bibliography_complete_or_left_out() {
    let v = forms();
    let peer = peer_id();
    for form in FORMS {
        let case = &v[form]["receipt"];
        let s = signed(case);
        assert_eq!(entries(&s), case["entries"].as_u64().unwrap() as usize);
        assert_eq!(signing::check(&s).map(|_| ()), expected(form), "{form}");
        assert_eq!(
            signing::open(&s, StartReceipt::TYPE).is_some(),
            case["opens"].as_bool().unwrap(),
            "{form}"
        );
        // The digest is over the body as given: computed in each form, as nodo computes it.
        assert_eq!(
            receipt::receipt_digest(&s),
            case["digest"].as_str().unwrap(),
            "{form}"
        );
        let nodo: Vec<String> = serde_json::from_value(case["problems"].clone()).unwrap();
        assert_eq!(
            receipt::problems(&s, Some(&peer), None, None),
            nodo,
            "{form}"
        );
    }
    // Left out by the writer, the body is another body with another hash.
    assert_ne!(
        v["complete"]["receipt"]["digest"],
        v["omitted"]["receipt"]["digest"]
    );
}

/// To write the hash of nodo, the writer holds the whole bibliography (`signed.body_for`);
/// with none, it writes the body that leaves it out.
#[test]
fn the_writer_with_the_whole_bibliography_writes_the_body_of_nodo() {
    let v = forms();
    let complete = signed(&v["complete"]["receipt"]);
    let body = Body::decode(complete.body.as_slice()).unwrap();
    let whole = signing::body_with_bibliography(
        &SEED,
        StartReceipt::TYPE,
        body.content.clone(),
        body.bibliography.clone(),
    )
    .unwrap();
    let ours = signing::sign_body(&SEED, whole.encode_to_vec()).unwrap();
    assert_eq!(ours, complete);
    let left_out = signing::body_with_seed(&SEED, StartReceipt::TYPE, body.content).unwrap();
    let ours = signing::sign_body(&SEED, left_out.encode_to_vec()).unwrap();
    assert_eq!(ours, signed(&v["omitted"]["receipt"]));
}

#[test]
fn a_statement_verifies_with_its_bibliography_complete_or_left_out() {
    let v = forms();
    let peer = peer_id();
    for form in FORMS {
        let case = &v[form]["statement"];
        let s = signed(case);
        assert_eq!(entries(&s), case["entries"].as_u64().unwrap() as usize);
        assert_eq!(signing::check(&s).map(|_| ()), expected(form), "{form}");
        assert_eq!(
            statement::open_statement(&s, &peer).is_some(),
            case["opens"].as_bool().unwrap(),
            "{form}"
        );
        assert_eq!(
            statement::signature_verifies(&s, &peer),
            case["verifies"].as_bool().unwrap(),
            "{form}"
        );
        let page = signing::content::<BalanceStatement>(&s).unwrap();
        let request = statement::StatementRequest {
            token: String::new(),
            instance_ref: String::new(),
            from_seq: 1,
            to_seq: page.head_seq,
            remaining_hops: 0,
        };
        let now = i64::try_from(page.ts).unwrap();
        let result = statement::verify(&request, &peer, &s, None, now);
        match form {
            "stripped" => {
                let e = result.unwrap_err().to_string();
                assert!(e.contains("signature"), "{e}");
            }
            _ => assert!(result.is_ok(), "{form}: {result:?}"),
        }
    }
}

#[test]
fn an_evidence_is_digested_as_given_and_its_messages_verify_as_nodo_says() {
    let v = forms();
    for form in FORMS {
        let case = &v[form]["evidence"];
        let (e, digest) = reputation::read_evidence(&bytes(case)).unwrap();
        assert_eq!(digest, case["digest"].as_str().unwrap(), "{form}");
        assert_eq!(reputation::evidence_digest(&e), digest, "{form}");
        // nodo proves the fault with the complete and the omitted messages, and nothing with
        // a message that does not verify.
        let all_verify = e.evidence.iter().all(|m| signing::check(m).is_ok());
        assert_eq!(all_verify, case["proven"].as_bool().unwrap(), "{form}");
        for m in &e.evidence {
            assert_eq!(signing::check(m).map(|_| ()), expected(form), "{form}");
        }
    }
    let digests: Vec<&str> = FORMS
        .iter()
        .map(|f| v[*f]["evidence"]["digest"].as_str().unwrap())
        .collect();
    assert!(digests[0] != digests[1] && digests[1] != digests[2]);
}
