//! The check of a chat entry against nodo c2a61f6f (`chat_signature.open_entry`).
//!
//! `tests/data/node_chat.json` is made by `tests/data/gen_node_vectors.py` (`chat_entries`):
//! entries sealed as `manager.chat` seals them, with the key `000102..1f` and a temporary data
//! directory, and the verdict of `open_entry` for the client `client-1` and that node.

use celaut_proto::celaut::chat::{ChatEntry, ChatThread};
use celaut_proto::celaut::Signed;
use prost::Message;
use serde_json::Value;
use service_library::chat::{self, EntryFault};
use service_library::signing::SignedFault;

fn vectors() -> Value {
    serde_json::from_str(include_str!("data/node_chat.json")).unwrap()
}

fn text<'a>(v: &'a Value, key: &str) -> &'a str {
    v[key].as_str().unwrap_or_else(|| panic!("no {key}"))
}

fn case<'a>(v: &'a Value, name: &str) -> &'a Value {
    v["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == name)
        .unwrap_or_else(|| panic!("no case {name}"))
}

fn signed(c: &Value) -> Signed {
    Signed::decode(hex::decode(text(c, "bytes")).unwrap().as_slice()).unwrap()
}

fn open(v: &Value, name: &str) -> Result<ChatEntry, EntryFault> {
    chat::open_entry(
        &signed(case(v, name)),
        text(v, "client_ref"),
        text(v, "peer_id"),
    )
}

#[test]
fn the_client_ref_is_the_one_of_nodo() {
    let v = vectors();
    assert_eq!(
        chat::client_ref(text(&v, "client_id")),
        text(&v, "client_ref")
    );
}

#[test]
fn each_entry_opens_as_nodo_opens_it() {
    let v = vectors();
    for c in v["cases"].as_array().unwrap() {
        let name = text(c, "name");
        let result = open(&v, name);
        assert_eq!(
            result.is_ok(),
            c["opens"].as_bool().unwrap(),
            "{name}: {result:?}"
        );
        if let Ok(entry) = result {
            assert_eq!(entry.sequence, c["sequence"].as_u64().unwrap(), "{name}");
            assert_eq!(entry.body, text(c, "body"), "{name}");
        }
    }
}

#[test]
fn the_entries_of_the_node_for_the_client_open() {
    let v = vectors();
    let first = open(&v, "first").unwrap();
    let answer = open(&v, "answer").unwrap();
    assert!(!first.from_operator && answer.from_operator);
    assert_eq!((first.sequence, answer.sequence), (1, 2));
}

#[test]
fn an_entry_of_another_key_is_refused() {
    let v = vectors();
    let e = open(&v, "wrong_signer").unwrap_err();
    assert!(
        matches!(&e, EntryFault::WrongSigner { peer_id, .. } if peer_id == text(&v, "peer_id")),
        "{e:?}"
    );
    // A peer_id that is not a key never matches a signer.
    let e = chat::open_entry(
        &signed(case(&v, "first")),
        text(&v, "client_ref"),
        "not a key",
    )
    .unwrap_err();
    assert!(matches!(e, EntryFault::WrongSigner { .. }), "{e:?}");
    // The other spelling of the key of the node is its one spelling (`normalize_public_key_hex`).
    let upper = text(&v, "peer_id").to_ascii_uppercase();
    assert!(chat::open_entry(&signed(case(&v, "first")), text(&v, "client_ref"), &upper).is_ok());
}

#[test]
fn an_entry_of_another_client_is_refused() {
    let v = vectors();
    let e = open(&v, "wrong_client_ref").unwrap_err();
    assert_eq!(
        e,
        EntryFault::WrongClient {
            found: chat::client_ref("client-2"),
            expected: text(&v, "client_ref").to_string(),
        }
    );
    // The right entry, asked for by another client.
    let e = chat::open_entry(
        &signed(case(&v, "first")),
        &chat::client_ref("client-2"),
        text(&v, "peer_id"),
    )
    .unwrap_err();
    assert!(matches!(e, EntryFault::WrongClient { .. }), "{e:?}");
}

#[test]
fn an_entry_whose_signature_does_not_verify_is_refused() {
    let v = vectors();
    assert_eq!(
        open(&v, "bad_signature").unwrap_err(),
        EntryFault::NotSigned(SignedFault::NotVerifiable)
    );
    let mut unsigned = signed(case(&v, "first"));
    unsigned.signature.clear();
    let e = chat::open_entry(&unsigned, text(&v, "client_ref"), text(&v, "peer_id"));
    assert_eq!(
        e.unwrap_err(),
        EntryFault::NotSigned(SignedFault::Unreadable)
    );
}

#[test]
fn a_signed_message_of_another_type_is_not_an_entry() {
    let v = vectors();
    assert_eq!(
        open(&v, "not_a_chat_entry").unwrap_err(),
        EntryFault::NotAnEntry
    );
}

/// nodo keeps a field that it does not know and opens the entry (protobuf keeps it, and the
/// signature covers it); this library opens it too, with the fields that it knows.
#[test]
fn an_entry_with_an_unknown_field_opens_as_in_nodo() {
    let v = vectors();
    let entry = open(&v, "unknown_field").unwrap();
    assert_eq!(entry, open(&v, "first").unwrap());
}

#[test]
fn a_thread_is_checked_entry_by_entry() {
    let v = vectors();
    let thread = ChatThread::decode(hex::decode(text(&v, "thread")).unwrap().as_slice()).unwrap();
    let checked = chat::check_thread(thread.clone(), text(&v, "client_id"), text(&v, "peer_id"));
    assert_eq!(checked.latest, 2);
    assert_eq!(checked.client_ref, text(&v, "client_ref"));
    assert!(checked.entries.iter().all(|e| e.verdict.is_ok()));
    // The same thread for another client: each entry is kept, with its fault.
    let other = chat::check_thread(thread, "client-2", text(&v, "peer_id"));
    assert_eq!(other.entries.len(), 2);
    assert!(other
        .entries
        .iter()
        .all(|e| matches!(e.verdict, Err(EntryFault::WrongClient { .. }))));
}
