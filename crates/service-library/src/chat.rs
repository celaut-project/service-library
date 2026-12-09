//! The entries of the chat of a node (`celaut.chat.Chat`, `contract/extensions/chat.proto`)
//! and their check (nodo c2a61f6f `src/identity/chat_signature.py`).
//!
//! A node signs each message that it keeps as a `Signed` `ChatEntry` (`ChatAck.entry`,
//! `ChatThread.entries`). A reader takes an entry only when the node of the connection
//! signed it for the client that asks ([`open_entry`]): the signature verifies as a
//! `celaut.chat.ChatEntry`, the signer is the node, and the `client_ref` of the entry is the
//! one of the client. The entry stands for the client by `client_ref` ([`client_ref`]),
//! never by its `client_id`, which is a credential.

use blake2::digest::consts::U32;
use blake2::{Blake2b, Digest};
use celaut_proto::celaut::chat::{ChatEntry, ChatThread};
use celaut_proto::celaut::Signed;

use crate::receipt::normalize_key;
use crate::signing::{self, SignedFault};

/// The prefix of the hash of a client (`chat_signature._CLIENT_REF_PREFIX`).
const CLIENT_REF_PREFIX: &str = "celaut-chat-client:";

/// The hash that stands for `client_id` in a signed entry (`chat_signature.client_ref`):
/// Blake2b-256, lowercase hex, of `celaut-chat-client:` followed by the `client_id`.
pub fn client_ref(client_id: &str) -> String {
    let mut hasher = Blake2b::<U32>::new();
    hasher.update(CLIENT_REF_PREFIX.as_bytes());
    hasher.update(client_id.as_bytes());
    hex::encode(hasher.finalize())
}

/// Why a `Signed` is not an entry of the node for the client ([`open_entry`]). nodo gives
/// `None` for each one (`chat_signature.open_entry`); this library tells them apart.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EntryFault {
    /// The signature does not verify ([`signing::check`]).
    #[error("the entry is not signed: {0}")]
    NotSigned(SignedFault),
    /// The signature verifies, but the context is not the schema of `celaut.chat.ChatEntry`
    /// or the content does not parse as one (`signed.open_signed`).
    #[error("the signed message is not a celaut.chat.ChatEntry")]
    NotAnEntry,
    /// Another key signed the entry: not the node of the connection.
    #[error("the entry is signed by {signer}, not by the node {peer_id}")]
    WrongSigner { signer: String, peer_id: String },
    /// The entry is of another client: its `client_ref` is not the one of the client.
    #[error("the entry is of the client {found:?}, not of {expected}")]
    WrongClient { found: String, expected: String },
}

/// The `ChatEntry` in `signed` when `peer_id` signed it for the client of `client_ref`
/// (`chat_signature.open_entry`, the same checks in the same order): the signature verifies
/// as a `celaut.chat.ChatEntry` (`signed.open_signed`), the signer is the one spelling of
/// `peer_id` (`normalize_public_key_hex`), and the value of `ChatEntry.client_ref` in hex is
/// `client_ref` (`hex_of`: the type of the hash is not read).
///
/// As nodo, it reads the content with the fields that it knows: an entry with a field that
/// this library does not know is taken, and that field is not in the `ChatEntry` given.
pub fn open_entry(
    signed: &Signed,
    client_ref: &str,
    peer_id: &str,
) -> Result<ChatEntry, EntryFault> {
    signing::check(signed).map_err(EntryFault::NotSigned)?;
    let (opened, entry) =
        signing::open_content::<ChatEntry>(signed).ok_or(EntryFault::NotAnEntry)?;
    let expected = normalize_key(peer_id).unwrap_or_default();
    if opened.signer != expected {
        return Err(EntryFault::WrongSigner {
            signer: opened.signer,
            peer_id: peer_id.to_string(),
        });
    }
    let found = entry
        .client_ref
        .as_ref()
        .map(|h| hex::encode(&h.value))
        .unwrap_or_default();
    if found != client_ref {
        return Err(EntryFault::WrongClient {
            found,
            expected: client_ref.to_string(),
        });
    }
    Ok(entry)
}

/// One entry of a thread with its check ([`open_entry`]).
#[derive(Debug, Clone, PartialEq)]
pub struct CheckedEntry {
    /// The entry as the node gave it.
    pub signed: Signed,
    /// The entry, or why it is not an entry of the node for the client.
    pub verdict: Result<ChatEntry, EntryFault>,
}

/// The answer of `GetThread` with the check of each entry ([`check_thread`]).
#[derive(Debug, Clone, PartialEq)]
pub struct CheckedThread {
    /// The node that must have signed the entries.
    pub peer_id: String,
    /// The `client_ref` of the client.
    pub client_ref: String,
    /// `ChatThread.latest`: the sequence of the last message of the client, as the node
    /// says it.
    pub latest: u64,
    /// The entries, in the order of the node.
    pub entries: Vec<CheckedEntry>,
}

/// Each entry of `thread` checked for `client_id` and the node `peer_id` ([`open_entry`]).
/// An entry that does not pass is kept with its fault: a reader sees what the node gave.
pub fn check_thread(thread: ChatThread, client_id: &str, peer_id: &str) -> CheckedThread {
    let client_ref = client_ref(client_id);
    let entries = thread
        .entries
        .into_iter()
        .map(|signed| CheckedEntry {
            verdict: open_entry(&signed, &client_ref, peer_id),
            signed,
        })
        .collect();
    CheckedThread {
        peer_id: peer_id.to_string(),
        client_ref,
        latest: thread.latest,
        entries,
    }
}
