//! Execution receipts (nodo#419, `nodo:docs/EXECUTION_RECEIPTS.md`): what a node signs
//! about one execution that it runs. The client keeps them as evidence against the node.
//!
//! A receipt is a `Signed` (REASON 6.2) of one of these messages:
//!
//! - `celaut.StartReceipt`: in `ServiceInstance.receipt`. It names the service, a salted
//!   digest of the environment variables that the service got, what the start charged,
//!   and what the node reserved.
//! - `celaut.TunnelCheckpoint`: on a `ServiceTunnel` stream (index 2), from time to time.
//!   It gives the counters and two hash chains of the stream: the messages into the
//!   instance, and the messages out of it. The last one of a stream has `close`. A stream
//!   that the caller cancels gets no close, and that is not a fault.
//!
//! The checkpoints of `Observe` (`celaut.observe.ObserveCheckpoint`) are in an extension
//! that this library does not read yet.
//!
//! This is a port of `nodo:src/identity/execution_receipt.py`. The node signs the exact
//! bytes of a `Signed.Body` ([`crate::signing`]); the canonical text of the environment
//! variables ([`envs_digest`]) and the step of a chain ([`chain_link`]) are the texts of
//! the celaut-gateway layer. Every hash of a receipt is Blake2b-256, and its `Hash.type`
//! is the digest of the empty input.

use std::collections::{BTreeMap, BTreeSet};

use blake2::digest::consts::U32;
use blake2::{Blake2b, Digest};
use celaut_proto::celaut::observe::ObserveCheckpoint;
use celaut_proto::celaut::{BytesKeyValue, Hash, Signed, StartReceipt, TunnelCheckpoint};

use crate::schema::Schema;

/// The names of the kinds of a receipt, for a reader (not fields of the wire).
pub const KIND_START: &str = "start";
pub const KIND_CHECKPOINT: &str = "checkpoint";
pub const KIND_CLOSE: &str = "close";

/// The plane of a checkpoint of a tunnel.
pub const PLANE_TUNNEL: &str = "tunnel";
/// The plane of a checkpoint of an `Observe` stream.
pub const PLANE_OBSERVE: &str = "observe";

/// All the billed bytes of one tunnel, and nothing else of the instance. A
/// `TunnelCheckpoint` has no coverage field: a tunnel always covers this.
pub const COVERAGE_CLIENT_TUNNEL: &str = "client-tunnel";
/// An `Observe` stream that sees each packet of the instance (`capture_mode` `pcap`).
pub const COVERAGE_TAP: &str = "instance-tap";
/// An `Observe` stream that sees only the counters of the instance.
pub const COVERAGE_COUNTERS: &str = "counters-only";
/// The coverages of a checkpoint of an `Observe` stream
/// (`execution_receipt.PLANE_COVERAGES[PLANE_OBSERVE]`).
pub const OBSERVE_COVERAGES: [&str; 2] = [COVERAGE_TAP, COVERAGE_COUNTERS];

/// The chain of the messages into the instance (from the caller to the service).
pub const DIRECTION_IN: &str = "in";
/// The chain of the messages out of the instance (from the service to the caller).
pub const DIRECTION_OUT: &str = "out";

/// The head of a chain with no event.
pub const CHAIN_GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// The name that the node takes out of the environment variables before it starts the
/// service. It names the instance; it is not a variable of the service.
pub const RESERVED_ENV: &str = "__nodo_instance_name";

/// The length of `envs_salt` (`execution_receipt.ENVS_SALT_BYTES`). A verifier refuses
/// another length: nothing separates the salt from the canonical text.
pub const ENVS_SALT_BYTES: usize = 16;

/// The length of the `session` of a checkpoint (`execution_receipt.SESSION_BYTES`).
pub const SESSION_BYTES: usize = 16;

const DIGEST_HEX_LEN: usize = 64;

fn blake2b_256(data: &[u8]) -> [u8; 32] {
    let mut hasher = Blake2b::<U32>::new();
    hasher.update(data);
    hasher.finalize().into()
}

/// Blake2b-256 of `data`, in lowercase hex.
pub fn blake2b_256_hex(data: &[u8]) -> String {
    hex::encode(blake2b_256(data))
}

/// The lowercase hex of the UTF-8 of `text`; empty for an empty text.
pub(crate) fn hex_text(text: &str) -> String {
    hex::encode(text.as_bytes())
}

/// Lowercase hex, an even number of digits, and `len` digits if given.
pub(crate) fn is_hex(value: &str, len: Option<usize>) -> bool {
    len.is_none_or(|n| value.len() == n)
        && value.len().is_multiple_of(2)
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// `normalize_public_key_hex`: the one spelling of a public key (64 lowercase hex
/// digits), or `None` if `text` is not a key.
pub fn normalize_key(text: &str) -> Option<String> {
    let key = text.trim().to_ascii_lowercase();
    is_hex(&key, Some(DIGEST_HEX_LEN)).then_some(key)
}

// ─── The parts of a receipt ───────────────────────────────────────────────

/// `blake2b_256(UTF-8(token) || the 32 bytes of the key)`, lowercase hex: how a receipt
/// names an execution. The key is the raw bytes, not its hex text, so the spelling of
/// the hex does not change the name. `None` if `peer_id` is not a key.
pub fn execution_name(token: &str, peer_id: &str) -> Option<String> {
    let key = hex::decode(normalize_key(peer_id)?).ok()?;
    let mut data = token.as_bytes().to_vec();
    data.extend_from_slice(&key);
    Some(blake2b_256_hex(&data))
}

/// The prefix of the name of an execution that is named by an `instance_ref`
/// (`execution_receipt.EXECUTION_REF_PREFIX`).
pub const EXECUTION_REF_PREFIX: &str = "celaut-execution-ref:";

/// `blake2b_256("celaut-execution-ref:" + instance_ref || the 32 bytes of the key)`, lowercase
/// hex: the name of an execution in the receipts of a `DescendantTunnel` (nodo#631). The caller
/// holds the token of an ancestor and the `instance_ref` of the descendant, never the token of
/// the descendant, so the name comes from the `instance_ref`. The prefix keeps it apart from
/// the name of a token. `None` if `peer_id` is not a key.
pub fn execution_name_by_ref(instance_ref: &str, peer_id: &str) -> Option<String> {
    let key = hex::decode(normalize_key(peer_id)?).ok()?;
    let mut data = format!("{EXECUTION_REF_PREFIX}{instance_ref}").into_bytes();
    data.extend_from_slice(&key);
    Some(blake2b_256_hex(&data))
}

/// Where an environment variable came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    /// The caller sent it. Today every variable is this.
    Client,
    /// The node added it.
    Node,
}

impl Origin {
    fn text(self) -> &'static str {
        match self {
            Origin::Client => "client",
            Origin::Node => "node",
        }
    }
}

/// The environment variables that the service gets from these entries of
/// `Configuration.environment_variables`, as the node reads them (`keyvalue.to_dict`):
/// the last entry of a name wins, an entry with no value has the empty value, and the
/// reserved instance name is not a variable.
pub fn service_envs(entries: &[BytesKeyValue]) -> BTreeMap<String, Vec<u8>> {
    let mut envs: BTreeMap<String, Vec<u8>> = entries
        .iter()
        .map(|e| (e.key.clone(), e.value.clone().unwrap_or_default()))
        .collect();
    envs.remove(RESERVED_ENV);
    envs
}

/// The canonical text of an environment-variable map: one entry per variable,
/// `origin "~" hex(UTF-8(name)) "~" hex(value)`, sorted by the UTF-8 of the name,
/// joined by `/`. `value` is the raw bytes, never a decoded text. Every variable has
/// the origin [`Origin::Client`] unless `origins` gives another one.
pub fn canonical_envs(
    envs: &BTreeMap<String, Vec<u8>>,
    origins: &BTreeMap<String, Origin>,
) -> String {
    // A BTreeMap of String is in the order of the UTF-8 bytes.
    envs.iter()
        .map(|(name, value)| {
            let origin = origins.get(name).copied().unwrap_or(Origin::Client);
            format!(
                "{}~{}~{}",
                origin.text(),
                hex_text(name),
                hex::encode(value)
            )
        })
        .collect::<Vec<_>>()
        .join("/")
}

/// `blake2b_256(salt || UTF-8(canonical_envs))`, lowercase hex.
///
/// The salt is always [`ENVS_SALT_BYTES`] long, and a verifier must refuse another
/// length ([`envs_match`]): nothing separates the salt from the text, so a longer salt
/// could hold the first entries of the map and open the digest with fewer.
pub fn envs_digest(
    envs: &BTreeMap<String, Vec<u8>>,
    salt: &[u8],
    origins: &BTreeMap<String, Origin>,
) -> String {
    let mut data = salt.to_vec();
    data.extend_from_slice(canonical_envs(envs, origins).as_bytes());
    blake2b_256_hex(&data)
}

/// The Blake2b-256 of one payload, in hex.
pub fn payload_digest(payload: &[u8]) -> String {
    blake2b_256_hex(payload)
}

/// The head of a chain after one more event:
/// `blake2b_256(UTF-8(prev "|" seq "|" direction "|" length "|" payload_digest))`.
/// `seq` counts the events of that chain from 1.
pub fn chain_link(prev: &str, seq: u64, direction: &str, length: u64, digest: &str) -> String {
    blake2b_256_hex(format!("{prev}|{seq}|{direction}|{length}|{digest}").as_bytes())
}

/// One hash chain of a stream: the count of events, their bytes and the head.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Chain {
    pub events: u64,
    pub bytes: u64,
    pub head: String,
}

impl Default for Chain {
    fn default() -> Self {
        Chain {
            events: 0,
            bytes: 0,
            head: CHAIN_GENESIS.to_string(),
        }
    }
}

impl Chain {
    /// Add one message of `direction`.
    pub fn push(&mut self, direction: &str, payload: &[u8]) {
        let length = payload.len() as u64;
        self.events += 1;
        self.bytes += length;
        self.head = chain_link(
            &self.head,
            self.events,
            direction,
            length,
            &payload_digest(payload),
        );
    }
}

/// `replay_chain`: the chain of `direction` over these payloads, in their order.
pub fn replay_chain<'a>(payloads: impl IntoIterator<Item = &'a [u8]>, direction: &str) -> Chain {
    let mut chain = Chain::default();
    for payload in payloads {
        chain.push(direction, payload);
    }
    chain
}

/// The value of a Blake2b-256 `Hash` in lowercase hex; empty for another type or length
/// (`execution_receipt.hash_hex`).
pub fn hash_hex(value: &Option<Hash>) -> String {
    match value {
        Some(h) if h.r#type == blake2b_256(b"") && h.value.len() == 32 => hex::encode(&h.value),
        _ => String::new(),
    }
}

/// Blake2b-256 of the signed bytes (`Signed.body`), lowercase hex: one receipt, one digest
/// (`execution_receipt.receipt_digest`).
pub fn receipt_digest(receipt: &Signed) -> String {
    blake2b_256_hex(&receipt.body)
}

/// The three messages that a receipt can hold. The `context` of the body names
/// the type ([`type_of`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReceiptType {
    /// `celaut.StartReceipt`: `ServiceInstance.receipt`.
    Start,
    /// `celaut.TunnelCheckpoint`: index 2 of `ServiceTunnel`.
    Tunnel,
    /// `celaut.observe.ObserveCheckpoint`: an event of kind `receipt` of an `Observe` stream.
    Observe,
}

impl ReceiptType {
    /// The full name of the type of the content (`execution_receipt.START_TYPE`,
    /// `TUNNEL_TYPE`, `OBSERVE_TYPE`).
    pub fn type_name(self) -> &'static str {
        match self {
            ReceiptType::Start => StartReceipt::TYPE,
            ReceiptType::Tunnel => TunnelCheckpoint::TYPE,
            ReceiptType::Observe => ObserveCheckpoint::TYPE,
        }
    }
}

/// The type of a receipt whose body is `body`: the one whose schema is its `context`
/// (`execution_receipt._type_of`). `None` for another context.
fn type_of_body(body: &celaut_proto::celaut::signed::Body) -> Option<ReceiptType> {
    [
        ReceiptType::Start,
        ReceiptType::Tunnel,
        ReceiptType::Observe,
    ]
    .into_iter()
    .find(|t| crate::schema::is_schema_of(body.context.as_ref(), t.type_name()))
}

/// The type of `receipt`, by the `context` of its body, with no check of the signature
/// (`execution_receipt._type_of`). `None` if the body does not parse or names no receipt.
pub fn type_of(receipt: &Signed) -> Option<ReceiptType> {
    use prost::Message;
    type_of_body(&celaut_proto::celaut::signed::Body::decode(receipt.body.as_slice()).ok()?)
}

/// What a reader takes from a receipt, before or after it checks it
/// (`execution_receipt.Receipt`). Hashes are lowercase hex (empty when the hash is not
/// Blake2b-256), and `mu_charged` is -1 when its text is not an integer.
#[derive(Debug, Clone, PartialEq)]
pub struct Receipt {
    pub signed: Signed,
    /// The signer of the body, in lowercase hex: the `peer_id` of the node.
    pub peer_id: String,
    /// [`KIND_START`], [`KIND_CHECKPOINT`] or [`KIND_CLOSE`].
    pub kind: &'static str,
    /// Empty for a start.
    pub plane: &'static str,
    pub execution_name: String,
    pub ts: u64,
    /// The session of the stream, in lowercase hex. Empty for a start.
    pub session: String,
    pub seq: u64,
    pub port: u32,
    pub in_events: u64,
    pub in_bytes: u64,
    pub in_head: String,
    pub out_events: u64,
    pub out_bytes: u64,
    pub out_head: String,
    pub mu_charged: i128,
    /// [`COVERAGE_CLIENT_TUNNEL`] for a tunnel; the field of an `ObserveCheckpoint`.
    pub coverage: String,
    /// Empty but for an `ObserveCheckpoint`.
    pub capture_mode: String,
    /// Empty but for an `ObserveCheckpoint`.
    pub degraded_reason: String,
    /// The content of a start receipt.
    pub start: Option<StartReceipt>,
    /// The content of a checkpoint of a tunnel.
    pub checkpoint: Option<TunnelCheckpoint>,
    /// The content of a checkpoint of an `Observe` stream.
    pub observe: Option<ObserveCheckpoint>,
}

/// The integer of an `Amount.n` of a receipt by the one rule of nodo (`integer_text`,
/// unsigned), and -1 when the text is not an integer (`execution_receipt._int`).
fn int_of(text: &str) -> i128 {
    let canonical = text == "0"
        || (!text.is_empty() && !text.starts_with('0') && text.bytes().all(|b| b.is_ascii_digit()));
    if canonical {
        text.parse().unwrap_or(-1)
    } else {
        -1
    }
}

/// The fields of `receipt`, with no check of the signature (`execution_receipt.read`). The
/// type is the one that the `context` of the body names ([`type_of`]). `None` if the body or
/// the content does not parse, or if the context is not the schema of a receipt.
pub fn read(receipt: &Signed) -> Option<Receipt> {
    use prost::Message;
    let body = celaut_proto::celaut::signed::Body::decode(receipt.body.as_slice()).ok()?;
    let kind = type_of_body(&body)?;
    let peer_id = hex::encode(&body.signer);
    let empty = Receipt {
        signed: receipt.clone(),
        peer_id,
        kind: KIND_START,
        plane: "",
        execution_name: String::new(),
        ts: 0,
        session: String::new(),
        seq: 0,
        port: 0,
        in_events: 0,
        in_bytes: 0,
        in_head: String::new(),
        out_events: 0,
        out_bytes: 0,
        out_head: String::new(),
        mu_charged: 0,
        coverage: String::new(),
        capture_mode: String::new(),
        degraded_reason: String::new(),
        start: None,
        checkpoint: None,
        observe: None,
    };
    let chain = |e: &Option<celaut_proto::celaut::EventChain>| {
        e.as_ref()
            .map(|e| (e.events, e.bytes, hash_hex(&e.head)))
            .unwrap_or_default()
    };
    match kind {
        ReceiptType::Start => {
            let c = StartReceipt::decode(body.content.as_slice()).ok()?;
            Some(Receipt {
                execution_name: hash_hex(&c.execution_name),
                ts: c.ts,
                start: Some(c),
                ..empty
            })
        }
        ReceiptType::Tunnel => {
            let c = TunnelCheckpoint::decode(body.content.as_slice()).ok()?;
            let (in_events, in_bytes, in_head) = chain(&c.into_instance);
            let (out_events, out_bytes, out_head) = chain(&c.from_instance);
            Some(Receipt {
                kind: if c.close { KIND_CLOSE } else { KIND_CHECKPOINT },
                plane: PLANE_TUNNEL,
                execution_name: hash_hex(&c.execution_name),
                ts: c.ts,
                session: hex::encode(&c.session),
                seq: c.seq,
                port: c.port,
                in_events,
                in_bytes,
                in_head,
                out_events,
                out_bytes,
                out_head,
                mu_charged: int_of(c.mu_charged.as_ref().map_or("", |a| a.n.as_str())),
                coverage: COVERAGE_CLIENT_TUNNEL.to_string(),
                checkpoint: Some(c),
                ..empty
            })
        }
        ReceiptType::Observe => {
            let c = ObserveCheckpoint::decode(body.content.as_slice()).ok()?;
            let (in_events, in_bytes, in_head) = chain(&c.into_instance);
            let (out_events, out_bytes, out_head) = chain(&c.from_instance);
            Some(Receipt {
                kind: if c.close { KIND_CLOSE } else { KIND_CHECKPOINT },
                plane: PLANE_OBSERVE,
                execution_name: hash_hex(&c.execution_name),
                ts: c.ts,
                session: hex::encode(&c.session),
                seq: c.seq,
                in_events,
                in_bytes,
                in_head,
                out_events,
                out_bytes,
                out_head,
                coverage: c.coverage.clone(),
                capture_mode: c.capture_mode.clone(),
                degraded_reason: c.degraded_reason.clone(),
                observe: Some(c),
                ..empty
            })
        }
    }
}

/// The shape of a receipt (`execution_receipt._shape`).
fn shape(r: &Receipt) -> Vec<String> {
    let mut found = Vec::new();
    if r.execution_name.is_empty() {
        found.push("execution_name is not a Blake2b-256 hash".to_string());
    }
    if let Some(c) = &r.start {
        if c.service_id
            .as_ref()
            .is_none_or(|s| s.r#type.is_empty() || s.value.is_empty())
        {
            found.push("a start receipt needs service_id".to_string());
        }
        if hash_hex(&c.envs_digest).is_empty() {
            found.push("envs_digest is not a Blake2b-256 hash".to_string());
        }
        let mu = c.initial_mu.as_ref().map_or("", |a| a.n.as_str());
        if mu.is_empty() || int_of(mu) < 0 {
            found.push("initial_mu is not a decimal amount of 0 or more".to_string());
        }
        return found;
    }
    if r.session.len() != 2 * SESSION_BYTES {
        found.push(format!("session is not {SESSION_BYTES} bytes"));
    }
    if r.seq < 1 {
        found.push("seq is not 1 or more".to_string());
    }
    if r.in_head.is_empty() || r.out_head.is_empty() {
        found.push("a checkpoint needs the head of each chain, as Blake2b-256 hashes".to_string());
    }
    if let Some(c) = &r.checkpoint {
        if r.port == 0 {
            found.push("a tunnel checkpoint needs its port".to_string());
        }
        if c.mu_charged.as_ref().is_none_or(|a| a.n.is_empty()) || r.mu_charged < 0 {
            found.push("mu_charged is not a decimal amount of 0 or more".to_string());
        }
    } else {
        if !OBSERVE_COVERAGES.contains(&r.coverage.as_str()) {
            found.push(format!(
                "coverage {} is not one of {}",
                py_repr(&r.coverage),
                OBSERVE_COVERAGES.join(", ")
            ));
        }
        if r.capture_mode.is_empty() {
            found.push("an observe checkpoint needs capture_mode".to_string());
        } else if r.coverage == COVERAGE_TAP && r.capture_mode != "pcap" {
            found.push(format!("coverage {COVERAGE_TAP} needs capture_mode pcap"));
        }
    }
    found
}

/// `repr(text)` of Python for a text of a message (`{x!r}` in `execution_receipt._shape`):
/// single quotes unless the text has one and no double quote; `\\`, the quote, `\n`, `\r`,
/// `\t` and the other control characters (below 0x20, and 0x7f to 0x9f) as `\x..`.
fn py_repr(text: &str) -> String {
    let quote = if text.contains('\'') && !text.contains('"') {
        '"'
    } else {
        '\''
    };
    let mut out = String::from(quote);
    for c in text.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c == quote => {
                out.push('\\');
                out.push(c);
            }
            c if (c as u32) < 0x20 || (0x7f..0xa0).contains(&(c as u32)) => {
                out.push_str(&format!("\\x{:02x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push(quote);
    out
}

/// Why `receipt` is not a valid receipt; empty when it is
/// (`execution_receipt.problems`).
///
/// `peer_id`, if given, is the node that the receipt must be from. `token`, if given, is
/// the token that the client holds: the name must be the one that it gives.
/// `instance_ref`, if given, is the descendant of a descendant `TunnelRequest`
/// ([`execution_name_by_ref`], nodo#631).
pub fn problems(
    receipt: &Signed,
    peer_id: Option<&str>,
    token: Option<&str>,
    instance_ref: Option<&str>,
) -> Vec<String> {
    let (Some(r), Some(kind)) = (read(receipt), type_of(receipt)) else {
        return vec![
            "not a Signed StartReceipt, TunnelCheckpoint or ObserveCheckpoint".to_string(),
        ];
    };
    let mut found = shape(&r);
    if crate::signing::open(receipt, kind.type_name()).is_none() {
        found.push("the signature does not verify".to_string());
    }
    if let Some(expected) = peer_id {
        if normalize_key(expected).as_deref() != Some(r.peer_id.as_str()) {
            found.push("the signer is not the expected node".to_string());
        }
    }
    if let Some(token) = token {
        if found.is_empty()
            && execution_name(token, &r.peer_id).as_deref() != Some(r.execution_name.as_str())
        {
            found.push("execution_name is not the name of this token on this node".to_string());
        }
    }
    if let Some(instance_ref) = instance_ref {
        if found.is_empty()
            && execution_name_by_ref(instance_ref, &r.peer_id).as_deref()
                != Some(r.execution_name.as_str())
        {
            found.push(
                "execution_name is not the name of this instance_ref on this node".to_string(),
            );
        }
    }
    found
}

/// Whether `receipt` is a valid receipt (`execution_receipt.verify`).
pub fn verify(receipt: &Signed, peer_id: Option<&str>, token: Option<&str>) -> bool {
    problems(receipt, peer_id, token, None).is_empty()
}

/// Whether `envs` is the map that the start receipt names, with the salt of the start
/// (`ServiceInstance.envs_salt`): `execution_receipt.envs_match`. A salt of another length
/// than [`ENVS_SALT_BYTES`] never matches. This only compares the digest: check the
/// signature with [`verify`].
pub fn envs_match(
    receipt: &Signed,
    envs: &BTreeMap<String, Vec<u8>>,
    salt: &[u8],
    origins: &BTreeMap<String, Origin>,
) -> bool {
    let Some(start) = read(receipt).and_then(|r| r.start) else {
        return false;
    };
    salt.len() == ENVS_SALT_BYTES
        && envs_digest(envs, salt, origins) == hash_hex(&start.envs_digest)
}

// ─── A set of receipts ────────────────────────────────────────────────────

/// One stream in a [`SequenceReport`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamSummary {
    pub plane: String,
    pub port: u32,
    pub coverage: String,
    pub last_seq: u64,
    pub closed: bool,
    pub in_events: u64,
    pub in_bytes: u64,
    pub out_events: u64,
    pub out_bytes: u64,
    pub mu_charged: String,
}

/// What [`check_sequence`] finds in a set of receipts of one execution.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SequenceReport {
    /// The problems of each receipt, in the order of the set.
    pub receipts: Vec<Vec<String>>,
    /// Two valid receipts for the same thing (the start of a name, or one `seq` of one
    /// stream) with different content: the node signed two stories.
    pub contradictions: Vec<String>,
    /// What a valid set cannot have.
    pub errors: Vec<String>,
    /// Missing `seq` ranges, `(session, from, to)`. Not an error.
    pub gaps: Vec<(String, u64, u64)>,
    /// Per stream: its last seq, and whether a close came.
    pub streams: BTreeMap<String, StreamSummary>,
    pub valid: bool,
}

/// `check_sequence`: check a set of receipts of one execution, as a client keeps them.
/// The type of each receipt is the one that its context names ([`type_of`]).
pub fn check_sequence(
    receipts: &[Signed],
    peer_id: Option<&str>,
    token: Option<&str>,
) -> SequenceReport {
    let mut report = SequenceReport::default();
    let mut valid: Vec<Receipt> = Vec::new();
    for signed in receipts {
        let found = problems(signed, peer_id, token, None);
        if found.is_empty() {
            if let Some(r) = read(signed) {
                valid.push(r);
            }
        }
        report.receipts.push(found);
    }
    if valid
        .iter()
        .map(|r| &r.peer_id)
        .collect::<BTreeSet<_>>()
        .len()
        > 1
    {
        report
            .errors
            .push("the receipts are signed by more than one node".into());
    }
    if valid
        .iter()
        .map(|r| &r.execution_name)
        .collect::<BTreeSet<_>>()
        .len()
        > 1
    {
        report
            .errors
            .push("the receipts name more than one execution".into());
    }

    let mut seen: BTreeMap<(String, String, bool, String, u64), String> = BTreeMap::new();
    for r in &valid {
        let key = (
            r.peer_id.clone(),
            r.execution_name.clone(),
            r.kind == KIND_START,
            r.session.clone(),
            r.seq,
        );
        let digest = receipt_digest(&r.signed);
        match seen.get(&key) {
            Some(first) if *first != digest => report.contradictions.push(format!(
                "two receipts for {} {} seq {} with different content",
                r.kind, r.session, r.seq
            )),
            Some(_) => {}
            None => {
                seen.insert(key, digest);
            }
        }
    }

    let mut sessions: BTreeMap<String, Vec<&Receipt>> = BTreeMap::new();
    for r in &valid {
        if r.kind != KIND_START {
            sessions.entry(r.session.clone()).or_default().push(r);
        }
    }
    for (session, mut items) in sessions {
        items.sort_by_key(|r| r.seq);
        let Some(last) = items.last().copied() else {
            continue;
        };
        let close = items.iter().find(|r| r.kind == KIND_CLOSE);
        if close.is_some_and(|c| c.seq != last.seq) {
            report
                .errors
                .push(format!("stream {session}: a checkpoint after its close"));
        }
        if items
            .iter()
            .map(|r| (r.plane, r.port, r.coverage.as_str()))
            .collect::<BTreeSet<_>>()
            .len()
            > 1
        {
            report
                .errors
                .push(format!("stream {session}: plane, port or coverage changes"));
        }
        let mut expected = 1u64;
        let mut previous: Option<&Receipt> = None;
        for r in &items {
            if r.seq > expected {
                report.gaps.push((session.clone(), expected, r.seq - 1));
            }
            expected = r.seq + 1;
            if let Some(p) = previous {
                if p.seq != r.seq {
                    if r.in_events < p.in_events
                        || r.in_bytes < p.in_bytes
                        || r.out_events < p.out_events
                        || r.out_bytes < p.out_bytes
                    {
                        report.errors.push(format!(
                            "stream {session}: a counter goes down at seq {}",
                            r.seq
                        ));
                    }
                    if r.mu_charged < p.mu_charged {
                        report.errors.push(format!(
                            "stream {session}: the charge goes down at seq {}",
                            r.seq
                        ));
                    }
                    if (r.in_events == p.in_events && r.in_head != p.in_head)
                        || (r.out_events == p.out_events && r.out_head != p.out_head)
                    {
                        report.errors.push(format!(
                            "stream {session}: a head changes with no new event at seq {}",
                            r.seq
                        ));
                    }
                }
            }
            previous = Some(r);
        }
        report.streams.insert(
            session,
            StreamSummary {
                plane: last.plane.to_string(),
                port: last.port,
                coverage: last.coverage.clone(),
                last_seq: last.seq,
                closed: close.is_some(),
                in_events: last.in_events,
                in_bytes: last.in_bytes,
                out_events: last.out_events,
                out_bytes: last.out_bytes,
                mu_charged: last.mu_charged.to_string(),
            },
        );
    }
    report.valid = !receipts.is_empty()
        && report.receipts.iter().all(Vec::is_empty)
        && report.errors.is_empty()
        && report.contradictions.is_empty();
    report
}

/// What is wrong with the start receipt of an instance that this service started.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StartFault {
    /// The receipt does not verify: the signature, the shape, the node or the token.
    Invalid { reason: String },
    /// The service of the receipt is not the service that was asked for.
    Service,
    /// The digest of the environment variables is not the one of the variables sent.
    Envs,
    /// The node signed a start amount that is not the one that was asked for.
    Amount { signed: String, asked: String },
}

impl std::fmt::Display for StartFault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            StartFault::Invalid { reason } => write!(f, "the receipt is invalid: {reason}"),
            StartFault::Service => write!(f, "the receipt is for another service"),
            StartFault::Envs => write!(f, "the receipt has the digest of other variables"),
            StartFault::Amount { signed, asked } => {
                write!(
                    f,
                    "the receipt has the amount {signed}, and {asked} was asked"
                )
            }
        }
    }
}

/// Check the start receipt of an instance: signed by the node `peer_id` (when it is known;
/// `None` checks the signature of the key that the receipt carries, which proves only that
/// some key signed it), named by `token`, for the service `service_id`, with the digest of
/// the variables `envs` that were sent and the salt `envs_salt` of the answer
/// (`ServiceInstance.envs_salt`), and, if a start balance was asked, that amount. An empty
/// list means that the receipt is good.
pub fn check_start(
    receipt: &Signed,
    envs_salt: &[u8],
    peer_id: Option<&str>,
    token: &str,
    service_id: &[u8; 32],
    envs: &[BytesKeyValue],
    initial_mu: Option<&str>,
) -> Vec<StartFault> {
    let faults: Vec<StartFault> = problems(receipt, peer_id, Some(token), None)
        .into_iter()
        .map(|reason| StartFault::Invalid { reason })
        .collect();
    if !faults.is_empty() {
        return faults;
    }
    let Some(start) = read(receipt).and_then(|r| r.start) else {
        return vec![StartFault::Invalid {
            reason: "not a start receipt".to_string(),
        }];
    };
    let mut faults = Vec::new();
    if start
        .service_id
        .as_ref()
        .is_none_or(|s| s.r#type != crate::gateway::SHA3_256_TYPE || s.value != service_id)
    {
        faults.push(StartFault::Service);
    }
    if !envs_match(
        receipt,
        &service_envs(envs),
        envs_salt,
        &BTreeMap::<String, Origin>::new(),
    ) {
        faults.push(StartFault::Envs);
    }
    let signed = start
        .initial_mu
        .as_ref()
        .map(|a| a.n.clone())
        .unwrap_or_default();
    if let Some(asked) = initial_mu.filter(|a| !a.is_empty()) {
        if signed != asked {
            faults.push(StartFault::Amount {
                signed,
                asked: asked.to_string(),
            });
        }
    }
    faults
}

#[cfg(test)]
mod tests {
    //! The parts of the vectors of `nodo:tests/identity/test_execution_receipt.py`
    //! (nodo#593) that the receipts of nodo c2a61f6f keep: the name of an execution, the
    //! environment variables and the chains. The receipts are signed here with the key
    //! `000102..1f` (`crate::signing::seal`).
    //! The signed receipts of nodo c2a61f6f (`tests/data/node_receipts.json`) are read in
    //! `tests/node_vectors.rs`.

    use super::*;
    use crate::gateway::SHA3_256_TYPE;
    use celaut_proto::celaut::{Amount, EventChain};
    use prost::Message;

    const KEY: [u8; 32] = [
        0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24,
        25, 26, 27, 28, 29, 30, 31,
    ];
    const TOKEN: &str = "instance-token-for-vectors";
    /// SHA3-256 of "service".
    const SERVICE_VALUE: &str = "63e5b5a4137cfa77cb9d10adae081d0df082a826d8441721460d5933f5800056";
    const SALT: [u8; 16] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
    const INITIAL_MU: &str = "12345678";
    const TS: u64 = 1798329600;
    const SESSION: &str = "00112233445566778899aabbccddeeff";

    const PEER_ID: &str = "03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8";
    const EXECUTION_NAME: &str = "b08b762433f9c582f3347fbe192e523260278d24533a94e1972fbcddba42158a";
    const CANONICAL_ENVS: &str = "client~41~31/client~42~ff00";
    const ENVS_DIGEST: &str = "e684ff3022c2a14c62addd0129cd4a5d3dc95b2d13a924ce4fc57aa7e9842a45";
    const IN_HEAD: &str = "4cc36e6c5ce771828a06755610180b0db14686b7b88ec9aca2d94dc67cb82b58";
    const OUT_HEAD: &str = "721ba2dbda02e1f8d3f9bf151175163f77ece18af91d85a2357a438d36f2ed85";

    fn envs() -> BTreeMap<String, Vec<u8>> {
        BTreeMap::from([
            ("B".to_string(), vec![0xff, 0x00]),
            ("A".to_string(), b"1".to_vec()),
        ])
    }

    fn no_origins() -> BTreeMap<String, Origin> {
        BTreeMap::new()
    }

    /// A Blake2b-256 digest in hex as a `Hash` (`execution_receipt.as_hash`).
    fn as_hash(hex_digest: &str) -> Option<Hash> {
        Some(Hash {
            r#type: blake2b_256(b"").to_vec(),
            value: hex::decode(hex_digest).unwrap(),
        })
    }

    fn seal<M: crate::schema::Schema>(content: &M) -> Signed {
        crate::signing::seal(&KEY, M::TYPE, content.encode_to_vec()).unwrap()
    }

    fn start_content() -> StartReceipt {
        StartReceipt {
            ts: TS,
            execution_name: as_hash(&execution_name(TOKEN, PEER_ID).unwrap()),
            service_id: Some(Hash {
                r#type: SHA3_256_TYPE.to_vec(),
                value: hex::decode(SERVICE_VALUE).unwrap(),
            }),
            envs_digest: as_hash(&envs_digest(&envs(), &SALT, &no_origins())),
            initial_mu: Some(Amount {
                n: INITIAL_MU.into(),
            }),
            ..Default::default()
        }
    }

    fn start() -> Signed {
        seal(&start_content())
    }

    fn chain(c: &Chain) -> Option<EventChain> {
        Some(EventChain {
            events: c.events,
            bytes: c.bytes,
            head: as_hash(&c.head),
        })
    }

    fn checkpoint_content(
        close: bool,
        seq: u64,
        ins: &[&[u8]],
        outs: &[&[u8]],
        mu: &str,
    ) -> TunnelCheckpoint {
        let i = replay_chain(ins.iter().copied(), DIRECTION_IN);
        let o = replay_chain(outs.iter().copied(), DIRECTION_OUT);
        TunnelCheckpoint {
            ts: TS,
            execution_name: as_hash(&execution_name(TOKEN, PEER_ID).unwrap()),
            session: hex::decode(SESSION).unwrap(),
            port: 8080,
            seq,
            close,
            into_instance: chain(&i),
            from_instance: chain(&o),
            mu_charged: Some(Amount { n: mu.into() }),
        }
    }

    /// A tunnel checkpoint after "ping" in, "pong" and "!" out, charged `mu`.
    fn checkpoint_with(close: bool, seq: u64, ins: &[&[u8]], outs: &[&[u8]], mu: &str) -> Signed {
        seal(&checkpoint_content(close, seq, ins, outs, mu))
    }

    fn checkpoint() -> Signed {
        checkpoint_with(false, 1, &[b"ping"], &[b"pong", b"!"], "7")
    }

    fn tunnel(signed: &Signed) -> Receipt {
        read(signed).unwrap()
    }

    #[test]
    fn the_key_of_the_vectors() {
        assert_eq!(read(&start()).unwrap().peer_id, PEER_ID);
        // The type is the one that the context names, and no other context is a receipt.
        assert_eq!(type_of(&start()), Some(ReceiptType::Start));
        let peer = crate::signing::seal(&KEY, "celaut.Peer", start_content().encode_to_vec());
        assert_eq!(read(&peer.unwrap()), None);
    }

    #[test]
    fn the_execution_name_is_blake2b_of_the_token_and_the_raw_key() {
        assert_eq!(execution_name(TOKEN, PEER_ID).unwrap(), EXECUTION_NAME);
        // The spelling of the key does not change the name.
        assert_eq!(
            execution_name(TOKEN, &PEER_ID.to_uppercase()).unwrap(),
            EXECUTION_NAME
        );
        assert_eq!(execution_name(TOKEN, "not-a-key"), None);
    }

    #[test]
    fn the_envs() {
        assert_eq!(canonical_envs(&envs(), &no_origins()), CANONICAL_ENVS);
        assert_eq!(envs_digest(&envs(), &SALT, &no_origins()), ENVS_DIGEST);
        let mut data = SALT.to_vec();
        data.extend_from_slice(CANONICAL_ENVS.as_bytes());
        assert_eq!(blake2b_256_hex(&data), ENVS_DIGEST);
    }

    #[test]
    fn the_start_receipt() {
        let r = start();
        assert_eq!(
            problems(&r, Some(PEER_ID), Some(TOKEN), None),
            Vec::<String>::new()
        );
        assert_eq!(receipt_digest(&r), blake2b_256_hex(&r.body));
    }

    #[test]
    fn the_checkpoint_receipt() {
        let r = checkpoint();
        assert_eq!(tunnel(&r).in_head, IN_HEAD);
        assert_eq!(tunnel(&r).out_head, OUT_HEAD);
        assert_eq!(tunnel(&r).kind, KIND_CHECKPOINT);
        assert!(verify(&r, None, Some(TOKEN)));
    }

    #[test]
    fn the_chain_heads_by_hand() {
        let ping = blake2b_256_hex(b"ping");
        let text = format!("{CHAIN_GENESIS}|1|in|4|{ping}");
        assert_eq!(blake2b_256_hex(text.as_bytes()), IN_HEAD);
    }

    #[test]
    fn the_digest_reads_raw_bytes_and_the_salt_and_origin_count() {
        let one = |v: &[u8]| BTreeMap::from([("K".to_string(), v.to_vec())]);
        assert_ne!(
            envs_digest(&one(b"\xff"), &SALT, &no_origins()),
            envs_digest(&one(b"\xfe"), &SALT, &no_origins())
        );
        let base = envs_digest(&envs(), &SALT, &no_origins());
        assert_ne!(base, envs_digest(&envs(), &[0u8; 16], &no_origins()));
        let node = BTreeMap::from([("A".to_string(), Origin::Node)]);
        assert_ne!(base, envs_digest(&envs(), &SALT, &node));
        assert_eq!(canonical_envs(&BTreeMap::new(), &no_origins()), "");
        assert_eq!(
            envs_digest(&BTreeMap::new(), &SALT, &no_origins()),
            blake2b_256_hex(&SALT)
        );
    }

    #[test]
    fn the_service_envs_are_those_that_the_node_reads() {
        let kv = |k: &str, v: Option<&[u8]>| BytesKeyValue {
            key: k.into(),
            value: v.map(<[u8]>::to_vec),
        };
        let envs = service_envs(&[
            kv("B", Some(b"old")),
            kv(RESERVED_ENV, Some(b"name")),
            kv("A", Some(b"1")),
            kv("B", Some(&[0xff, 0x00])),
            kv("E", None),
        ]);
        let mut expected = super::tests::envs();
        expected.insert("E".into(), Vec::new());
        assert_eq!(envs, expected);
    }

    /// The node signs the exact bytes of the body: a change of a field of the content
    /// under the same signature does not verify (`TamperTests`).
    #[test]
    fn each_signed_field_is_covered() {
        type Change<T> = fn(&mut T);
        let resign = |signed: &Signed, content: Vec<u8>| {
            let mut body =
                celaut_proto::celaut::signed::Body::decode(signed.body.as_slice()).unwrap();
            body.content = content;
            Signed {
                body: body.encode_to_vec(),
                signature: signed.signature.clone(),
            }
        };
        let start_changes: [(&str, Change<StartReceipt>); 5] = [
            ("execution_name", |r| {
                r.execution_name.as_mut().unwrap().value[0] ^= 1
            }),
            ("ts", |r| r.ts += 1),
            ("service_id", |r| {
                r.service_id.as_mut().unwrap().value.push(b'x')
            }),
            ("envs_digest", |r| {
                r.envs_digest.as_mut().unwrap().value[0] ^= 1
            }),
            ("initial_mu", |r| {
                r.initial_mu = Some(Amount {
                    n: "12345679".into(),
                })
            }),
        ];
        for (field, change) in start_changes {
            let mut c = start_content();
            change(&mut c);
            let r = resign(&start(), c.encode_to_vec());
            assert!(!verify(&r, None, None), "{field}");
        }
        let checkpoint_changes: [(&str, Change<TunnelCheckpoint>); 6] = [
            ("session", |r| r.session[0] ^= 1),
            ("port", |r| r.port += 1),
            ("seq", |r| r.seq += 1),
            ("close", |r| r.close = !r.close),
            ("into_instance", |r| {
                r.into_instance.as_mut().unwrap().bytes += 1
            }),
            ("mu_charged", |r| {
                r.mu_charged = Some(Amount { n: "8".into() })
            }),
        ];
        for (field, change) in checkpoint_changes {
            let mut c = checkpoint_content(false, 1, &[b"ping"], &[b"pong", b"!"], "7");
            change(&mut c);
            let r = resign(&checkpoint(), c.encode_to_vec());
            assert!(!verify(&r, None, None), "{field}");
        }
        // Not signed: the salt, which is outside the receipt (`ServiceInstance`).
        let r = start();
        assert!(envs_match(&r, &envs(), &SALT, &no_origins()));
        let mut other = SALT;
        other[0] ^= 1;
        assert!(verify(&r, None, None));
        assert!(!envs_match(&r, &envs(), &other, &no_origins()));
    }

    /// Final review of nodo#593: nothing separates the salt from the text, so a salt
    /// that holds the first entry opens the same digest with the rest of the map only.
    #[test]
    fn a_longer_salt_cannot_open_the_envs_with_fewer_variables() {
        let r = start();
        assert!(envs_match(&r, &envs(), &SALT, &no_origins()));
        let mut rest = envs();
        let (first, value) = rest.pop_first().unwrap();
        let mut long_salt = SALT.to_vec();
        let one = BTreeMap::from([(first, value)]);
        long_salt.extend_from_slice(format!("{}/", canonical_envs(&one, &no_origins())).as_bytes());
        // The digest alone has two readings...
        assert_eq!(envs_digest(&rest, &long_salt, &no_origins()), ENVS_DIGEST);
        // ...so the check refuses any salt that is not 16 bytes.
        assert!(!envs_match(&r, &rest, &long_salt, &no_origins()));
    }

    #[test]
    fn envs_match_needs_the_right_map_and_a_start() {
        let r = start();
        let mut more = envs();
        more.insert("extra".into(), b"1".to_vec());
        assert!(!envs_match(&r, &more, &SALT, &no_origins()));
        assert!(!envs_match(&checkpoint(), &envs(), &SALT, &no_origins()));
    }

    #[test]
    fn a_signature_of_other_bytes_does_not_verify() {
        let good = start();
        assert!(verify(&good, None, None));
        for signature in [
            [good.signature.clone(), vec![0]].concat(),
            good.signature[..63].to_vec(),
            Vec::new(),
        ] {
            let r = Signed {
                body: good.body.clone(),
                signature,
            };
            assert!(problems(&r, None, None, None)
                .contains(&"the signature does not verify".to_string()));
        }
    }

    #[test]
    fn the_wrong_token_node_or_key() {
        let r = start();
        assert!(!verify(&r, None, Some("another-token")));
        let other_peer = crate::signing::sign(&[0u8; 32], "").unwrap().0;
        assert!(!verify(&r, Some(&other_peer), None));
        // Signed by another key under the signer of this body.
        let pair = ring::signature::Ed25519KeyPair::from_seed_unchecked(&[0u8; 32]).unwrap();
        let forged = Signed {
            body: r.body.clone(),
            signature: pair.sign(&r.body).as_ref().to_vec(),
        };
        assert!(problems(&forged, None, None, None)
            .contains(&"the signature does not verify".to_string()));
        // A scheme that this code does not verify.
        let mut body = celaut_proto::celaut::signed::Body::decode(r.body.as_slice()).unwrap();
        body.scheme.as_mut().unwrap().formal = b"algorithm=other".to_vec();
        let body = body.encode_to_vec();
        let pair = ring::signature::Ed25519KeyPair::from_seed_unchecked(&KEY).unwrap();
        let other_scheme = Signed {
            signature: pair.sign(&body).as_ref().to_vec(),
            body,
        };
        assert!(!verify(&other_scheme, None, None));
    }

    #[test]
    fn the_shapes() {
        let start_refused = |c: StartReceipt, expected: &str| {
            let found = problems(&seal(&c), None, None, None);
            assert!(
                found.iter().any(|p| p.contains(expected)),
                "{expected}: {found:?}"
            );
        };
        let tunnel_refused = |c: TunnelCheckpoint, expected: &str| {
            let found = problems(&seal(&c), None, None, None);
            assert!(
                found.iter().any(|p| p.contains(expected)),
                "{expected}: {found:?}"
            );
        };
        let mut c = start_content();
        c.service_id.as_mut().unwrap().r#type.clear();
        start_refused(c, "a start receipt needs service_id");
        let mut c = start_content();
        c.initial_mu = Some(Amount { n: "007".into() });
        start_refused(c, "initial_mu is not a decimal amount");
        let cp = || checkpoint_content(false, 1, &[b"ping"], &[b"pong"], "7");
        let mut c = cp();
        c.mu_charged = None;
        tunnel_refused(c, "mu_charged is not a decimal amount of 0 or more");
        let mut c = cp();
        c.port = 0;
        tunnel_refused(c, "a tunnel checkpoint needs its port");
        let mut c = cp();
        c.session.pop();
        tunnel_refused(c, "session is not 16 bytes");
        let mut c = cp();
        c.seq = 0;
        tunnel_refused(c, "seq is not 1 or more");
    }

    #[test]
    fn a_client_rebuilds_each_chain_from_its_own_messages() {
        let sent: [&[u8]; 3] = [b"a", b"bb", b"ccc"];
        let big = vec![b'x'; 70000];
        let got: [&[u8]; 2] = [&big, b"y"];
        let i = replay_chain(sent, DIRECTION_IN);
        assert_eq!((i.events, i.bytes), (3, 6));
        let o = replay_chain(got, DIRECTION_OUT);
        assert_eq!((o.events, o.bytes), (2, 70001));
        // Dropping, moving or adding an event, or another direction, changes the head.
        let head = replay_chain([b"1" as &[u8], b"2", b"3"], DIRECTION_IN).head;
        for changed in [
            vec![b"1" as &[u8], b"3"],
            vec![b"2", b"1", b"3"],
            vec![b"1", b"2", b"3", b"4"],
        ] {
            assert_ne!(replay_chain(changed, DIRECTION_IN).head, head);
        }
        assert_ne!(
            replay_chain([b"1" as &[u8], b"2", b"3"], DIRECTION_OUT).head,
            head
        );
        assert_eq!(Chain::default().head, CHAIN_GENESIS);
    }

    #[test]
    fn a_set_of_receipts() {
        let ins: [&[u8]; 3] = [b"m", b"m", b"m"];
        let stream: Vec<Signed> = (1..=3)
            .map(|n| checkpoint_with(false, n, &ins[..n as usize], &[], &(n - 1).to_string()))
            .chain([checkpoint_with(true, 4, &ins, &[], "3")])
            .collect();
        let mut all = vec![start()];
        all.extend(stream.clone());
        let report = check_sequence(&all, Some(PEER_ID), Some(TOKEN));
        assert!(report.valid, "{report:?}");
        let s = &report.streams[SESSION];
        assert!(s.closed);
        assert_eq!(s.last_seq, 4);

        // Two signed receipts for one seq: the node lied.
        let mut forged = checkpoint_content(false, 2, &ins[..2], &[], "1");
        forged.into_instance.as_mut().unwrap().bytes += 100;
        forged.into_instance.as_mut().unwrap().events += 1;
        let mut set = stream.clone();
        set.push(seal(&forged));
        let report = check_sequence(&set, None, None);
        assert_eq!(report.contradictions.len(), 1);
        assert!(!report.valid);

        // A gap is not an error.
        let report = check_sequence(
            &[stream[0].clone(), stream[2].clone(), stream[3].clone()],
            None,
            None,
        );
        assert_eq!(report.gaps, vec![(SESSION.to_string(), 2, 2)]);
        assert!(report.valid);

        // A counter that goes down.
        let mut down = stream[..3].to_vec();
        let mut c = checkpoint_content(false, 3, &ins, &[], "2");
        c.into_instance.as_mut().unwrap().bytes = 0;
        down[2] = seal(&c);
        assert!(check_sequence(&down, None, None)
            .errors
            .iter()
            .any(|e| e.contains("goes down")));

        // A changed stored receipt.
        let mut changed = stream.clone();
        changed[1].body.push(0);
        let report = check_sequence(&changed, None, None);
        assert!(!report.valid);
        assert!(!report.receipts[1].is_empty());
        assert!(!check_sequence(&[], None, None).valid);
    }

    fn sent_envs() -> Vec<BytesKeyValue> {
        envs()
            .into_iter()
            .map(|(key, value)| BytesKeyValue {
                key,
                value: Some(value),
            })
            .collect()
    }

    fn service_id() -> [u8; 32] {
        hex::decode(SERVICE_VALUE).unwrap().try_into().unwrap()
    }

    #[test]
    fn a_good_start_receipt_has_no_faults() {
        let faults = check_start(
            &start(),
            &SALT,
            Some(PEER_ID),
            TOKEN,
            &service_id(),
            &sent_envs(),
            Some(INITIAL_MU),
        );
        assert_eq!(faults, vec![]);
    }

    #[test]
    fn a_start_receipt_of_a_service_with_a_policy_in_init_verifies() {
        use celaut_proto::celaut::service::container::Init;
        use celaut_proto::celaut::service::Container;
        use celaut_proto::celaut::{Descriptor, Policy, Service};
        let service = Service {
            container: Some(Container {
                init: Some(Init {
                    entry_path: vec!["run".into()],
                    policies: vec![Policy {
                        descriptor: Some(Descriptor {
                            tags: vec!["demo".into()],
                            prose: "A setting for the test.".into(),
                            formal: b"demo.setting".to_vec(),
                        }),
                        value: b"1".to_vec(),
                    }],
                }),
                ..Default::default()
            }),
            ..Default::default()
        };
        let bytes = service.encode_to_vec();
        assert_eq!(Service::decode(bytes.as_slice()).unwrap(), service);
        let id: [u8; 32] = bee_rpc::hash::HashAlgorithm::Sha3_256
            .digest(&bytes)
            .try_into()
            .unwrap();
        let mut c = start_content();
        c.service_id = Some(Hash {
            r#type: SHA3_256_TYPE.to_vec(),
            value: id.to_vec(),
        });
        let r = seal(&c);
        let faults = check_start(
            &r,
            &SALT,
            Some(PEER_ID),
            TOKEN,
            &id,
            &sent_envs(),
            Some(INITIAL_MU),
        );
        assert_eq!(faults, vec![]);
    }

    #[test]
    fn a_start_receipt_for_another_service_or_variables_or_amount_is_a_fault() {
        let faults = check_start(
            &start(),
            &SALT,
            Some(PEER_ID),
            TOKEN,
            &[9; 32],
            &[BytesKeyValue {
                key: "A".into(),
                value: Some(b"2".to_vec()),
            }],
            Some("1"),
        );
        assert!(faults.contains(&StartFault::Service));
        assert!(faults.contains(&StartFault::Envs));
        assert!(faults
            .iter()
            .any(|f| matches!(f, StartFault::Amount { .. })));
    }

    #[test]
    fn a_receipt_of_another_token_or_node_is_invalid() {
        let other_token = check_start(
            &start(),
            &SALT,
            Some(PEER_ID),
            "other",
            &service_id(),
            &sent_envs(),
            None,
        );
        assert!(matches!(other_token[0], StartFault::Invalid { .. }));
        let other_node = check_start(
            &start(),
            &SALT,
            Some(&"ab".repeat(32)),
            TOKEN,
            &service_id(),
            &sent_envs(),
            None,
        );
        assert!(matches!(other_node[0], StartFault::Invalid { .. }));
    }

    #[test]
    fn a_checkpoint_is_not_a_start_receipt() {
        let cp = checkpoint_with(false, 1, &[b"ping"], &[b"pong"], "7");
        let faults = check_start(
            &cp,
            &SALT,
            Some(PEER_ID),
            TOKEN,
            &service_id(),
            &sent_envs(),
            None,
        );
        assert!(!faults.is_empty());
    }
}
