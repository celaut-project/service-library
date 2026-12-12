//! The one Ed25519 check of every signed text of a node (`node_identity.verify_peer_payload`).
//!
//! A node signs the UTF-8 bytes of a text, as given (RFC 8032, pure, no context, no
//! pre-hash). The key is the `peer_id`: 64 lowercase hex digits, and the signature is 128.
//! A second spelling of the key or of the signature is never accepted: it would be a second
//! identity, or a second proof, for one node.

use celaut_proto::celaut::signed::Body;
use celaut_proto::celaut::Signed;
use prost::Message;
use ring::signature::{Ed25519KeyPair, KeyPair, UnparsedPublicKey, ED25519};

use crate::receipt::{is_hex, normalize_key};
use crate::schema::Schema;

/// Whether `signature` (128 lowercase hex digits) is the signature of `peer_id` (64
/// lowercase hex digits) over exactly `text`.
pub fn verifies(peer_id: &str, text: &str, signature: &str) -> bool {
    if normalize_key(peer_id).as_deref() != Some(peer_id) || !is_hex(signature, Some(128)) {
        return false;
    }
    let (Ok(key), Ok(signature)) = (hex::decode(peer_id), hex::decode(signature)) else {
        return false;
    };
    UnparsedPublicKey::new(&ED25519, key)
        .verify(text.as_bytes(), &signature)
        .is_ok()
}

/// Sign `text` with the Ed25519 key of `seed`, as a node does: `(peer_id, signature)`, both
/// in lowercase hex. A service never signs for a node: this is for tests and tools.
pub fn sign(seed: &[u8; 32], text: &str) -> Result<(String, String), String> {
    let pair = Ed25519KeyPair::from_seed_unchecked(seed).map_err(|e| e.to_string())?;
    let peer_id = hex::encode(pair.public_key().as_ref());
    Ok((peer_id, hex::encode(pair.sign(text.as_bytes()).as_ref())))
}

/// The formal of the signature scheme of nodo: the bytes after `=== formal` of
/// `contract/descriptors/signatures/schemes/ed25519.descriptor` (nodo dd19a1e4).
pub const SCHEME_FORMAL: &str = "algorithm=eddsa\nclass=0e5751c026e543b2e8ab2eb06099daa1d1e5df47778f7787faab45cdf12fe3a8:121c3e44a07cef79838e8b6282c385d2474dae7238022e9eff63f6f2e419db9d\ncontext=none\ncurve=edwards25519\nmessage=as-given\nname=ed25519\nprehash=none\nprivate_key_bytes=32\npublic_key_bytes=32\npublic_key_encoding=hex-lowercase\nsignature_bytes=64\nsignature_encoding=hex-lowercase\nsignature_layout=R||S\nspec=RFC8032\nvariant=pure\nverification=RFC8032-5.1.7";

/// A `Signed` that verifies: the signer (64 lowercase hex digits) and its body.
#[derive(Debug, Clone, PartialEq)]
pub struct Opened {
    /// The key that signed the body, in lowercase hex: the `peer_id` of a node.
    pub signer: String,
    /// The body, parsed from the exact bytes that were signed.
    pub body: Body,
}

/// The body of `signed`, if `signed` is a `type_name` that verifies (nodo
/// `src/identity/signed.py`: `open_signed`, with no parse of the content): the signature
/// verifies over the exact bytes of `signed.body` with the key of the body (`verify`; a
/// scheme with another formal, or with an empty one, reads as not signed), and the
/// `context` of the body is the schema of `type_name` ([`crate::schema::is_schema_of`]).
pub fn open(signed: &Signed, type_name: &str) -> Option<Opened> {
    verified(signed).filter(|o| crate::schema::is_schema_of(o.body.context.as_ref(), type_name))
}

/// Whether `signed.signature` verifies over the exact bytes of `signed.body` with the key of
/// the body, with a scheme that this library knows (`signed.py`: `verify`). It reads no
/// content: a reader takes a content only through [`open`], which also checks the context.
pub fn verify(signed: &Signed) -> bool {
    verified(signed).is_some()
}

fn verified(signed: &Signed) -> Option<Opened> {
    check(signed).ok()
}

/// Why a `Signed` does not verify ([`check`]). nodo gives `False` for each one
/// (`signed.py`: `verify`); this library tells them apart.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SignedFault {
    /// There is no body or no signature, the body does not parse, or its signer is not a
    /// key of 32 bytes.
    #[error("the message is not a signed body that this library can read")]
    Unreadable,
    /// The scheme of the body is not the one of nodo (`signed.py`: `knows_scheme`).
    #[error("the signature scheme of the body is not one that this library knows")]
    UnknownScheme,
    /// The signature does not verify over the body that the reader holds. The signature
    /// covers the whole body, its bibliography included (REASON 2.9): a body whose
    /// bibliography was left out, or changed, after it was signed is another body, and the
    /// hash that was signed cannot be verified without the whole bibliography that the writer
    /// put in it. A body that was signed with no bibliography (the writer left it out, as a
    /// Peer leaves out its documents, nodo#702) verifies.
    #[error(
        "the signature does not verify over this body: if its bibliography was left out after \
         signing, the whole bibliography is needed to verify it"
    )]
    NotVerifiable,
}

/// The signer and the body of `signed`, or why it does not verify (nodo `signed.py`:
/// `verify`, the same checks in the same order). The bibliography is not read: a body
/// verifies with the bibliography that it holds, complete or left out by the writer.
pub fn check(signed: &Signed) -> Result<Opened, SignedFault> {
    if signed.body.is_empty() || signed.signature.is_empty() {
        return Err(SignedFault::Unreadable);
    }
    let body = Body::decode(signed.body.as_slice()).map_err(|_| SignedFault::Unreadable)?;
    if body.signer.is_empty() {
        return Err(SignedFault::Unreadable);
    }
    if body.scheme.as_ref().map(|s| s.formal.as_slice()) != Some(SCHEME_FORMAL.as_bytes()) {
        return Err(SignedFault::UnknownScheme);
    }
    if body.signer.len() != 32 {
        return Err(SignedFault::Unreadable);
    }
    UnparsedPublicKey::new(&ED25519, &body.signer)
        .verify(&signed.body, &signed.signature)
        .map_err(|_| SignedFault::NotVerifiable)?;
    Ok(Opened {
        signer: hex::encode(&body.signer),
        body,
    })
}

/// The content of `signed` as an `M`, if `signed` verifies and its context is the schema of
/// `M` (nodo `signed.py`: `open_signed`). The bibliography never makes a reader refuse a
/// message (REASON 2.9), so it is not read.
pub fn open_content<M: Schema>(signed: &Signed) -> Option<(Opened, M)> {
    let opened = open(signed, M::TYPE)?;
    let content = M::decode(opened.body.content.as_slice()).ok()?;
    Some((opened, content))
}

/// The content of `signed` as an `M`, with no check of the signature (nodo `signed.py`:
/// `content`). `None` if the body or the content does not parse.
pub fn content<M: Message + Default>(signed: &Signed) -> Option<M> {
    let body = Body::decode(signed.body.as_slice()).ok()?;
    M::decode(body.content.as_slice()).ok()
}

/// Sign the bytes of `content`, a `type_name`, with the Ed25519 key of `seed` in a `Signed`
/// (nodo `signed.py`: `wrap_with`). A service never signs for a node: this is for tests and
/// tools.
pub fn seal(seed: &[u8; 32], type_name: &str, content: Vec<u8>) -> Result<Signed, String> {
    sign_body(
        seed,
        body_with_seed(seed, type_name, content)?.encode_to_vec(),
    )
}

/// The `Signed.Body` of `content`, a `type_name`, by the key of `seed`, before it is signed
/// (nodo `signed.py`: `body_for`), with the bibliography left out: the context is the schema
/// of `type_name` and the scheme is the file of ed25519 of nodo. For tests and tools.
///
/// The writer selects the bibliography (REASON 2.9) and may leave it out, as a Peer leaves out
/// its documents (nodo#702): the body is valid and verifies. It is another body than the one
/// of nodo when nodo writes entries (`body_for`: the descriptors of `contract/descriptors/`
/// that the formals of the context, of the scheme and of each `Descriptor` in the content
/// name), so its signature and its hash are other ones. To write the body of nodo, and so its
/// hash, the writer must hold that whole bibliography: [`body_with_bibliography`].
pub fn body_with_seed(seed: &[u8; 32], type_name: &str, content: Vec<u8>) -> Result<Body, String> {
    body_with_bibliography(seed, type_name, content, Vec::new())
}

/// [`body_with_seed`] with `bibliography`, the entries that the writer selects, in its order
/// (nodo `signed.py`: `body_for` with `signed_bibliography`). This library does not hold the
/// descriptors of the contract (only their formals, [`crate::descriptors`]): the caller gives
/// them. For tests and tools.
pub fn body_with_bibliography(
    seed: &[u8; 32],
    type_name: &str,
    content: Vec<u8>,
    bibliography: Vec<celaut_proto::celaut::Descriptor>,
) -> Result<Body, String> {
    let pair = Ed25519KeyPair::from_seed_unchecked(seed).map_err(|e| e.to_string())?;
    let context = crate::schema::schema(type_name)
        .ok_or_else(|| format!("this library has no schema of {type_name}"))?;
    Ok(Body {
        context: Some(context),
        signer: pair.public_key().as_ref().to_vec(),
        scheme: Some(crate::schema::signature_scheme()),
        content,
        bibliography,
    })
}

/// A `Signed` of the exact bytes `body` by the key of `seed` (nodo `signed.py`:
/// `sign_body`). For tests and tools.
pub fn sign_body(seed: &[u8; 32], body: Vec<u8>) -> Result<Signed, String> {
    let pair = Ed25519KeyPair::from_seed_unchecked(seed).map_err(|e| e.to_string())?;
    let signature = pair.sign(&body).as_ref().to_vec();
    Ok(Signed { body, signature })
}

/// The signer of `signed` in lowercase hex, with no check (nodo `signed.py`: `signer_hex`).
pub fn signer_hex(signed: &Signed) -> Option<String> {
    let body = Body::decode(signed.body.as_slice()).ok()?;
    (!body.signer.is_empty()).then(|| hex::encode(&body.signer))
}

/// Why bytes are not read as a message whose hash covers its encoding ([`decode_exact`]).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ExactFault {
    /// The bytes do not parse as the message.
    #[error("the bytes do not parse as the message")]
    NotParsed,
    /// The bytes are not the canonical encoding of the message that this library reads from
    /// them: they hold fields that it does not know, or the fields are in another layout (an
    /// order, a repeated field or a length that the canonical encoding does not write).
    #[error(
        "the bytes are not the canonical encoding of the message (fields that this library \
         does not know, or another layout): its hash cannot be computed as the node computes it"
    )]
    NotCanonical,
}

/// `M` from `bytes`, for a message whose hash is the hash of its canonical encoding.
///
/// nodo hashes `SerializeToString(deterministic=True)` of the message that it parsed
/// (`ledger.message_hash`, `fault_proofs.digest`), and protobuf keeps the fields that the
/// node does not know in that encoding; prost drops them, so the hash here would be another
/// one. Such a message is refused, not hashed differently: the bytes must be exactly the
/// encoding of the message that is read from them. The messages that are read this way
/// (`BalanceMovement`, `FaultEvidence` and the messages inside them) have no map and no
/// `oneof`, so their canonical encoding is one, here and in nodo.
pub fn decode_exact<M: Message + Default>(bytes: &[u8]) -> Result<M, ExactFault> {
    let message = M::decode(bytes).map_err(|_| ExactFault::NotParsed)?;
    if message.encoded_len() != bytes.len() || message.encode_to_vec() != bytes {
        return Err(ExactFault::NotCanonical);
    }
    Ok(message)
}
