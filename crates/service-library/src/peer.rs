//! The signature of a `Peer` (`GetPeerInfo`), as nodo makes and checks it
//! (`nodo:src/manager/manager.py`, `open_peer`, and `src/gateway/utils.py`, `_sign_peer`).
//!
//! A node gives its `Peer` in a `Signed`: it signs the exact bytes of the `Signed.Body`, and
//! the signer of the body is the identity of the node, its `peer_id`. The `Peer` holds no
//! key and no signature of its own, and there is no canonical digest of a `Peer` in the
//! contract: a reader verifies the bytes as they came (`src/identity/signed.py`).
//!
//! [`verify`] is the check that a node does before it registers a peer. A service that
//! reads `GetPeerInfo` ([`crate::gateway::Gateway::peer_info`]) calls it to know that the
//! rates and the identity are what the node signed.

use celaut_proto::celaut::{Peer, Signed};
use prost::Message;

use crate::schema::Schema;
use crate::signing;

/// Why a `Peer` is not accepted.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PeerFault {
    #[error("the peer is not a Signed Peer whose signature verifies")]
    Unsigned,
    #[error("the content of the Signed is not a Peer")]
    NotAPeer,
}

/// What a node checks before it registers a peer (nodo `manager.open_peer`): the `Signed`
/// verifies with a scheme that this library speaks, and its content is a `Peer`. It gives
/// the signer, which is the `peer_id`, and the `Peer`.
///
/// There is no fallback, as in `open_peer`: a `Peer` with no signature, with a signer that
/// is not one 32-byte Ed25519 key, with another scheme, or with a `context` that is not the
/// schema of `celaut.Peer` is refused ([`PeerFault::Unsigned`]), and nothing of it is read.
///
/// The bibliography is not read: it never makes a reader refuse a message (REASON 2.9), so a
/// `Peer` that names its documents by id and one that holds them both pass.
///
/// It does not judge the `ts` or the expiry of the addresses: a node keeps the last `ts`
/// that it accepted and refuses one that is not newer, and that state is the caller's.
pub fn verify(signed: &Signed) -> Result<(String, Peer), PeerFault> {
    let opened = signing::open(signed, Peer::TYPE).ok_or(PeerFault::Unsigned)?;
    let peer = Peer::decode(opened.body.content.as_slice()).map_err(|_| PeerFault::NotAPeer)?;
    Ok((opened.signer, peer))
}

/// `peer` in a `Signed` by the Ed25519 key of `seed`, as a node does (`_sign_peer`). A
/// service never signs a peer: this is for tests and tools.
pub fn sign_with_seed(peer: &Peer, seed: &[u8; 32]) -> Result<Signed, String> {
    signing::seal(seed, Peer::TYPE, peer.encode_to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;
    use celaut_proto::celaut::signed::Body;

    const SEED: [u8; 32] = [7; 32];

    fn peer() -> Peer {
        Peer {
            ts: 1_800_000_000,
            ..Default::default()
        }
    }

    #[test]
    fn a_signed_peer_verifies_and_gives_its_signer() {
        let signed = sign_with_seed(&peer(), &SEED).unwrap();
        let (signer, read) = verify(&signed).unwrap();
        assert_eq!(read, peer());
        assert_eq!(Some(signer), signing::signer_hex(&signed));
    }

    #[test]
    fn an_unsigned_peer_is_refused() {
        // The old form: the body names a signer, and there is no signature (no fallback).
        let signed = Signed {
            signature: Vec::new(),
            ..sign_with_seed(&peer(), &SEED).unwrap()
        };
        assert_eq!(verify(&signed), Err(PeerFault::Unsigned));
        // No body at all.
        assert_eq!(verify(&Signed::default()), Err(PeerFault::Unsigned));
    }

    #[test]
    fn a_peer_with_another_scheme_or_a_changed_body_is_refused() {
        let signed = sign_with_seed(&peer(), &SEED).unwrap();
        let mut body = Body::decode(signed.body.as_slice()).unwrap();
        body.scheme.as_mut().unwrap().formal = b"name=other".to_vec();
        let other = signing::sign_body(&SEED, body.encode_to_vec()).unwrap();
        assert_eq!(verify(&other), Err(PeerFault::Unsigned));

        let mut body = Body::decode(signed.body.as_slice()).unwrap();
        body.content = Peer { ts: 1, ..peer() }.encode_to_vec();
        let changed = Signed {
            body: body.encode_to_vec(),
            signature: signed.signature.clone(),
        };
        assert_eq!(verify(&changed), Err(PeerFault::Unsigned));
    }

    #[test]
    fn a_peer_with_no_context_or_another_one_is_refused() {
        let content = peer().encode_to_vec();
        let mut body = signing::body_with_seed(&SEED, Peer::TYPE, content.clone()).unwrap();
        body.context = None;
        let none = signing::sign_body(&SEED, body.encode_to_vec()).unwrap();
        assert_eq!(verify(&none), Err(PeerFault::Unsigned));

        let other = signing::seal(&SEED, "celaut.EstimatedCost", content.clone()).unwrap();
        assert_eq!(verify(&other), Err(PeerFault::Unsigned));

        // The tags of a Peer, and another formal: only the bytes of the formal count.
        let mut body = signing::body_with_seed(&SEED, Peer::TYPE, content).unwrap();
        body.context.as_mut().unwrap().formal.push(b'\n');
        let changed = signing::sign_body(&SEED, body.encode_to_vec()).unwrap();
        assert_eq!(verify(&changed), Err(PeerFault::Unsigned));
    }

    /// `tests/data/nodo_signed_peer.json`: `Peer { ts, uri }` signed by nodo dd19a1e4 with
    /// `signed.wrap_with` and the key of the seed `000102..1f` (run from the nodo checkout,
    /// protobuf < 7, `MAIN_DIR` away from the node): `seed`, `content` and `signed` in hex.
    #[test]
    fn a_peer_of_nodo_verifies_and_a_seal_here_is_the_same_bytes() {
        let v: serde_json::Value =
            serde_json::from_str(include_str!("../tests/data/nodo_signed_peer.json")).unwrap();
        let bytes = |k: &str| hex::decode(v[k].as_str().unwrap()).unwrap();
        let seed: [u8; 32] = bytes("seed").try_into().unwrap();
        let signed = Signed::decode(bytes("signed").as_slice()).unwrap();

        let (signer, read) = verify(&signed).unwrap();
        assert_eq!(signer, signing::sign(&seed, "").unwrap().0);
        assert_eq!(read.encode_to_vec(), bytes("content"));

        // Nodo writes the descriptors of the classes that its formals name (the schema and
        // the scheme) in the bibliography of the body. This library does not hold them: the
        // bibliography of nodo is given, and the same body gives the same bytes.
        let nodo_body = Body::decode(signed.body.as_slice()).unwrap();
        assert!(!nodo_body.bibliography.is_empty());
        let body = signing::body_with_bibliography(
            &seed,
            Peer::TYPE,
            bytes("content"),
            nodo_body.bibliography,
        )
        .unwrap();
        let here = signing::sign_body(&seed, body.encode_to_vec()).unwrap();
        assert_eq!(here.encode_to_vec(), bytes("signed"));

        // A seal with no bibliography is another body that verifies, and it is read the same.
        let bare = sign_with_seed(&read, &seed).unwrap();
        assert_ne!(bare, signed);
        assert_eq!(verify(&bare).unwrap(), (signer, read));
    }
}
