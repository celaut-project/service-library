//! The off-chain reputation proof of a node (`ReputationProof`, nodo#652, #677 and #699;
//! `nodo:src/reputation_system/offchain_proof.py` and `fault_proofs.py`).
//!
//! A proof holds opinions about nodes. The node signs it in a `Signed` with its identity
//! key: the signer is the publisher, and its `peer_id` is the id of the proof. It has a
//! proof of work, `pow_nonce`, which the signature covers: the work is the number of
//! leading zero bits of the Blake2b-256 of the signed bytes (`Signed.body`,
//! [`work_digest`]).
//!
//! A fault report is an opinion whose `content` is a serialized `FaultEvidence`: the
//! descriptor of the reason and the `Signed` messages of the accused.
//!
//! This module checks the signature and the work. It does not check the fault that an
//! evidence names: that is a judgement of a node.

use blake2::digest::consts::U32;
use blake2::{Blake2b, Digest};
use celaut_proto::celaut::{FaultEvidence, ReputationProof, Signed};
use prost::Message;

use crate::schema::Schema;
use crate::signing;

/// The most bits of work that a node looks for (`MAX_POW_BITS`).
pub const MAX_POW_BITS: u32 = 32;

fn blake2b_256(data: &[u8]) -> [u8; 32] {
    let mut hasher = Blake2b::<U32>::new();
    hasher.update(data);
    hasher.finalize().into()
}

/// The digest of a `FaultEvidence` (`fault_proofs.digest`): Blake2b-256 hex of its
/// canonical encoding. The signed messages are bytes that do not change, so two copies of
/// the same evidence have the same digest.
///
/// This is for an evidence that was built here. An evidence that came as bytes (the
/// `content` of an opinion) is read with [`read_evidence`], which refuses fields that this
/// library does not know.
///
/// The writer of each `Signed` message selects its bibliography and may leave it out
/// (REASON 2.9, as a Peer, nodo#702). The digest is over the bytes as given, so an evidence
/// whose messages carry the whole bibliography and one whose messages were signed with none
/// are two evidences with two digests, and both are proven the same way. A message whose
/// bibliography was taken out after it was signed does not verify
/// ([`signing::SignedFault::NotVerifiable`]): nodo `fault_proofs.check` proves nothing with it.
pub fn evidence_digest(e: &FaultEvidence) -> String {
    hex::encode(blake2b_256(&e.encode_to_vec()))
}

/// A `FaultEvidence` from its bytes (the `content` of a fault report) and its digest
/// ([`evidence_digest`], `fault_proofs.digest`). nodo digests the encoding of the evidence
/// that it parsed, with the fields that it does not know; prost drops them, so an evidence
/// with such a field is refused ([`signing::ExactFault::NotCanonical`]), not digested
/// differently.
pub fn read_evidence(bytes: &[u8]) -> Result<(FaultEvidence, String), signing::ExactFault> {
    let evidence = signing::decode_exact::<FaultEvidence>(bytes)?;
    Ok((evidence, hex::encode(blake2b_256(bytes))))
}

/// The number of leading zero bits of `raw` (`offchain_proof.zero_bits`).
pub fn zero_bits(raw: &[u8]) -> u32 {
    let mut bits = 0;
    for b in raw {
        if *b == 0 {
            bits += 8;
        } else {
            return bits + b.leading_zeros();
        }
    }
    bits
}

/// The hash of the signed bytes whose leading zero bits are the work of a proof
/// (`offchain_proof.work_digest`): Blake2b-256 of the exact bytes of `Signed.body`.
pub fn work_digest(body: &[u8]) -> [u8; 32] {
    blake2b_256(body)
}

/// The work of a proof: the leading zero bits of [`work_digest`] of its signed bytes
/// (`offchain_proof.pow_bits`).
pub fn pow_bits(signed: &Signed) -> u32 {
    zero_bits(&work_digest(&signed.body))
}

/// The publisher and the `ReputationProof` of `signed`, if it verifies
/// (`offchain_proof.read` with `verify`).
pub fn verify(signed: &Signed) -> Option<(String, ReputationProof)> {
    let (opened, proof) = signing::open_content::<ReputationProof>(signed)?;
    Some((opened.signer, proof))
}

/// `proof` in a `Signed` by the Ed25519 key of `seed`, with a `pow_nonce` that gives at
/// least `bits` of work from 0 (`offchain_proof.mine` and `sign`). `bits` is at most
/// [`MAX_POW_BITS`]. A service never signs a proof: this is for tests and tools.
pub fn sign_with_seed(
    proof: &ReputationProof,
    bits: u32,
    seed: &[u8; 32],
) -> Result<Signed, String> {
    let mut proof = proof.clone();
    let mut body = signing::body_with_seed(seed, ReputationProof::TYPE, Vec::new())?;
    let mut nonce = 0u64;
    let raw = loop {
        proof.pow_nonce = nonce;
        body.content = proof.encode_to_vec();
        let raw = body.encode_to_vec();
        if zero_bits(&work_digest(&raw)) >= bits.min(MAX_POW_BITS) {
            break raw;
        }
        nonce += 1;
    };
    signing::sign_body(seed, raw)
}

#[cfg(test)]
mod tests {
    use super::*;
    use celaut_proto::celaut::Descriptor;

    fn evidence() -> FaultEvidence {
        FaultEvidence {
            reason: Some(Descriptor {
                tags: vec!["fault".to_string()],
                prose: String::new(),
                formal: b"name=fault".to_vec(),
            }),
            evidence: vec![signing::seal(&[7; 32], "celaut.Peer", b"message".to_vec()).unwrap()],
        }
    }

    #[test]
    fn an_evidence_read_from_its_bytes_has_the_digest_of_those_bytes() {
        let bytes = evidence().encode_to_vec();
        let (read, digest) = read_evidence(&bytes).unwrap();
        assert_eq!(read, evidence());
        assert_eq!(digest, evidence_digest(&evidence()));
    }

    #[test]
    fn an_evidence_with_a_field_that_this_library_does_not_know_is_refused() {
        // Field 2 is not in `FaultEvidence`: nodo digests it, prost drops it.
        let mut bytes = evidence().encode_to_vec();
        bytes.extend([0x10, 0x01]);
        assert_eq!(
            read_evidence(&bytes),
            Err(signing::ExactFault::NotCanonical)
        );
        // Field 4 (bytes) of a `Signed` inside it.
        let mut signed = evidence().evidence[0].encode_to_vec();
        signed.extend([0x22, 0x01, 0x00]);
        let mut bytes = FaultEvidence {
            evidence: vec![],
            ..evidence()
        }
        .encode_to_vec();
        prost::encoding::encode_key(3, prost::encoding::WireType::LengthDelimited, &mut bytes);
        prost::encoding::encode_varint(signed.len() as u64, &mut bytes);
        bytes.extend(signed);
        assert_eq!(
            read_evidence(&bytes),
            Err(signing::ExactFault::NotCanonical)
        );
        assert_eq!(read_evidence(b"\xff"), Err(signing::ExactFault::NotParsed));
    }
}
