//! The price offer that a node signs: `EstimatedCost` with `valid_until`, in a `Signed`
//! (nodo#657, `nodo:src/utils/cost_functions/signed_offer.py` and `offer_honor.py`).
//!
//! The offer is a commitment of the node. A caller that sends it back in
//! `Configuration.offer` before `valid_until` gets the price of the offer, even if the load
//! of the node moved. The node keeps no state: the offer proves itself, so a node checks that
//! it signed it, that its time is not past and that its figures are the ones that it
//! computes for the service and the resources at the load of the offer. A caller cannot
//! replay the last check (it needs the service and the pricing of the node), but it can
//! check the signature and the time, and decide not to send an offer that the node would
//! ignore ([`check`]).
//!
//! The offer travels in a `Signed` (`src/identity/signed.py`): the node signs the exact
//! bytes of its body, and a reader verifies those bytes as they came.

use std::collections::BTreeMap;

use celaut_proto::celaut::{Configuration, Descriptor, EstimatedCost, Policy, Signed};
use prost::Message;

use crate::schema::Schema;
use crate::signing;

/// Parts per million: the resolution of the load in an offer (`SCARCITY_SCALE`).
pub const SCARCITY_SCALE: u64 = 1_000_000;

/// The resources that the load of a valid offer names (`execution_cost.RESOURCES`): the
/// node ignores an offer that has no load for each of them.
pub const RESOURCES: [&str; 3] = ["cpu", "mem", "disk"];

/// `terms/promises/launch-load.descriptor` (`terms.LAUNCH_LOAD`).
const LAUNCH_LOAD: &[u8] =
    include_bytes!("../contract/descriptors/terms/promises/launch-load.descriptor");

/// The files of the resources of the load, by their name in the code
/// (`terms._LOAD_RESOURCES`), in the order of [`RESOURCES`].
const LOAD_RESOURCES: [(&str, &[u8]); 3] = [
    (
        "cpu",
        include_bytes!("../contract/descriptors/quantities/resources/cpu.descriptor"),
    ),
    (
        "mem",
        include_bytes!("../contract/descriptors/quantities/resources/memory.descriptor"),
    ),
    (
        "disk",
        include_bytes!("../contract/descriptors/quantities/resources/disk.descriptor"),
    ),
];

/// The descriptor of a vendored file of the contract (`descriptor_file.load_message`).
fn descriptor(file: &[u8]) -> Descriptor {
    crate::schema::parse(file).expect("a vendored file of the contract is a descriptor file")
}

/// The id of each resource of the load, by its name in the code (`terms._resource_ids`).
fn resource_ids() -> [(&'static str, String); 3] {
    LOAD_RESOURCES.map(|(name, file)| (name, crate::schema::formal_id(&descriptor(file).formal)))
}

/// `key=value` lines back into pairs (`node_identity.parse_component_formal`): `None` where
/// nodo raises (not UTF-8, a line with no `=`, an empty key, a key given twice). The text is
/// stripped of white space first; an empty text has no pairs.
fn parse_component_formal(formal: &[u8]) -> Option<BTreeMap<String, String>> {
    let text = crate::schema::py_strip(std::str::from_utf8(formal).ok()?);
    let mut pairs = BTreeMap::new();
    if text.is_empty() {
        return Some(pairs);
    }
    for line in text.split('\n') {
        let (key, value) = line.split_once('=')?;
        if key.is_empty() || pairs.insert(key.to_string(), value.to_string()).is_some() {
            return None;
        }
    }
    Some(pairs)
}

/// The promise `launch-load` of `load`: the load of each resource, in millionths, by the id
/// of the resource (`terms.launch_load`). A name that is not one of [`RESOURCES`] is left
/// out.
pub fn launch_load(load: &[(&str, u64)]) -> Policy {
    let ids = resource_ids();
    let pairs: BTreeMap<&str, String> = load
        .iter()
        .filter_map(|(name, value)| {
            let id = ids.iter().find(|(n, _)| n == name)?;
            Some((id.1.as_str(), value.to_string()))
        })
        .collect();
    let lines: Vec<String> = pairs.iter().map(|(k, v)| format!("{k}={v}")).collect();
    Policy {
        descriptor: Some(descriptor(LAUNCH_LOAD)),
        value: lines.join("\n").into_bytes(),
    }
}

/// The load of the promise `launch-load` of `offer`, in parts per million, by the name of
/// each resource (`signed_offer.scarcity_of`, `terms.read_launch_load`): the last promise
/// with the formal of `launch-load`; empty with no promise or with a value that is not
/// valid. A value is read only if it is digits of 1_000_000 or less.
// Strict ASCII digits are the rule of the contract: a value with any other character (other
// Unicode decimal digits too, e.g. the Arabic-Indic "\u{661}\u{662}") is not valid, gives no
// load for that resource, and `check` says `NoLoad`. nodo is being aligned to this rule in its
// own PR (`terms.read_launch_load` of c2a61f6f still reads with `str.isdigit`).
pub fn launch_scarcity(offer: &EstimatedCost) -> BTreeMap<&'static str, u64> {
    let formal = descriptor(LAUNCH_LOAD).formal;
    let mut out = BTreeMap::new();
    let Some(policy) = offer
        .promises
        .iter()
        .rfind(|p| p.descriptor.as_ref().is_some_and(|d| d.formal == formal))
    else {
        return out;
    };
    let pairs = parse_component_formal(&policy.value).unwrap_or_default();
    let ids = resource_ids();
    for (id, value) in &pairs {
        let Some((name, _)) = ids.iter().find(|(_, i)| i == id) else {
            continue;
        };
        if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        // Digits too long for a u64 are more than 1_000_000.
        if let Ok(n) = value.parse::<u64>() {
            if n <= SCARCITY_SCALE {
                out.insert(*name, n);
            }
        }
    }
    out
}

/// A copy of `offer` with no promise `launch-load` (`signed_offer.without_load`).
fn without_load(offer: &EstimatedCost) -> EstimatedCost {
    let formal = descriptor(LAUNCH_LOAD).formal;
    let mut copy = offer.clone();
    copy.promises
        .retain(|p| p.descriptor.as_ref().map(|d| &d.formal) != Some(&formal));
    copy
}

/// The `EstimatedCost` of `offer` when `peer_id` signed it, else `None`
/// (`signed_offer.verify`).
pub fn verify(offer: &Signed, peer_id: &str) -> Option<EstimatedCost> {
    let (opened, cost) = signing::open_content::<EstimatedCost>(offer)?;
    (crate::receipt::normalize_key(peer_id).as_deref() == Some(opened.signer.as_str()))
        .then_some(cost)
}

/// The `EstimatedCost` of `offer`, with no check (`signed_offer.content`).
pub fn content(offer: &Signed) -> Option<EstimatedCost> {
    signing::content(offer)
}

/// The time until which `peer_id` keeps the price of `offer`, or 0
/// (`signed_offer.committed_until`): 0 when the offer promises nothing, and also when it
/// names a time with no valid signature.
pub fn committed_until(offer: &Signed, peer_id: &str) -> u64 {
    verify(offer, peer_id).map_or(0, |cost| cost.valid_until)
}

/// Whether the time of `offer` is not past at `now` (unix seconds): `signed_offer.is_current`.
pub fn is_current(offer: &EstimatedCost, now: i64) -> bool {
    offer.valid_until > 0 && i128::from(now) <= i128::from(offer.valid_until)
}

/// Why a node would ignore an offer, and so price the start at its price of now.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum OfferFault {
    /// `valid_until` is 0: the node made no promise.
    #[error("the offer makes no promise (valid_until is 0)")]
    NoPromise,
    /// The offer is not in a `Signed` of this node that verifies.
    #[error("the offer is not signed by this node")]
    NotSigned,
    /// The time of the offer is past.
    #[error("the offer is past its valid_until ({valid_until}, now {now})")]
    Expired { valid_until: u64, now: i64 },
    /// The load has no entry for one of `cpu`, `mem` and `disk`.
    #[error("the offer has no load for {0}")]
    NoLoad(&'static str),
}

/// What the node checks of an offer before it keeps its price, as far as a caller can
/// (`offer_honor.honored`): `peer_id` signed it, it has a time, and the time is not past.
/// The last check of the node, that the figures are those of the service, needs the
/// pricing of the node and is not done here. It gives the `EstimatedCost` of the offer.
/// Last, the offer needs a load for each of [`RESOURCES`] ([`launch_scarcity`]).
pub fn check(offer: &Signed, peer_id: &str, now: i64) -> Result<EstimatedCost, OfferFault> {
    let cost = verify(offer, peer_id).ok_or(OfferFault::NotSigned)?;
    if cost.valid_until == 0 {
        return Err(OfferFault::NoPromise);
    }
    if !is_current(&cost, now) {
        return Err(OfferFault::Expired {
            valid_until: cost.valid_until,
            now,
        });
    }
    let load = launch_scarcity(&cost);
    if let Some(name) = RESOURCES.iter().find(|r| !load.contains_key(*r)) {
        return Err(OfferFault::NoLoad(name));
    }
    Ok(cost)
}

/// `configuration` with `offer` as the offer that the caller accepts
/// (`Configuration.offer`). The node uses it only if it is valid for the start.
pub fn with_offer(mut configuration: Configuration, offer: Signed) -> Configuration {
    configuration.offer = Some(offer);
    configuration
}

/// `offer`, valid until `valid_until`, in a `Signed` by the Ed25519 key of `seed`, as a node
/// does (`signed_offer.seal`), and the peer id. A service never signs an offer: this is for
/// tests and tools. With `valid_until` 0 or with no load in the offer, the node keeps no
/// price: the signed offer has `valid_until` 0 and no promise `launch-load`.
pub fn seal_with_seed(
    offer: &EstimatedCost,
    valid_until: u64,
    seed: &[u8; 32],
) -> Result<(String, Signed), String> {
    let mut content = offer.clone();
    if valid_until > 0 && !launch_scarcity(&content).is_empty() {
        content.valid_until = valid_until;
    } else {
        content = without_load(&content);
        content.valid_until = 0;
    }
    let peer_id = signing::sign(seed, "")?.0;
    Ok((
        peer_id,
        signing::seal(seed, EstimatedCost::TYPE, content.encode_to_vec())?,
    ))
}

/// An offer of a node and what a caller can say of it: see
/// [`crate::gateway::Gateway::checked_offer`].
#[derive(Debug, Clone, PartialEq)]
pub struct CheckedOffer {
    /// The `Signed` offer as the node sent it.
    pub offer: Signed,
    /// The `EstimatedCost` of the offer, read with no check.
    pub cost: EstimatedCost,
    /// The identity that must have signed it. Empty when the offer makes no promise.
    pub peer_id: String,
    /// `Ok` when the node would keep the price of the offer for a start now, as far as a
    /// caller can check ([`check`]).
    pub verdict: Result<(), OfferFault>,
}

impl CheckedOffer {
    /// Whether the offer is worth sending in `Configuration.offer`.
    pub fn is_usable(&self) -> bool {
        self.verdict.is_ok()
    }

    /// `base` with the offer in `Configuration.offer` when the offer is usable, else `base`
    /// unchanged: the node ignores an offer that it would not keep, so sending it gains
    /// nothing.
    pub fn configuration(&self, base: Configuration) -> Configuration {
        if self.is_usable() {
            with_offer(base, self.offer.clone())
        } else {
            base
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn offer_with(texts: &[String]) -> EstimatedCost {
        let policy = |text: &String| Policy {
            descriptor: Some(descriptor(LAUNCH_LOAD)),
            value: text.clone().into_bytes(),
        };
        EstimatedCost {
            promises: texts.iter().map(policy).collect(),
            ..Default::default()
        }
    }

    /// `terms.launch_load({"cpu": 250000, "mem": 500000, "disk": 0, "gpu": 3})` of nodo
    /// c2a61f6f: the SHA-256 of the bytes of the `Policy`, and the length of its value.
    #[test]
    fn the_promise_launch_load_is_the_one_of_nodo() {
        let policy = launch_load(&[("cpu", 250_000), ("mem", 500_000), ("disk", 0), ("gpu", 3)]);
        assert_eq!(policy.value.len(), 405);
        assert_eq!(
            hex::encode(ring::digest::digest(
                &ring::digest::SHA256,
                &policy.encode_to_vec()
            )),
            "35c9600a950e2e07898c3b1dcec5ebc7c507356c30d993c49f6cb58cb4bdbeb8"
        );
        let load = launch_scarcity(&EstimatedCost {
            promises: vec![policy],
            ..Default::default()
        });
        assert_eq!(
            load.into_iter().collect::<Vec<_>>(),
            [("cpu", 250_000), ("disk", 0), ("mem", 500_000)]
        );
    }

    /// The loads that `terms.read_launch_load` of nodo c2a61f6f reads from these values.
    #[test]
    fn the_load_is_read_as_nodo_reads_it() {
        let [(_, cpu), (_, mem), (_, disk)] = resource_ids();
        let read = |texts: &[String]| {
            launch_scarcity(&offer_with(texts))
                .into_iter()
                .collect::<Vec<_>>()
        };
        let one = |text: String| read(&[text]);
        assert_eq!(
            one(format!("{cpu}=0000500\n{mem}=1000000\n{disk}=1000001")),
            [("cpu", 500), ("mem", 1_000_000)]
        );
        assert_eq!(one(format!("{cpu}=\n{mem}=+5\n{disk}= 7")), []);
        assert_eq!(one(format!("{cpu}=5\nbroken")), []);
        assert_eq!(one(format!("{cpu}=5\n{cpu}=6")), []);
        assert_eq!(one(format!("\n  {cpu}=5\n\t")), [("cpu", 5)]);
        assert_eq!(one(format!("x=5\n{disk}=9")), [("disk", 9)]);
        assert_eq!(
            read(&[format!("{cpu}=1"), format!("{cpu}=2")]),
            [("cpu", 2)]
        );
        assert_eq!(read(&[]), []);
    }

    /// Strict ASCII digits are the rule of the contract: the Arabic-Indic "١٢" (U+0661
    /// U+0662) is not a load, so the offer has no load for `mem` and `check` gives `NoLoad`.
    /// nodo c2a61f6f still reads such digits (`terms.read_launch_load`: `str.isdigit`, then
    /// `int`, reads 12); nodo gets the strict rule in its own PR, and then it gives no load for
    /// `mem` too (the value is not valid), so the node ignores the offer. No vector is made
    /// against that unpinned nodo: this is a unit test of this library.
    #[test]
    fn a_load_in_digits_that_are_not_ascii_is_no_load() {
        let seed = [7u8; 32];
        let ascii = launch_load(&[("cpu", 1), ("mem", 12), ("disk", 3)]);
        let mem = &resource_ids()[1];
        assert_eq!(mem.0, "mem");
        let text = String::from_utf8(ascii.value.clone()).unwrap();
        let line = format!("{}=12", mem.1);
        assert!(text.contains(&line));
        let arabic = text.replace(&line, &format!("{}=\u{661}\u{662}", mem.1));
        let offer = |value: String| EstimatedCost {
            promises: vec![Policy {
                descriptor: ascii.descriptor.clone(),
                value: value.into_bytes(),
            }],
            ..Default::default()
        };
        assert_eq!(launch_scarcity(&offer(text.clone())).get("mem"), Some(&12));
        assert_eq!(launch_scarcity(&offer(arabic.clone())).get("mem"), None);
        let (peer_id, signed) = seal_with_seed(&offer(text), 100, &seed).unwrap();
        assert!(check(&signed, &peer_id, 50).is_ok());
        let (_, signed) = seal_with_seed(&offer(arabic), 100, &seed).unwrap();
        assert_eq!(check(&signed, &peer_id, 50), Err(OfferFault::NoLoad("mem")));
    }

    #[test]
    fn an_offer_with_no_load_keeps_no_price() {
        let seed = [7u8; 32];
        let full = EstimatedCost {
            promises: vec![launch_load(&[("cpu", 1), ("mem", 2), ("disk", 3)])],
            ..Default::default()
        };
        let (peer_id, signed) = seal_with_seed(&full, 100, &seed).unwrap();
        let cost = check(&signed, &peer_id, 50).unwrap();
        assert_eq!(cost.valid_until, 100);
        // No load: valid_until is 0 and the promise is dropped (`signed_offer.seal`).
        let (_, signed) = seal_with_seed(&EstimatedCost::default(), 100, &seed).unwrap();
        assert_eq!(check(&signed, &peer_id, 50), Err(OfferFault::NoPromise));
        // A load with no entry for each resource: the node ignores the offer.
        let part = EstimatedCost {
            promises: vec![launch_load(&[("cpu", 1), ("disk", 3)])],
            ..Default::default()
        };
        let (_, signed) = seal_with_seed(&part, 100, &seed).unwrap();
        assert_eq!(check(&signed, &peer_id, 50), Err(OfferFault::NoLoad("mem")));
        let (_, signed) = seal_with_seed(&part, 0, &seed).unwrap();
        assert!(content(&signed).unwrap().promises.is_empty());
    }
}
