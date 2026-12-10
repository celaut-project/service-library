"""Generate the test vectors of service-library from the code of nodo.

``node_bibliography.json``, ``node_chat.json``, ``node_receipts.json`` and ``node_vectors.json``
are from nodo ``dev`` 5c66f185 (the schema in ``Signed.Body.context`` is the one of
``schemas.py`` of that commit). ``node_domains.json`` and ``node_slot_trees.json`` are still from
nodo c2a61f6f: ``dev`` changed the descriptors of the domains of a network, and
``src/network.rs`` follows the old ones, so a run of this script on ``dev`` gives other files for
these two.

Run from the nodo checkout, with its interpreter (protobuf below 7):

    cd /path/to/nodo && PYTHONDONTWRITEBYTECODE=1 venv/bin/python \
        /path/to/service-library/crates/service-library/tests/data/gen_node_vectors.py OUT_DIR

It writes OUT_DIR/node_receipts.json, OUT_DIR/node_vectors.json,
OUT_DIR/node_bibliography.json (``bibliography_forms``),
OUT_DIR/node_chat.json (``chat_entries``) and
OUT_DIR/node_domains.json (``network_domain.from_service_json`` and ``same_domain``) and
OUT_DIR/node_slot_trees.json (the trees of slots and networks that the packer builds, and
``networks._slot_exposes``). Every message is signed
with ``signed.wrap_with`` of nodo (``src/identity/signed.py``), and every digest and hash is
computed by the functions of nodo (``execution_receipt``, ``statement_signature``,
``signed_offer``, ``offchain_proof``, ``fault_proofs``, ``ledger``, ``terms``). The key is a
fixed seed and the data directory is a temporary one (``tests/config_bootstrap.py``), so
the output is deterministic and no live node is read: Ed25519 is deterministic and nothing
here reads the clock or a random source.
"""
import json
import os
import sys

sys.path.insert(0, os.getcwd())
from tests.config_bootstrap import load_example_config  # noqa: E402

load_example_config()

from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ed25519  # noqa: E402

from protos import celaut_pb2 as pb  # noqa: E402
from protos import observe_pb2, registry_pb2  # noqa: E402
from src.database import ledger  # noqa: E402
from src.identity import execution_receipt as er  # noqa: E402
from src.identity import signed  # noqa: E402
from src.identity import statement_signature as ss  # noqa: E402
from src.reputation_system import fault_proofs, offchain_proof  # noqa: E402
from src.tunneling.rpc_tunnel import tunnel_request  # noqa: E402
from src.utils import hashing, network_domain, quantities, terms  # noqa: E402
from src.utils.cost_functions import signed_offer  # noqa: E402
from src.utils.cost_functions.architecture_resources import architecture_descriptors  # noqa: E402
from src.utils.descriptor_file import formal_id  # noqa: E402

OUT = sys.argv[1]
SEED = bytes(range(32))
KEY = ed25519.Ed25519PrivateKey.from_private_bytes(SEED)
PEER_ID = KEY.public_key().public_bytes(
    serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()
TS = 1798329600


def raw(message) -> str:
    return message.SerializeToString().hex()


def wrap(content) -> pb.Signed:
    return signed.wrap_with(content, KEY)


# -- Receipts ------------------------------------------------------------------------------

def chain(events, head):
    return pb.EventChain(events=events, bytes=events * 10, head=er.as_hash(head))


def receipts():
    start = pb.StartReceipt(
        ts=TS, execution_name=er.as_hash(er.execution_name("tok-1", PEER_ID)),
        service_id=pb.Hash(type=hashing.SHA3_256_ID, value=bytes.fromhex("63" * 32)),
        envs_digest=er.as_hash("e6" * 32), initial_mu=pb.Amount(n="12345678"))
    tunnel = pb.TunnelCheckpoint(
        ts=TS + 5, execution_name=er.as_hash(er.execution_name("tok-1", PEER_ID)),
        session=bytes(range(16)), port=8080, seq=1, close=False,
        into_instance=chain(2, "11" * 32), from_instance=chain(3, "22" * 32),
        mu_charged=pb.Amount(n="6"))
    close = pb.TunnelCheckpoint()
    close.CopyFrom(tunnel)
    close.seq, close.close, close.mu_charged.n = 2, True, "9"
    observe = observe_pb2.ObserveCheckpoint(
        ts=TS + 7, execution_name=er.as_hash(er.execution_name("tok-1", PEER_ID)),
        session=bytes(range(16, 32)), seq=1, close=False,
        into_instance=chain(1, "33" * 32), from_instance=chain(0, er.CHAIN_GENESIS),
        coverage=er.COVERAGE_TAP, capture_mode="pcap")
    counters = observe_pb2.ObserveCheckpoint()
    counters.CopyFrom(observe)
    counters.coverage, counters.capture_mode = er.COVERAGE_COUNTERS, "counters"
    counters.degraded_reason = "no pcap"
    out = {}
    for name, content in (("start", start), ("tunnel_checkpoint", tunnel),
                          ("tunnel_close", close), ("observe_tap", observe),
                          ("observe_counters", counters)):
        s = wrap(content)
        assert er.problems(s, peer_id=PEER_ID) == [], (name, er.problems(s))
        r = er.read(s)
        out[name] = {"bytes": raw(s), "digest": er.receipt_digest(s), "kind": r.kind,
                     "plane": r.plane, "coverage": r.coverage,
                     "execution_name": r.execution_name}
    return out


# -- Statements ----------------------------------------------------------------------------

def movements(account: str, rows):
    """(account_ref, movements, head_hash, balance) of rows (kind, amount, ref, detail)."""
    ref = ledger.account_ref(account)
    prev, balance, out = ledger.genesis_hash_of_ref(ref), 0, []
    for i, (kind, amount, iref, detail) in enumerate(rows, 1):
        balance += amount
        m = ledger.movement_message(prev, i, 1798329000 + i, amount, balance, kind, iref,
                                    detail)
        out.append(m)
        prev = ledger.message_hash(m)
    return ref, out, prev, balance


def statement(name, account, rows, **fields):
    ref, ms, head_hash, balance = movements(account, rows)
    s = pb.BalanceStatement(ts=TS, account_ref=ledger.to_hash(ref), from_seq=1 if rows else 0,
                            to_seq=len(rows), head_seq=len(rows),
                            head_hash=ledger.to_hash(head_hash), balance=pb.Amount(n=str(balance)),
                            **fields)
    s.movements.extend(ms)
    sig = wrap(s)
    assert ss.verify(sig, PEER_ID)
    return {
        "name": name, "account": account, "bytes": raw(sig), "peer_id": PEER_ID,
        "account_ref": ref, "genesis_hash": ledger.genesis_hash(account),
        "movement_hashes": [ss.movement_hash(m) for m in ms],
    }


def statement_rows():
    iref = ledger.instance_ref("child-token")
    return [
        ("start", 1000, "", {"execution_name": "ab" * 32}),
        ("maintenance", -10, "", {"seconds": "60"}),
        ("child_start", -100, iref, {"actor": "instance"}),
        ("child_bound", 0, iref, {"starts_seq": "3", "service_id": "cd" * 32}),
        ("refund", -890, "", {"refunds_seq": "1"}),
        ("stop", 0, "", {"reason": "stopped", "leftover": "0"}),
    ]


def statements():
    iref = ledger.instance_ref("child-token")
    rows = statement_rows()
    return [
        statement("plain", "client-1", rows),
        statement("relayed_with_service_and_ref", "client-1", rows, relayed=True,
                  service_id=pb.Hash(type=hashing.SHA3_256_ID, value=bytes.fromhex("cd" * 32)),
                  instance_ref=ledger.to_hash(iref), oldest_seq=1, retention_days=30),
        statement("empty_account", "client-2", []),
    ]


# -- Offers --------------------------------------------------------------------------------

def seal(offer: pb.EstimatedCost, valid_until: int) -> pb.Signed:
    """``signed_offer.seal`` with the key of the vectors in place of the key of the node."""
    content = pb.EstimatedCost()
    content.CopyFrom(offer)
    if int(valid_until) > 0 and signed_offer.scarcity_of(content):
        content.valid_until = int(valid_until)
    else:
        content = signed_offer.without_load(content)
        content.valid_until = 0
    return wrap(content)


def offer(name, valid_until=1798333200, volatility=0.5, load=None, close=True):
    o = pb.EstimatedCost(cost=pb.Amount(n="100"), init_maintenance_cost=pb.Amount(n="7"),
                         max_maintenance_cost=pb.Amount(n="9"), maintenance_seconds_loop=60)
    o.promises.append(terms.launch_load(load if load is not None else
                                        {"cpu": 1, "mem": 0, "disk": 1000000}))
    o.promises.append(terms.price_bound(volatility, 3600))
    if close:
        o.conditions.append(terms.schedule([(60, 120)]))
        o.conditions.append(terms.on_close("stop"))
    s = seal(o, valid_until)
    assert signed_offer.verify(s, PEER_ID) is not None
    return {"name": name, "bytes": raw(s), "peer_id": PEER_ID,
            "load": signed_offer.scarcity_of(signed_offer.content(s)),
            "committed_until": signed_offer.committed_until(s, PEER_ID)}


def offers():
    return [
        offer("signed"),
        offer("signed_volatility_tenth", volatility=0.1, load={"cpu": 5, "mem": 6, "disk": 7}),
        offer("no_close", volatility=0.0, close=False),
        offer("no_promise", valid_until=0, load={}),
    ]


# -- Peers ---------------------------------------------------------------------------------

def architecture_entries(aliases):
    """The entries of ``Peer.resources`` for ``aliases`` as
    ``architecture_resources.announced_resources`` makes them (one for each descriptor of
    the architecture, ``_entry``), with fixed figures in place of the ones of the host."""
    return [architecture_entry(aliases, d) for d in architecture_descriptors(aliases)]


def architecture_entry(aliases, descriptor):
    entry = pb.ArchitectureResources()
    entry.architecture.formal = descriptor.formal
    entry.architecture.tags.extend(aliases)
    at_most = registry_pb2.Sysresources(cpu_period=100000, cpu_quota=400000,
                                        mem_limit=1 << 33, disk_space=1 << 36)
    quantities.set_announcement(entry, at_most)
    return entry


def peer_vector(name, peer):
    peer.ts = TS
    s = wrap(peer)
    body = pb.Signed.Body.FromString(s.body)
    return {"name": name, "bytes": raw(s), "peer_id": PEER_ID,
            "bibliography_ids": [formal_id(bytes(d.formal)) for d in body.bibliography],
            "architecture_ids": [formal_id(bytes(r.architecture.formal))
                                 for r in peer.resources if r.architecture.formal]}


def peers():
    full = pb.Peer(uri=[pb.Uri(ip="1.2.3.4", port=8080), pb.Uri(ip="abc.onion", port=80)])
    full.conditions.append(terms.schedule([(1320, 360), (60, 120)]))
    full.conditions.append(terms.on_close("stop"))
    full.promises.append(terms.price_bound(0.5, 3600))
    # The architectures name their documents by id: the bibliography of the body has the
    # architecture, and not the documents (``signed.signed_bibliography``, nodo#702).
    documents = pb.Peer(uri=[pb.Uri(ip="1.2.3.4", port=8080)])
    documents.resources.extend(architecture_entries(["linux/amd64"])
                               + architecture_entries(["linux/arm64"]))
    return [peer_vector("full", full), peer_vector("bare", pb.Peer()),
            peer_vector("documents_by_id", documents)]


# -- Reputation proofs ---------------------------------------------------------------------

def proof_vector(name, proof, bits=0):
    proof.ts = TS
    body = signed.body_for(proof, signed.public_bytes(KEY))
    body_bytes = offchain_proof.mine(body, proof, bits) if bits else body.SerializeToString()
    s = pb.Signed(body=body_bytes, signature=KEY.sign(body_bytes))
    assert offchain_proof.verify(s)
    return {"name": name, "bytes": raw(s), "pow_bits": offchain_proof.pow_bits(s),
            "pow_nonce": proof.pow_nonce, "peer_id": PEER_ID}


def opinion(obj: bytes, amount: int, positive: bool, content: bytes = b""):
    return pb.ReputationOpinion(type=offchain_proof.node_type(), object=obj, amount=amount,
                                positive=positive, content=content)


def proofs():
    return [
        proof_vector("simple", pb.ReputationProof(opinions=[
            opinion(bytes.fromhex("cd" * 32), 40, True, b"hi"),
            opinion(bytes.fromhex("ab" * 32), 0, False)])),
        proof_vector("one_opinion", pb.ReputationProof(opinions=[
            opinion(bytes.fromhex("cd" * 32), 7, True)])),
        proof_vector("mined_8_bits", pb.ReputationProof(opinions=[
            opinion(bytes.fromhex("cd" * 32), 1, True)]), bits=8),
    ]


# -- Fault evidence ------------------------------------------------------------------------

def evidence():
    """A ``FaultEvidence`` as ``fault_proofs.evidence_of`` makes it: the reason and the
    Signed messages of the accused (a statement and a tunnel checkpoint)."""
    ref, ms, head_hash, balance = movements("acct", [
        ("start", 10, "", None), ("refund", -5, "", {"lost": "father_gone"})])
    s = pb.BalanceStatement(ts=TS, account_ref=ledger.to_hash(ref), from_seq=1, to_seq=2,
                            head_seq=2, head_hash=ledger.to_hash(head_hash),
                            balance=pb.Amount(n=str(balance)))
    s.movements.extend(ms)
    receipt = wrap(pb.TunnelCheckpoint(
        ts=TS + 100, execution_name=er.as_hash("ee" * 32), session=bytes(16), port=80,
        seq=1, into_instance=chain(1, "11" * 32), from_instance=chain(3, "22" * 32),
        mu_charged=pb.Amount(n="6")))
    ev = pb.FaultEvidence(reason=fault_proofs.reason_descriptor("killed_with_mu"),
                          evidence=[wrap(s), receipt])
    return evidence_vector(ev)


def evidence_vector(ev):
    proven = fault_proofs.check(ev)
    return {"bytes": raw(ev), "digest": fault_proofs.digest(ev),
            "accused": fault_proofs.accused_of(ev),
            "reason": fault_proofs.reason_of(ev.reason),
            "proven": proven is not None}


def inconsistent_evidence(unreadable: bool):
    """A ``FaultEvidence`` of ``statement_inconsistent`` with one page of two movements.

    ``unreadable``: the amount of the second movement is ``05``, which
    ``integer_text.integer_of`` does not read; by the rule of nodo#704 the page proves
    nothing (``_prove``: ``_numbers_unreadable``). Else the second movement does not chain
    to the first (``_chain_problem``), which ``fault_proofs.check`` proves."""
    ref, ms, _, _ = movements("acct", [("start", 10, "", None), ("refund", -5, "", None)])
    if unreadable:
        ms[1].amount.n = "05"
        ms[1].balance_after.n = "15"
    else:
        ms[1].prev_hash.CopyFrom(ledger.to_hash("00" * 32))
    head = ledger.message_hash(ms[1])
    s = pb.BalanceStatement(ts=TS, account_ref=ledger.to_hash(ref), from_seq=1, to_seq=2,
                            head_seq=2, head_hash=ledger.to_hash(head),
                            balance=pb.Amount(n=ms[1].balance_after.n))
    s.movements.extend(ms)
    ev = pb.FaultEvidence(reason=fault_proofs.reason_descriptor("statement_inconsistent"),
                          evidence=[wrap(s)])
    return evidence_vector(ev)


# -- Bibliography: complete, omitted, stripped (owner Q10) ---------------------------------

def reform(complete: pb.Signed, form: str) -> pb.Signed:
    """``complete`` (``signed.wrap_with``: the whole bibliography of ``signed.body_for``) in
    one of three forms. ``omitted``: the writer leaves the bibliography out and signs that
    body, as a Peer leaves out its documents (nodo#702). ``stripped``: the bibliography is
    taken out of a signed body and the signature is kept, so the body that the reader holds
    is not the body that was signed."""
    if form == "complete":
        return complete
    body = pb.Signed.Body.FromString(complete.body)
    body.ClearField("bibliography")
    data = body.SerializeToString()
    if form == "omitted":
        return pb.Signed(body=data, signature=KEY.sign(data))
    return pb.Signed(body=data, signature=complete.signature)


def bibliography_forms():
    """For a receipt, a statement and a fault evidence: the three forms, and what nodo says
    of each (``signed.open_signed``, ``execution_receipt.problems`` and ``receipt_digest``,
    ``statement_signature.verify``, ``fault_proofs.check`` and ``digest``)."""
    # A start of this node: the reserved resources name descriptors of the contract
    # (``quantities.resource``), so the whole bibliography is not empty.
    content = pb.StartReceipt.FromString(
        signed.content(pb.Signed.FromString(bytes.fromhex(receipts()["start"]["bytes"])),
                       pb.StartReceipt).SerializeToString())
    content.reserved.extend([quantities.resource("cpu", 1500),
                             quantities.resource("memory", 1 << 30)])
    start = wrap(content)
    page = pb.Signed.FromString(bytes.fromhex(statements()[0]["bytes"]))
    chain_ev = pb.FaultEvidence.FromString(
        bytes.fromhex(inconsistent_evidence(False)["bytes"]))
    out = {}
    for form in ("complete", "omitted", "stripped"):
        r = reform(start, form)
        s = reform(page, form)
        ev = pb.FaultEvidence()
        ev.CopyFrom(chain_ev)
        ev.ClearField("evidence")
        ev.evidence.extend(reform(m, form) for m in chain_ev.evidence)
        out[form] = {
            "receipt": {"bytes": raw(r), "digest": er.receipt_digest(r),
                        "entries": len(pb.Signed.Body.FromString(r.body).bibliography),
                        "opens": signed.open_signed(r, pb.StartReceipt) is not None,
                        "problems": er.problems(r, peer_id=PEER_ID)},
            "statement": {"bytes": raw(s),
                          "entries": len(pb.Signed.Body.FromString(s.body).bibliography),
                          "opens": ss.open_statement(s, PEER_ID) is not None,
                          "verifies": ss.verify(s, PEER_ID)},
            "evidence": {"bytes": raw(ev), "digest": fault_proofs.digest(ev),
                         "entries": [len(pb.Signed.Body.FromString(m.body).bibliography)
                                     for m in ev.evidence],
                         "proven": fault_proofs.check(ev) is not None},
        }
    return out


# -- Chat entries (``chat_signature.open_entry``) -----------------------------------------

def chat_entries():
    """Signed ``ChatEntry`` messages as ``manager.chat`` seals them (``_sealer``: the
    ``prev_hash`` chain from ``genesis_hash`` and the ``client_ref``), and the verdict of
    ``chat_signature.open_entry`` for the client ``client-1`` and this node, for a good
    entry and for each way to fail."""
    from protos import chat_pb2
    from src.identity import chat_signature as cs
    client_id, number = "client-1", 1
    ref = cs.client_ref(client_id)
    prev, good = cs.genesis_hash(ref, number), []
    for sequence, (from_operator, body) in enumerate(
            [(False, "hello"), (True, "hello, how can I help?")], 1):
        entry = chat_pb2.ChatEntry(
            sequence=sequence, conversation_id=number, ts=TS + sequence,
            from_operator=from_operator, body=body, prev_hash=cs.as_hash(prev),
            client_ref=cs.as_hash(ref))
        prev = cs.entry_hash(ref, entry)
        good.append(wrap(entry))
    first = cs.content(good[0])
    other_key = ed25519.Ed25519PrivateKey.from_private_bytes(bytes([9] * 32))
    other_client = chat_pb2.ChatEntry()
    other_client.CopyFrom(first)
    other_client.client_ref.CopyFrom(cs.as_hash(cs.client_ref("client-2")))
    bad_signature = pb.Signed()
    bad_signature.CopyFrom(good[0])
    bad_signature.signature = bytes([good[0].signature[0] ^ 1]) + good[0].signature[1:]
    # Field 99 (varint 1) is not a field of ChatEntry: protobuf keeps it, and so does the
    # body that nodo signs.
    unknown = chat_pb2.ChatEntry.FromString(first.SerializeToString() + bytes([0x98, 0x06, 1]))
    cases = [
        ("first", good[0]), ("answer", good[1]),
        ("wrong_signer", signed.wrap_with(first, other_key)),
        ("wrong_client_ref", wrap(other_client)),
        ("bad_signature", bad_signature),
        ("unknown_field", wrap(unknown)),
        ("not_a_chat_entry", wrap(pb.StartReceipt(ts=TS))),
    ]
    out = []
    for name, sig in cases:
        opened = cs.open_entry(sig, ref, PEER_ID)
        out.append({"name": name, "bytes": raw(sig), "opens": opened is not None,
                    "sequence": opened.sequence if opened is not None else None,
                    "body": opened.body if opened is not None else None})
    thread = chat_pb2.ChatThread(entries=good, latest=len(good))
    return {"client_id": client_id, "client_ref": ref, "peer_id": PEER_ID,
            "cases": out, "thread": raw(thread),
            "entry_hashes": [cs.entry_hash(ref, cs.content(g)) for g in good]}


# -- Hashes and references -----------------------------------------------------------------

def refs():
    events_in = [b"hello", b"world!"]
    events_out = [b"", b"\x00\x01"]
    count_in, bytes_in, head_in = er.replay_chain(events_in, "in")
    count_out, bytes_out, head_out = er.replay_chain(events_out, "out")
    envs = {"B": b"two", "A": b"\x00\xffone", "é": "café".encode()}
    origins = {"B": "node"}
    salt = bytes(range(16))
    token = "tok-é-123"
    # The movements of the test, built as the test builds them: the kind holds only the
    # formal of the file of the kind (``ledger._kind_descriptor``).
    def kind(stem, value):
        formal = pb.Descriptor.FromString(ledger._kind_descriptor(stem)).formal
        return pb.Policy(descriptor=pb.Descriptor(formal=formal), value=value)
    m = pb.BalanceMovement(seq=7, ts=1798329600, amount=pb.Amount(n="-15"),
                           balance_after=pb.Amount(n="985"), kind=kind("tunnel", b"open=1\n"),
                           instance_ref=ledger.to_hash("bb" * 32),
                           prev_hash=ledger.to_hash("aa" * 32))
    stop = pb.BalanceMovement(seq=1, ts=5, amount=pb.Amount(n="0"),
                              balance_after=pb.Amount(n="0"), kind=kind("stop", b""),
                              prev_hash=ledger.to_hash("aa" * 32))
    return {
        "peer_id": PEER_ID,
        "instance_ref": ledger.instance_ref(token),
        "account_ref": ledger.account_ref(token),
        "genesis_hash": ledger.genesis_hash(token),
        "token": token,
        "execution_name": er.execution_name(token, PEER_ID),
        "execution_name_by_ref": er.execution_name_by_ref(ledger.instance_ref(token), PEER_ID),
        "movement_hash": ledger.message_hash(m),
        "movement_hash_empty": ledger.message_hash(stop),
        "envs": {k: v.hex() for k, v in envs.items()},
        "origins": origins,
        "salt": salt.hex(),
        "canonical_envs": er.canonical_envs(envs, origins),
        "envs_digest": er.envs_digest(envs, salt, origins),
        "payload_digest": er.payload_digest(b"hello"),
        "chain_in": {"events": [e.hex() for e in events_in], "count": count_in,
                     "bytes": bytes_in, "head": head_in},
        "chain_out": {"events": [e.hex() for e in events_out], "count": count_out,
                      "bytes": bytes_out, "head": head_out},
        # The id of a service is the SHA3-256 of its bytes, with this type id (src/utils/hashing.py).
        "sha3_256_id": hashing.SHA3_256_ID.hex(),
        "sha3_256_hello": hashing.SHA3_256(b"hello").hex(),
    }


# -- Domains of networks -------------------------------------------------------------------
# `network_domain.from_service_json` with `first_block_of(tag)`, as the packer of nodo builds
# `Service.Network.domain` (`zip_with_dockerfile.py`). The example configuration gives the
# first block of the main chain of Ergo, and none for Bitcoin.

DOMAIN_CASES = [
    ("*", {}),
    ("api.example.com", {}),
    ("api.example.com", {"port": "443"}),
    ("postgres:personal-nutrition", {"db.cluster": "abc", "db.engine": "postgresql",
                                     "db.schema": "personal-nutrition"}),
    ("nutrition", {"name": "other"}),
    ("Api.Example.com", {}),
    ("pow:ergo", {}),
    ("pow:ergo", {"pow.chain": "ergo", "pow.block_id": "ab" * 32}),
    ("pow:bitcoin", {"pow.first_block": "00" * 32}),
]

DOMAIN_ERRORS = [
    ("*", {"port": "1"}),
    ("pow:doge", {}),
    ("pow:ergo", {"pow.chain": "bitcoin"}),
]


def network_of(policy) -> pb.Service.Network:
    n = pb.Service.Network()
    n.domain.CopyFrom(policy)
    return n


def domains():
    cases = []
    for tag, pairs in DOMAIN_CASES:
        formal = network_domain.encode_value(pairs) if pairs else b""
        policy = network_domain.from_service_json(
            tag, formal, first_block=network_domain.first_block_of(tag))
        cases.append({"tag": tag, "pairs": pairs, "bytes": raw(policy),
                      "kind": network_domain.kind_of(network_of(policy))})
    errors = []
    for tag, pairs in DOMAIN_ERRORS:
        try:
            network_domain.from_service_json(
                tag, network_domain.encode_value(pairs),
                first_block=network_domain.first_block_of(tag))
        except ValueError:
            errors.append({"tag": tag, "pairs": pairs})
            continue
        raise AssertionError(f"nodo took {tag} {pairs}")
    # `same_domain` (`networks.local_network_instances`: who is a member) for pairs of
    # domains: the first two differ only in the tags and the prose of the descriptor.
    base = network_domain.from_service_json("postgres:x", b"")
    other_text = pb.Policy()
    other_text.CopyFrom(base)
    other_text.descriptor.tags[:] = ["something-else"]
    other_text.descriptor.prose = "any prose"
    no_formal = pb.Policy()
    no_formal.CopyFrom(base)
    no_formal.descriptor.ClearField("formal")
    other_value = network_domain.from_service_json("postgres:y", b"")
    other_kind = network_domain.from_service_json("a.example.com", b"")
    same = [{"a": raw(base), "b": raw(b),
             "same": network_domain.same_domain(network_of(base), network_of(b))}
            for b in (other_text, no_formal, other_value, other_kind, base)]
    return {"cases": cases, "errors": errors, "same_domain": same}


# The api of a service.json: one slot per case, as its author writes it.
SLOT_CASES = [
    ("postgresql", {"port": 5432, "protocol": ["postgresql"]}),
    ("http-chat", {"port": 8080, "protocol_stack": [["http"], ["chat"]]}),
    ("udp", {"port": 5432, "transport": "udp", "protocol": ["postgresql"]}),
]
# The protocols of a request, bottom to top: none, one, or several.
REQUEST_CASES = [["postgresql"], ["http"], ["http", "chat"], ["chat"], ["http", "chat", "x"]]
TREE_TAG = "postgres:x"


def packer(json_object):
    """The packer of nodo on a service.json, without building its filesystem: only
    ``parseApi`` and ``_parsed_networks`` run, the functions that build the trees."""
    from protos import pack_pb2
    from src.packers.zip_with_dockerfile import ZipContainerPacker
    p = object.__new__(ZipContainerPacker)
    p.json = json_object
    p.service = pack_pb2.Service()
    return p


def slot_trees():
    from src.manager.networks import _slot_exposes
    slots = []
    for name, item in SLOT_CASES:
        p = packer({"api": [item]})
        p.parseApi()
        slot = pb.Service.Api.Slot()
        slot.ParseFromString(p.service.api.slot[0].SerializeToString())
        slots.append((name, slot))
    networks = []
    for protocols in REQUEST_CASES:
        declared = packer({"network": [{
            "tags": [TREE_TAG], "protocol_stack": [[t] for t in protocols]}]})
        network = declared._parsed_networks()[0]
        networks.append({
            "tag": TREE_TAG, "protocols": protocols, "bytes": raw(network),
            "exposed_by": [name for name, slot in slots if _slot_exposes(slot, network)],
        })
    return {"slots": [{"name": name, "bytes": raw(slot)} for name, slot in slots],
            "networks": networks}


def main():
    vectors = {
        "seed": SEED.hex(), "peer_id": PEER_ID, "statements": statements(),
        "offers": offers(), "peers": peers(), "proofs": proofs(),
        "fault_evidence": evidence(), "fault_unreadable": inconsistent_evidence(True),
        "fault_chain": inconsistent_evidence(False),
        # `tunnel_request(token, slot, receipts=True)`: what a client sends first.
        "tunnel_request": {"token": "tok", "port": 8080,
                           "bytes": raw(tunnel_request("tok", 8080, receipts=True))},
        "refs": refs(),
    }
    with open(os.path.join(OUT, "node_vectors.json"), "w") as f:
        json.dump(vectors, f, indent=1, sort_keys=True)
        f.write("\n")
    with open(os.path.join(OUT, "node_receipts.json"), "w") as f:
        json.dump(receipts(), f, indent=1, sort_keys=True)
        f.write("\n")
    with open(os.path.join(OUT, "node_bibliography.json"), "w") as f:
        json.dump(bibliography_forms(), f, indent=1, sort_keys=True)
        f.write("\n")
    with open(os.path.join(OUT, "node_chat.json"), "w") as f:
        json.dump(chat_entries(), f, indent=1, sort_keys=True)
        f.write("\n")
    with open(os.path.join(OUT, "node_domains.json"), "w") as f:
        json.dump(domains(), f, indent=1, sort_keys=True)
        f.write("\n")
    with open(os.path.join(OUT, "node_slot_trees.json"), "w") as f:
        json.dump(slot_trees(), f, indent=1, sort_keys=True)
        f.write("\n")


main()
