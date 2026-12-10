# service-library

The library of a Celaut service, in Rust. It is the rewrite of
[celaut-service-libraries](https://github.com/bee-rpc-protocol/celaut-service-libraries)
(Python), and it talks to the node of the service directly over
[bee-rpc-over-grpc-rs](https://github.com/bee-rpc-protocol/bee-rpc-over-grpc-rs).

## What is here

| Part | What it does |
|---|---|
| `crates/celaut-proto` | The protobuf types of the gateway (`celaut.proto`, `buffer.proto`) and of the extensions `celaut.chat` and `celaut.observe` (`extensions/chat.proto`, `extensions/observe.proto`), copied from nodo `dev` (see `contract.lock`). |
| `service-library::config` | Reads the `ConfigurationFile` of `/__config__`: the gateway address and the memory limit. |
| `service-library::gateway` | The calls of a service: `StartService` (by hash), `StopService` (with retries), `ModifyDeposit`, `GetMetrics`, `GetServiceEstimatedCost`. A service sends no `Client`. |
| `service-library::gateway` (more) | `ModifyServiceSystemResources` (`modify_resources`) and `ServiceTunnel` (`tunnel`: one request and one answer). |
| `service-library::network`, `Gateway::resolve_network` | `ResolveNetwork`: the members of a `Service.Network`, with every port and the protocols it declares for each. The domain is built from one tag of `service.json` as nodo builds it (`network_domain.from_service_json`: the formal of the kind decides), and its bytes are checked against nodo. With protocols, the tree starts at the `tcp` transport as the packer of nodo builds it, so only members on `tcp` are found (checked against `_slot_exposes`). The call is a grant: the node opens the returned addresses in the firewall of the service. Tested against an in-process node. |
| `service-library::notice` | The notice that the node writes to the service before it stops or hibernates it (nodo#645): `watch_device` reads `/dev/hvc0` once and gives `Notice { verb, deadline }`, `shutdown_on_notice` stops the idle instances of the pool within the time of the notice. A service that does not read the device makes the node wait all its time at each stop. `celaut notice` is the command. Tested on a real pty. |
| `service-library::observe`, `chat`, `Gateway::chat`, `Gateway::chat_thread` | `celaut.observe.Observe/Observe` as a stream of events, `celaut.chat.Chat/Send` to the operator of a node (`conversation_id` is a `u64`, 0 opens a conversation with an optional `topic`), and `celaut.chat.Chat/GetThread`, the thread of the client with each entry checked as nodo checks it (`chat::open_entry`, nodo `chat_signature.open_entry`: signed as a `celaut.chat.ChatEntry` by the node, for the `client_ref` of the client; `EntryFault` says why not). Both are extensions of the node: plain gRPC services, with no bee-rpc; a node that does not serve one answers `UNIMPLEMENTED`. Tested against an in-process node. |
| `service-library::tunnel` | A streaming `ServiceTunnel` (`TunnelRequest{token, port, policies}`; the receipts setting is a policy, written as nodo writes it) with the check of the signed checkpoints of the node, ported from chatui and tested against an in-process node that lies. |
| `service-library::instance`, `manager` | The pool of dependencies: reuse, idle stop, zombies, `shutdown`; `add_service` by hash and `add_package` from a `.bee` file (checked block by block); `add_directory_package` from `__services__/<hash>` and `__metadata__/<hash>` directories (read with `bee_rpc::store`); per-dependency options; start retries; `Lease::call` records how a call went; LIFO reuse; `tcp_is_alive`; optional check of the start receipt. |
| `service-library::resources` | `ResourceManager`: a memory pool that asks the node for more (`ModifyServiceSystemResources`) when a lock does not fit and shrinks when it is freed; `lock`, `lock_for`, `try_lock`, `stats`. |
| `service-library::packer` | A client of the packer service ([`celaut-packer-service`](https://github.com/bee-rpc-protocol/celaut-packer-service)): `health`, `pack` (a zip in, a `.bee` out, the id checked), `has_dependency` and `upload_dependency`. Plain HTTP over TCP, no HTTP crate. Tested against an in-process server. `celaut pack` is the command. |
| `service-library::objectives` | A reader of the [Celaut Registry](https://github.com/celaut-project/registry) (objectives on Ergo, with the services that cover them and their benchmarks): `load_objectives`, `load_coverages`, `load_benchmarks`, `load_results`, `load_objective_tree`, `service_data`, `service_metadata`. It makes the same queries as the MCP server of the registry, and reads from an Ergo Explorer. `https` needs the feature `tls`. It is read only. The id of the objective type has no default: see [The type ids of the registry](#the-type-ids-of-the-registry). Tested against an in-process Explorer. `celaut objectives`, `objective`, `covering` and `service-info` are the commands. |
| `service-library::package` | Reads a `.bee` file (`nodo export` or `GetService` layout), says its service id, and gives its Buffers for `StartService`. |
| `service-library::relay`, `skips`, `counter` | Sends a service to the node with an early answer: a node that has it stops the transfer, and a node that holds some blocks makes the library skip them. Ported from chatui with its tests against an in-process node. |
| `service-library::statement`, `verifier` | The signed balance statements of nodo (nodo#631), the vectors of the digest come from nodo: `Gateway::balance_statement` reads the account of an instance or of a descendant, within a budget, and `statement::verify` checks the signature, the hash chain, the head and the balance. `Verifier` is the optional verifier: it reads the instances of the service and their children and grandchildren and reports a stop that the service did not ask for, MU kept, a refund that is not in the ledger, a refused or bad statement. A read costs MU, so it has a budget. `DependencyManager::verify` and `spawn_verifier` run it over the pool. `celaut verify` is the command. |
| `service-library::receipt` | The check of execution receipts, each a `Signed`: `read` gives the receipt by the type that its context names (`StartReceipt`, `TunnelCheckpoint` or `ObserveCheckpoint`, see `type_of`), `verify`, `problems`, `check_sequence` and `check_start` (the start receipt); and the names of an execution (`execution_name`, `execution_name_by_ref`). |
| `service-library::offer`, `Gateway::checked_offer` | The signed price offer of a node (a `Signed` `EstimatedCost` with `valid_until` and the promise `launch-load`, nodo#657): `verify`, `content`, `check` (signature, time and launch load, as the node checks them) and `with_offer` (`Configuration.offer`). `launch_scarcity` reads the load of each resource in ASCII digits only: strict ASCII is the rule of the contract (any other digit is no load, so the offer is not used); nodo is being aligned. `celaut cost` shows it and `celaut acquire --use-offer` / `--offer` sends it back so the node keeps its price. |
| `service-library::peer`, `reputation`, `signing`, `schema` | The signed messages of nodo that a service can meet: the signed `Peer` of `GetPeerInfo` (`peer::verify`, `Gateway::verified_peer_info`; only the `Signed` form, an unsigned `Peer` is refused, and `Verifier::connect` refuses a signature that fails), the off-chain `ReputationProof` and the `FaultEvidence` (`reputation::verify`, `pow_bits`, `read_evidence`). `signing::open` / `open_content` open a `Signed` only if it verifies and its context is the schema of the type (`schema::is_schema_of`). |
| `crates/celaut-cli` | `celaut`: the library as a command, for a service in any language (see below). |
| `SKILL.md` | What an AI agent that runs as a service has to know, and what it can leave out. It includes how to pack a service with the packer service (there is no `Pack` call in the gateway). |

## `celaut`: the command, for a service in any language

A service that is not written in Rust copies `celaut` into its image and runs it. It is a
static binary (about 1.7 MB, and about 1 MB more with `https` for the Celaut Registry; about 1 MB of memory while a command runs, no process that
stays) for each architecture of a node. Each tag `v*` publishes it in the releases:
`celaut-linux-amd64` and `celaut-linux-arm64`, with their `.sha256`.

```Dockerfile
FROM python:3.13-alpine
ADD --chmod=755 https://github.com/celaut-project/service-library/releases/download/v0.6.3/celaut-linux-arm64 /usr/local/bin/celaut
```

Each command prints one JSON on stdout. An error is JSON on stderr
(`{"error", "kind", "unreachable"}`), with the exit code 1 (refused or failed), 2 (bad
arguments) or 3 (the node did not answer: not a fault of the node).

```sh
celaut acquire --name MOCK           # {"lease":1,"uri":"10.0.0.9:8080","new":true}
# ... call the instance at uri ...
celaut release 1 --outcome success   # back to the pool; the next acquire reuses it
celaut maintain                      # stop old and broken idle instances (run it now and then)
celaut shutdown                      # stop every instance, when the service ends
```

The instances live in a pool file (`/tmp/celaut/pool.json`, mode 0600; `--state` or
`CELAUT_STATE` to move it), so commands reuse them, and their tokens never leave it: the
service only sees lease numbers. `celaut --help` lists the rest: `cost` (with the signed offer; `acquire --use-offer` or `--offer HEX|@FILE` sends it in `Configuration.offer`), `stop`, `list`,
`metrics`, `notice` (the notices of the node to this service, one JSON per line; `--shutdown` stops the pool when one comes), `account` (the signed statement of the own account of this service, within a `--budget` of MU), `verify` (the signed statements of the instances and their children, within a `--budget` of MU), `pack`, `objectives`, `objective`, `covering`, `service-info`, `deposit`, `tunnel` (stdin to a port, the answer to stdout), `observe` (JSON
lines; `data` holds the fields of the event: the session, the packets with their peer, the notices), `resize`, `chat`, `thread`, `resolve`, `config`, `inspect`. The start receipt is checked unless
`--no-receipt-check`. The `ResourceManager` is not here: it needs a process that stays, and
`celaut resize --mem` asks the node directly.

To build it yourself, static, as the release does:

    cargo build --release -p celaut-cli --target aarch64-unknown-linux-musl   # CC=musl-gcc

Add `--no-default-features` for a binary without `https` (about 1 MB smaller): `celaut objectives`
then needs `--explorer http://...`.

## The type ids of the registry

Each kind of box in the Celaut Registry has a Type NFT. The reader needs its id to search for the
boxes. The id of the objective type has **no default**. Until you set it, `load_objectives`
gives an empty list and makes no network call, and `celaut objectives` prints `[]` and a hint
on stderr. Set it in one of three ways:

- In Rust: `Objectives::new(url)?.with_objective_type_id(HEX)?`.
- With the variable `CELAUT_OBJECTIVE_TYPE_ID` (`Objectives::from_env` reads it).
- With the global flag `--objective-type-id HEX` of `celaut`. The flag wins over the variable.

The ids of the benchmark, coverage and result types have defaults. Override them in the same
way: `with_benchmark_type_id`, `with_coverage_type_id`, `with_result_type_id`; the variables
`CELAUT_BENCHMARK_TYPE_ID`, `CELAUT_COVERAGE_TYPE_ID`, `CELAUT_RESULT_TYPE_ID`; the flags
`--benchmark-type-id`, `--coverage-type-id`, `--result-type-id`. An id that is not empty must
have 64 hex characters. If it does not, you get an error (`Error::Config`, exit code 1).

## The signed messages are checked against nodo

Every message that a node signs is a `Signed`: a `Body` (its `context`, the signature
`scheme`, the `signer` and the `content` bytes) and an Ed25519 signature over the exact bytes
of the body. A reader takes a content only if the signature verifies with the key of the body,
the scheme is the ed25519 file of nodo, and the `context` is the schema of the type that it
needs, compared by the exact bytes of the formal (`schema::is_schema_of`, nodo
`src/identity/schemas.py`). The schema is built from the bytes of the vendored protos and of
the documents of the language (`crates/service-library/contract/`), as nodo builds it. A
message whose hash covers its encoding is read with `signing::decode_exact`: unknown fields
and a second encoding of the same message are refused (`ExactFault`).

The writer of a signed receipt, statement or message of a `FaultEvidence` selects its
bibliography (`Signed.Body.bibliography`, REASON 2.9) and may leave it out, as a Peer leaves
out its documents (nodo#702); `Service.bibliography` stays complete. The signature and every
hash cover the body as it is: a body signed with no bibliography verifies and has its own
hash, and to compute the hash of the body that nodo writes the writer must hold the whole
bibliography (`signing::body_with_bibliography`). A bibliography taken out after signing is
not a crash and not a silent accept: `signing::check` gives `SignedFault::NotVerifiable`,
and nodo refuses the same message. `tests/bibliography.rs` checks the three forms against
nodo (`node_bibliography.json`).

`crates/service-library/tests/data/gen_node_vectors.py` runs the real functions of nodo
(`/path/to/nodo/venv/bin/python`, from the nodo directory) with the fixed key `000102..1f` and
writes `node_vectors.json`, `node_receipts.json` and `node_bibliography.json`: each `Signed` as protobuf bytes, with its
digests. `tests/node_vectors.rs` opens them with the library and verifies the signatures that
Python made. A change of a field number, of a schema or of a formal fails there.

| What | In the library | In nodo |
|---|---|---|
| `Signed`, schema of a content | `signing`, `schema` | `identity/signed`, `identity/schemas` |
| Balance statement (signature, movement hash, `account_ref`, `instance_ref`, genesis) | `statement` | `statement_signature`, `ledger` |
| Execution receipts (`StartReceipt`, `TunnelCheckpoint`, `ObserveCheckpoint`; envs digest, hash chains) | `receipt` | `execution_receipt` |
| Price offer (`EstimatedCost`, launch load) | `offer` | `signed_offer`, `terms` |
| `Peer` | `peer` | `node_identity` |
| `ReputationProof` (`pow_nonce`, signature), `FaultEvidence` | `reputation` | `offchain_proof`, `fault_proofs` |
| `TunnelRequest` (port, receipts policy) | `tunnel` | `rpc_tunnel` |
| Domain and tree of protocols of a network request (`node_domains.json`, `node_slot_trees.json`) | `network` | `network_domain`, packer `parseApi` / `_parsed_networks`, `networks._slot_exposes` |
| Service id type (SHA3-256) | `gateway::SHA3_256_TYPE` | `hashing` |

To make the vectors again, after a change of nodo:

    cd /path/to/nodo && PYTHONDONTWRITEBYTECODE=1 venv/bin/python \
        /path/to/service-library/crates/service-library/tests/data/gen_node_vectors.py \
        /path/to/service-library/crates/service-library/tests/data

## The contract comes from nodo

Nodo is the only source of the contract: the `.proto` files and the descriptors. This
repository holds no hand-made copy. The file `contract.lock` has the commit of nodo and the
rules `source -> destination`. A rule with a `/` at the end of both paths is a whole directory.
A directory is a mirror: the script removes the files that nodo does not have there.

The script `scripts/sync_contract.py` needs Python 3 only. It downloads the commit from GitHub.

    python3 scripts/sync_contract.py                  # write the files of contract.lock
    python3 scripts/sync_contract.py sync --commit <40 hex digits>   # move the pin, then write
    python3 scripts/sync_contract.py check            # change nothing; exit 1 if a file differs

The CI runs `check`. Do not edit a copied file by hand: the next sync removes the change.
After you move the pin, run the tests, and make the vectors again with
`crates/service-library/tests/data/gen_node_vectors.py`.

## Breaking changes in 0.11.0

0.11.0 follows nodo `dev` c2a61f6f (`celaut.proto` sha256 `6e9f198d…`). The generated types of
`celaut-proto` follow that file; every message that a node signs is now a `Signed`, and the
texts, prefixes and digests that a node used to sign are gone.

- `peer`: `verify(&Signed) -> Result<(String, Peer), PeerFault>` (the signer is the `peer_id`);
  `sign_with_seed(&Peer, seed) -> Result<Signed, String>`. Removed `canonical_peer`, `canonical_contract`,
  `content_digest`, `signed_text`. `PeerFault`: `BadSignature`, `NonCanonicalKey` and
  `UnknownScheme` removed, `NotAPeer` added. An unsigned `Peer` is refused.
- `Gateway::verified_peer_info` gives `(String, Peer)`; `estimated_cost` gives a `Signed`;
  `metrics` gives `InstanceState`; `modify_deposit` gives `Ack`; `modify_resources` takes
  `Vec<Quantity>` and gives `InstanceState`; `chat(client_id, body, conversation_id: u64,
  topic: Option<&str>)`.
- `offer`: `check`, `committed_until` (now `u64`) and `with_offer` take the `Signed`; `check`
  gives the `EstimatedCost`; `seal_with_seed(&EstimatedCost, u64, seed) -> Result<(String, Signed), String>`;
  `CheckedOffer.offer` is a `Signed`; `OfferFault::Expired { valid_until }` is now `u64`.
  Removed `PREFIX`, `canonical_offer`, `offer_digest`, `signed_text`, `signature_verifies`,
  `scarcity_of` (see `verify`, `content`, `launch_scarcity`, `launch_load`).
- `receipt`: receipts are `Signed` and their type comes from the context: `verify`,
  `receipt_digest`, `check_sequence`, `check_start(&Signed, envs_salt, ..)`,
  `envs_match(&Signed, envs, salt, origins)`, `problems(.., instance_ref)`. Removed `PREFIX`,
  `ED25519_FORMAL`, `canonical_receipt`, `canonical_scheme`, `receipt_scheme`, `signed_bytes`,
  `sign_with_seed` (see `signing::seal`). `StreamSummary.slot` is now `port: u32`;
  `tunnel::StreamReceipt.receipt` is a `Signed`.
- `reputation`: `verify(&Signed) -> Option<(String, ReputationProof)>`, `pow_bits(&Signed)`,
  `zero_bits(&[u8])`, `sign_with_seed(&ReputationProof, bits, seed) -> Result<Signed, String>`. Removed
  `PREFIX`, `pow_base`, `proof_digest`, `signed_text`, `mine`.
- `statement`: `signature_verifies(&Signed, ..)`, `verify(.., &Signed, ..)`,
  `sign_with_seed(&BalanceStatement, seed) -> Result<(String, Signed), String>`, `peer_rate(peer, formal)`;
  `Movement.ts` is `u64`; `VerifiedStatement` has `signed`. Removed `SIGNATURE_PREFIX`,
  `statement_digest`, `signed_text`.
- `tunnel`: `handshake` gives a `TunnelRequest` (`port`, `policies`), `request_buffers` takes
  it. `network::Slot.internal_port` is `u32`.
- `network::request(tag: &str, pairs, protocols)` (was `tags: &[&str], prose: &str, ..`): one
  tag of `service.json`, and the domain is the one that nodo builds (`network::domain`, new).
  Its `protocol` starts at the `tcp` transport (with the formal of nodo) and the protocols are
  above it (they were the roots); `tcp`, `udp` or `tor-onion-v3` in `protocols` is an error.
- `observe`: `observe_parts` removed (`observe_request`; observe and chat are plain gRPC).
- `VerifierError::NoIdentity` removed.
- `celaut-proto`: the fields of the generated messages follow `celaut.proto` 6e9f198d. Moved:
  `ChatAck`, `ChatEntry`, `ChatMessage`, `ChatThread`, `ChatThreadRequest` to `celaut::chat`;
  `ObserveEvent`, `ObserveRequest` (and `observe_event`) to `celaut::observe`; `instance::Uri`
  to `celaut::Uri`. Removed: `ActivityWindow`, `AmountKeyValue`, `AssociateClientOutput`,
  `DataFormat`, `DataFormatKeyValue`, `DescendantTunnel`, `ExecutionReceipt`, `Metadata`,
  `Metrics`, `ModifyDepositOutput`, `ModifyServiceSystemResourcesOutput`, `OnClose`,
  `ReputationProofAck`, `ResourceAvailabilityRequest`, `Sysresources`, `Uint64KeyValue`, the
  modules `contract`, `device`, `metadata`, `peer`, `activity_window`,
  `service::api::Protocol`, `service::container::{Architecture, ConfigDeclaration,
  NoticeDeclaration}`, and the fields `BalanceStatementRequest.remaining_hops`,
  `Client.{peer_id, signature}`, `Device.attach`, `EstimatedCost.on_close`,
  `RecursionGuard.remaining_hops`, `TokenMessage.slot`. New: the constants `CELAUT_PROTO`,
  `BUFFER_PROTO`, `CHAT_PROTO`, `OBSERVE_PROTO`.
- `celaut` (CLI): `resolve` takes one `--tag` and refuses `--prose`, its `--protocol` are the
  protocols above `tcp` (see `network::request`), and its `tags` are the
  tags of the kind of the domain; `chat --conversation` is a number (0 or none opens one;
  new `--topic`); `chat` reads `conversation` and `sequence` of the receipt only if the node
  signed it for the client (new `fault`; with no `--peer-id` it reads the key of the node with
  `GetPeerInfo`); new `thread --client-id ID [--after N]`; `metrics` gives `hibernated`
  instead of `suspended`; the `hex` of the offer of `cost`, and `acquire --offer`, are a
  `Signed` `EstimatedCost`.
- New: `signing` (`open`, `open_content`, `seal(seed, type_name, content)`,
  `body_with_seed(seed, type_name, content)`, `body_with_bibliography`, `check` with
  `SignedFault::{Unreadable, UnknownScheme, NotVerifiable}`, `decode_exact` with
  `ExactFault::{NotParsed, NotCanonical}`), `schema`, `descriptors`, `receipt::{read,
  type_of, ReceiptType, Receipt}`, `chat` (`client_ref`, `open_entry` with
  `EntryFault::{NotSigned, NotAnEntry, WrongSigner, WrongClient}`, `check_thread`,
  `CheckedThread`, `CheckedEntry`), `Gateway::{signed_chat_thread, chat_thread,
  node_peer_id}`.

This list is the only one (the repository has no CHANGELOG). It was made by comparing the
public items of the rustdoc JSON of `service-library` and `celaut-proto` at 96a0e85 and at
this commit (`RUSTC_BOOTSTRAP=1 cargo rustdoc -p <crate> --lib -- -Z unstable-options
--output-format json`), and the usage text of `celaut`.

## Not done yet

See the end of `SKILL.md`. Nothing ran on a real node yet: on nodo c2a61f6f, `nodo pack --local`
of `e2e/` stops in the packer of the node (it writes `Service.Container.config_declaration`,
which `celaut.proto` 6e9f198d no longer has), before any instance starts. The packer of nodo
`dev` (8f1902cd) does not write that field. A service that reads `/__config__` asks for the file
with `"config_file": true` in its `service.json`, as `e2e/client` does now. The e2e was not run
again on that nodo.

## Develop

    cargo test

The generated code of `celaut-proto` is committed, so a build needs no `protoc`. To move to a
newer `celaut.proto`, move the pin of `contract.lock` (see the next section), and regenerate with the tool that chatui uses
(`rust/tools/gen-protos`).

## License

GPL-3.0-only, because bee-rpc is.
