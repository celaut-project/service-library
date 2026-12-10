---
name: celaut-service
description: How a Celaut service, and an AI agent that runs as one, talks to its node. Use it when you write or run a service that starts dependencies, pays for them, checks the node, or packages another service. It leaves out what a service does not decide (balancing between nodes).
---

# A Celaut service and its node

A service runs on a node. A service that has `"config_file": true` in its `service.json` gets
`/__config__` (a `ConfigurationFile`), and it reads from it where its gateway is. With no such
key the node writes no file, and `NodeConfig::load` returns an error. Use the `service-library`
crate for all of this (`NodeConfig::load`, `Gateway::new`, `DependencyManager`). The wire
details come from `celaut.proto` in `crates/celaut-proto/protos/` (synced from nodo `dev`
c2a61f6f, `celaut.proto` sha256 `6e9f198d…`; see `SOURCE`).

A service that is not written in Rust uses the `celaut` command instead (the release binary
`celaut-linux-<arch>`, see the README): the same pool, with the instances kept in a file
between commands and the tokens out of reach of the service. `celaut acquire`, `release`,
`maintain` and `shutdown` are the pool; everything below applies to it too.

## What matters to a service

**Identity and credentials.** A service is an *instance* of its node. It sends no `Client`:
the node knows the caller. Each instance that the service starts has the service as its
father, and the **instance token** of the answer of `StartService` is the credential for that
instance. Keep it private and never log it: whoever has it can stop the instance and read
its balance. The library follows this: errors and `Debug` output name an instance by
`instance::token_tag`, a short hash of the token. Keep the token in memory or in the state of your
own service, and stop the instance when you stop needing it.

**Dependencies.** A dependency is a service (its SHA3-256) plus a `Configuration`.
`DependencyManager::add_service` adds one that the node has; `add_package` adds one from a
`.bee` file (it checks that every block holds what its id names, unless
`ServiceOptions::verify_package` is off; the first instance sends the file, the next ones start
by hash; a node that has the service answers after the hash and the file stops there, and a
node that holds some blocks makes the library skip them). `add_directory_package(root, block_dir,
service_id, configuration)` adds one that is stored as directories of the block store, the way
services carry their dependencies: `root/__services__/<hex id>` is the Service and
`root/__metadata__/<hex id>` the Metadata (optional), with the blocks in `block_dir`. It uses
`bee_rpc::store` to send them (a block that is a single file is checked against its id as it
leaves). Adding the same pair again gives
the same pool. `ServiceOptions` gives each dependency its own number of start attempts (5 by
default; only gateway failures are tried again), idle time, timeouts and failures.

Use an instance: `ServiceHandle::acquire` gives a `Lease` (an idle instance, or a new one:
a start can take minutes, because the node can build and boot the service first), and
dropping the lease gives the instance back. The instance given back last goes out first, so
the surplus ones go unused and the maintenance can stop them. Run your calls to it through
`Lease::call(timeout, |uri| ...)`: it records a good answer, a timeout or a failure, and the
pool stops an instance that fails or times out too often (a slow instance that still passes
the liveness check stays). Stop one that you know is broken with `Lease::stop`.

Keep the pool clean: run `spawn_maintenance(interval, tcp_is_alive)` (or `maintain` yourself
with your own liveness check) so idle and broken instances are stopped, and call `shutdown`
when the service ends. An instance that nobody stops keeps running and billing, and a stop
that fails is in the report as a leak, not as success.

**Costs.** Everything is paid in MU, the unit of the node. Ask the price before you start
(`Gateway::estimated_cost`). `Configuration.initial_mu` is the most that a start can cost you;
without it the node funds the instance for some hours of the resources that it asks for.
Read the balance of an instance with `Gateway::metrics`, and move balance with
`Gateway::modify_deposit` (positive to the instance, negative back to you). `StopService`
gives the unused balance back to you. **Not always in the answer**: if the service of the
instance declared a notice (below), the node writes it, marks the instance to stop at the end of
the notice (15 seconds by default) and answers at once with a refund of **0**. The balance comes
back to you when the stop ends, and the signed ledger has it then. A refund of 0 is not proof
that nothing came back. A stop that fails on every attempt is an error that says the instance
may still run: treat it as a leak, not as success.

**The signed offer (`Configuration.offer`).** `GetServiceEstimatedCost` gives a `Signed`
`EstimatedCost`: `valid_until` (unix seconds) and the promise `launch-load` (its load for
`cpu`, `mem` and `disk`, in parts per million; `offer::launch_scarcity` reads ASCII digits
only: strict ASCII is the rule of the contract, and nodo is being aligned). A node that keeps its offer prices the
instance at that load until `valid_until`, even if its load moves. To use it, send it back in
`Configuration.offer` of the start. The node keeps the price only if it signed the offer, the
time is not past, and the figures are those that it computes for this service and these
resources; in all other cases it ignores the offer and prices the start now. `Gateway::checked_offer`
asks for the offer and says, before you start, if the node would keep it (`offer::check`: the
signature of the node, `valid_until`, and a load for each resource; the last check needs the
pricing of the node, so it is the node's). `CheckedOffer::configuration(base)` gives `base`
with the offer when it is usable. A node with `OFFER_VALIDITY_SECONDS` 0 makes no promise
(`valid_until` 0): `OfferFault::NoPromise`, and the start is as before. With the
command: `celaut cost DEP` prints `offer` (`promise`, `valid_until`, `usable`, `fault`,
`launch_scarcity_ppm` and `hex`), `celaut acquire DEP --use-offer` starts with the offer that the
node just gave, and `--offer HEX|@FILE` with an offer that you kept (hex of its `Signed`
protobuf). An offer that the node would ignore is an error (exit 1) and starts nothing; with
`--use-offer`, a node that makes no promise starts normally (`offer.sent` is false). The
identity that must have signed it is `--peer-id`, or else the key of its signed `Peer`. The
offer is not part of the key of the pool: an instance started with an offer is reused as any
other of the same configuration.

**Checking a `Peer`.** `Gateway::verified_peer_info` is `GetPeerInfo` plus `peer::verify`, and
gives `(peer_id, Peer)`. The node gives its `Peer` only in a `Signed`: the signer of the body is
its identity (`peer_id`) and the signature covers the exact bytes of the body. There is no other
form: a `Peer` with no signature, another scheme, a signer that is not one Ed25519 key, a
`context` that is not the schema of `celaut.Peer`, or a signature that does not verify is
refused; a pinned `peer_id` must be the signer. `Verifier::connect` refuses a `Peer` that fails
(`VerifierError::BadPeer`). `reputation::verify` checks the off-chain `ReputationProof` of a node
(a `Signed`) and `reputation::pow_bits` its work (leading zero bits of the Blake2b-256 of the
signed bytes); whether the faults in it are true is the judgement of a node (`FaultEvidence`:
`read_evidence` reads it from bytes and gives the digest that the proof covers).

**Every signed message follows nodo.** A node signs a `Signed`: a `Body` with a `context` (the
schema of the type of the content), the scheme, the signer and the content bytes. The library
reads a content only if the signature verifies and the context is the schema of the type that
it needs (`signing::open_content`, `schema::is_schema_of`): an offer, a receipt or a statement
with another context is not read. A message whose hash covers its encoding is read with
`signing::decode_exact`, which refuses unknown fields. `tests/node_vectors.rs` checks the
statement, receipt, offer, `Peer`, `ReputationProof`, `FaultEvidence` and `TunnelRequest`
against vectors that the Python of nodo made; see the README. If nodo changes a field, a schema
or a formal, regenerate the vectors and the test shows what moved.

**Telling "refused" from "unreachable".** `Error::is_unreachable` is true when the gateway did
not answer. Do not count it as a fault of the node when you keep a reputation or accuse
anyone.

**Checking the node.** `StartService` answers with a start receipt that the node signed
(`ServiceInstance.receipt`). Build the pool with `DependencyManager::with_receipts` and
`ReceiptCheck::Check`: it checks the signature, the token, the service, the digest of the
variables you sent and the start amount, and stops an instance whose receipt fails. Give the
`peer_id` of the node if you know it: without it the check proves only that some key signed.
`require: true` also refuses an instance with no receipt (a node with no identity key gives
none). Every receipt is a `Signed`; its type (`StartReceipt`, `TunnelCheckpoint` or
`ObserveCheckpoint`) is the one that its `context` names (`receipt::type_of`), so
`receipt::read`, `verify`, `problems` and `check_sequence` take no type: they check any receipt. A client that holds a
`client_id` on another node must send the `Client` (`gateway::client_part`) on the calls that
need it, and keeps that id as a master secret.

**Checking what happened to an instance, and to its children.** A dependency can go away
without you: the node can stop it, its balance can run out, or the instance that started it can
die. The signed balance statements say which. `verifier::Verifier` reads the statement of an
instance that you hold, and of its children and grandchildren (the `child_bound` movements of
each account), and checks the signature of the node, the hash chain, the head and the balance
(`statement::verify`). What it finds is in `InstanceReport::findings`: `StoppedWithoutUs` (the
ledger ends with a stop that you did not ask for, with its reason), `StoppedWithMu` (it died with
MU that nobody got, because its father was gone), `RefundMismatch` (the refund that `StopService`
gave you is not in the ledger), `NotStopped`, `StatementRefused` (the node would not show it: it
can hide a death), `InvalidStatement` (the node signed something wrong), `Gap`. **It is opt-in
because a read costs MU**: build it with a budget (`VerifierConfig::with_budget(mu)`), and it
never spends more; a budget of 0 reads nothing. `Verifier::connect` takes the rates and the key
of the node from `GetPeerInfo`; give the gateway the `peer_id` (`Gateway::with_peer_id`) so the
statements must be signed by that key (`Verifier::identity_pinned`). The pool tracks what it
started and what it stopped: `DependencyManager::verify(&verifier)` reads them all and
`spawn_verifier(verifier, interval)` does it in the background (the first pass at once), keeping
the findings in `DependencyManager::findings`. `celaut verify --budget MU` does it for the
instances of the pool; each run starts from the first movement.

**Your own account.** `Gateway::balance_statement` with an empty `token` reads the account of
this service itself: the node knows the caller by its address, so you need no token. Give a
`StatementRequest` with `token: String::new()`, and keep the `head` of the answer for the next
read. The library cannot check that the account of the answer is yours, because a service does
not know its own token: it checks the signature of the node, the chain, the head and the balance,
and `kept` ties a later read to the first as far as the rows of the read show. A read costs MU,
as for any account. `Verifier::read_own_account(from_seq, to_seq, kept)` does it within the
budget of the verifier (0 and 0 reads only the head and the balance, the cheapest read). With the
command: `celaut account --budget MU [--from-seq N] [--rows N (100)] [--head SEQ:HASH]`. It
prints `balance_mu`, the `head`, the typed `movements` and a `keep` (`SEQ:HASH`) that you give
back as `--head` in the next read; with no `--from-seq` it reads only the head and the balance.
`Verifier::check` and `celaut verify` read the instances that you hold, not your own account.

**Resources and networks.** `ConfigurationFile.initial_sysresources` gives the memory limit at
the start (`NodeConfig::mem_limit`). To change it, `Gateway::modify_resources`: only a local
instance may call it, the node takes a fee from the balance of the instance, and it answers
with the resources and the balance now. `network_resolution` gives the networks that the node
maps for the service. Reach a dependency at the address of its instance (`Lease::uri`); when
it has none that you can reach, `Gateway::tunnel` sends bytes to one of its ports through the
node in one request and one answer (held in memory). The tunnel opens with a `TunnelRequest`
(the token, the `port`, and `policies`: the setting `receipts` asks for the checkpoints). For a
stream, `tunnel::open` (or
`Gateway::open_tunnel`) gives channels to and from the service and checks the signed
checkpoints of the node against the bytes that you sent and got (`tunnel::ReceiptSink`); give
the gateway the identity of the node with `Gateway::with_peer_id` so they must name it. The
node charges the traffic to the instance.

**Watching and talking.** `Gateway::observe` streams the live events of an instance that you
started (the session, metrics such as CPU, memory and balance, notices, and with options the
packets and the receipt checkpoints); the stream ends when the instance stops, and an
observation that cannot start is one notice that says why. `Gateway::chat` sends a text
message to the operator of a node, with the `client_id` of this service on that node (the node
must have it bound to a peer), in the conversation `conversation_id` (a `u64`; 0 opens one, and
only then is `topic` kept). `Gateway::chat_thread` reads the thread of the client
(`GetThread`) and takes an entry only when it passes the check of nodo
(`chat::open_entry`, `chat_signature.open_entry`): it verifies as a `celaut.chat.ChatEntry`,
the node of the connection signed it (the pinned `peer_id`, or the key of its signed `Peer`),
and its `client_ref` is the one of the client; any other entry is kept with its
`EntryFault`. Observe and chat are extensions of the node
(`celaut.observe.Observe`, `celaut.chat.Chat`): plain gRPC on the gateway address, not bee-rpc;
a node that does not serve one answers `UNIMPLEMENTED`.

**Networks.** `network_resolution` has only what the node resolved at the start. A network that
was deferred (a `${VAR}` was not set), or a later look at the members of a domain, is
`Gateway::resolve_network` (CLI: `celaut resolve --tag T --formal K=V ... [--protocol P]`;
`config` also gives `networks[].members`). Build the request with `network::request(tag, pairs,
protocols)`, with ONE tag of your `service.json` and its `formal` pairs: the library builds the
domain as nodo does (`*` all addresses, `pow:ergo`/`pow:bitcoin`, a lowercase host name with a
`.`, any other tag a domain of celaut instances with `name=<tag>`). The kind is the formal of a
file of `contract/descriptors/networks/`, never the tags or the prose; for `pow:<chain>` the
library adds `pow.rules` and the first block of the main chain (give `pow.first_block` if your
node packed with another one). The value is the `key=value` lines sorted by key, joined with
`\n`, and the node compares it with your declaration (same kind, fixed keys unchanged, `${VAR}`
filled, keys may be added).
A value that is still `${...}` is refused before the call. **The call is a grant**: if the
request fits, the node opens the returned addresses in your firewall. The answer keeps every
slot with its `internal_port`, its `transport` and its `protocol_stack` as the member declares
them (`network::slots`). Pick the slot by protocol, never by port number: nobody agrees on
ports. A port that the member does not declare has no protocol, and it is not guessed.
`protocols` (`--protocol`) are the tags of the protocols above the transport, bottom first: the
tree of the request starts at `tcp` (the descriptor `protocols/address/tcp.descriptor` of nodo,
with its formal) as the packer of nodo builds the tree of a slot and of a `service.json`
network, and the node keeps the members with a slot that speaks that path. Only `tcp` is
supported: a member reached on `udp` or on onion is not found with protocols (without them it
is), and `tcp`, `udp` or `tor-onion-v3` in `protocols` is an error. A protocol is given by its
tags only, as the list form of `protocol` / `protocol_stack` in `service.json`. A refusal is exit
code 1, a node that does not answer is 3.

**The notice before a stop.** A service asks for the notice with `"notice": true` in its
`service.json`. With no key, or with `false`, the node writes no notice and stops the instance
at once. Before the node stops or
hibernates the instance, for its father (`StopService`, `nodo kill`, a hibernation) or at the
close of the activity window, it writes `STOP <t>` or `HIBERNATE <t>` to `/dev/hvc0`, where `<t>`
is a unix time in seconds, and stops or hibernates it at `<t>` (15 seconds from the line by
default), or when the VM ends if that is earlier. **A service that does not read the device
makes the node wait all of the time at each stop.** So read it, or do not ask for the notice. A burn
of the node (`nodo burnall`), a lost VM and an instance that is out of balance get no notice:
they are stopped at once.

With the library: `notice::watch_device(notice::DEVICE)` opens the device **once** and gives
`Notice { verb, deadline }` (`Verb::Stop` or `Verb::Hibernate`; `remaining()` is the time left).
A verb that it does not know is skipped. `notice::shutdown_on_notice` (and
`spawn_shutdown_on_notice`) waits for the first notice and stops the idle instances of the pool
within its time. Both verbs stop the dependencies: a hibernation ends the VM too, the memory
with your tokens is lost, and at the wake the entrypoint runs again on the same disk with an
empty pool, while the instances that you did not stop go on billing. **An instance that a lease
holds is not stopped there**: give it back, or call `Lease::stop`. Flush your state and exit:
PID 1 that exits ends the wait at once. Do not read the device with an open for each line
(`head -n1`, `read x < /dev/hvc0`, `cat` in a pipe): a line can be lost, and a script that reaches
its end makes PID 1 exit. Only one reader should have the device: each line is read once.

With the command, a service in any language:

```sh
./my-service & APP=$!
( celaut notice --shutdown > /tmp/notice.json && kill -TERM "$APP" ) &   # the first notice stops the pool
wait "$APP"                                  # the service flushes and exits; PID 1 ends; the node stops waiting
```

`celaut notice` prints one JSON for each notice (`{"verb":"stop","deadline":...,"remaining_secs":...}`);
`--once` ends after the first, and `--shutdown` also stops every instance of the pool within the
time of the notice (`stopped`, `leaked`, and `timed_out` if the time ran out: what was not
stopped stays in the pool file for a later `shutdown`). `--device PATH` reads another device.

**Not your concern.** Choosing between nodes, and balancing the load, belong to the node of the
service and to clients. A service talks to one gateway.

## Finding a service by the problem it solves

A service that needs a capability (sort sats, summarize Markdown, solve SAT) does not need to
know which service has it. The Celaut Registry
([`celaut-project/registry`](https://github.com/celaut-project/registry)) lists *objectives*
(problems) on the Ergo blockchain, and for each one the services that cover it (*coverages*), how it is
measured (*benchmarks*) and how each service did (*results*). The library reads it
(`service_library::objectives`, `celaut objectives`); it only reads. Publishing needs the wallet of a
person to sign a transaction: the MCP server of the registry has `create_*` tools for it (it
signs with a seed in its environment, or returns the unsigned transaction), and this library
has nothing of that.

**The type id.** The reader needs the Type NFT id of the objective type, and it has no default.
Set it with the flag `--objective-type-id HEX` or the variable `CELAUT_OBJECTIVE_TYPE_ID`
(in Rust: `Objectives::with_objective_type_id`). With no id, `celaut objectives` gives `[]`,
makes no network call, and prints a one-line hint on stderr. An id must have 64 hex
characters. The ids of benchmarks, coverages and results have defaults, and you can override
them (`--benchmark-type-id`, `--coverage-type-id`, `--result-type-id`, and the variables
`CELAUT_BENCHMARK_TYPE_ID`, `CELAUT_COVERAGE_TYPE_ID`, `CELAUT_RESULT_TYPE_ID`).

**Extended objectives.** An objective that lists others in `extended_objective_boxes` inherits
their services and benchmarks, through any depth. The one that extends is the parent: a general
objective (say "pack a service") extends the specific ones (from a Dockerfile, from Nix), and
the services of the specific ones are services of the general one, never the other way.
`celaut objective` and `celaut covering` do this by default, and mark what comes from an
extended objective with `inheritedFrom`; `--no-inherit` gives only the own. `extends` and
`extendedBy` list the objectives at each side. It is the inheritance rule of the registry.

1. `celaut objectives` (`Objectives::load_objectives`): every objective, with `boxId`, `name`, `prose`, `tags`.
   Match the name, tags and prose with what you need. There is no search call: the list is
   short.
2. `celaut objective <boxId>` (`load_objective_tree`; `load_objective_tree_with(id, false)` for
   no inheritance): the objective, its `coverages` (`serviceId`: the services that solve it), and its
   `benchmarks` with their `results` and their own `coverages` (the services that *run* the
   benchmark, which are not solutions of the objective). A result has `data[].metricsValues`, which go by position
   with the `performanceMetrics` of its benchmark (`name`, `higherIsBetter`). `celaut covering
   <boxId>` gives only the services.
3. Pick a service. A coverage is a claim of whoever published it, and anyone can publish one:
   prefer a service that has results in a benchmark that measures what you need (the registry
   ranks by reputation: `profileId` is the publisher). `celaut service-info <serviceId>`
   (`service_data`, `service_metadata`) says what the chain knows of a service without
   downloading it (architecture, api, name); those two types are not minted yet in the
   registry and the answer is empty until they are.
4. Start it: the `serviceId` is the id that `celaut acquire --service HEX` and
   `DependencyManager::add_service` take. The node must have it, or get it from its peers; if
   you have the package, `--package FILE`.

```sh
celaut objectives | jq -r '.[] | [.boxId, .name] | @tsv'
celaut covering "$OBJECTIVE_BOX_ID" | jq -r '.[].serviceId'
celaut acquire --service "$SERVICE_ID"
```

The registry is read from an Ergo Explorer: `--explorer URL`, else `$CELAUT_EXPLORER_API`, else
the public one (`https://api.ergoplatform.com`). It needs no node and no wallet, so it works
before any instance is started. A failure to reach the Explorer is exit code 3
(`kind: "registry"`), and a search that finds nothing is `[]`. The Explorer is `https`: in
Rust, turn on the feature `tls` of `service-library` (the `celaut` binary has it by default;
`--no-default-features` builds a binary that is about 1 MB smaller and speaks `http://` only).
The library returns at most 100 boxes of each kind.

## Developing and packaging services

A service can be the *mother* of another: it takes the source of a service (or its own),
changes it and packs it again, then starts the result as a dependency. This is an evolving
pattern. A service **cannot** ask its node to pack: the gateway has no `Pack` call, and
`nodo pack` is a command of the operator. The way is the **packer service**,
[`bee-rpc-protocol/celaut-packer-service`](https://github.com/bee-rpc-protocol/celaut-packer-service),
which does what `nodo pack` does over HTTP on port 8080. It is a service like any other: you
start it as a dependency, and the library has a client for it (`service_library::packer`,
`celaut pack`).

1. Start the packer as a dependency. Its id is the `packer` of the `core_services` of the
   node. With the library: `DependencyManager::add_service` and `ServiceHandle::acquire`; with
   the command: `celaut acquire --service <packer id>`, which gives `{"lease", "uri"}`. If the
   node does not have the packer, give it to it first (`add_package`, or `--package FILE`); a
   start can take minutes while the node boots it.
2. Zip the project: `Dockerfile`, `service.json` and optionally `pack_config.json` (the
   layout is the one of nodo's `docs/PACKING.md`).
3. Pack. `Packer::new(&lease.uri())` and `packer.pack(&zip, &out).await`; or
   `celaut pack <lease> project.zip --out out.celaut.bee`. It waits for `GET /health`
   (the command, up to `--wait` seconds), sends `POST /pack` with no time limit (a build takes
   minutes; `with_pack_timeout` sets one), writes the answer through a partial file, and checks
   that the id that the file names is the `X-Service-Id` of the packer: on a mismatch there is no
   file. The result is `{service, path, size}`. The packer answers 415 (not a zip), 400 (the
   configuration or the packing is wrong, with a numbered list of what to fix) and 413 (too
   large); they are `Error::Packer { status, message, .. }` with the text of the packer, and
   `is_unreachable` is true when the instance does not answer.
4. `add_package(out)` (or `celaut acquire --package out.celaut.bee`): the first instance
   sends the file to your node, and the next ones start by hash.
5. Give the packer back (`release`, then `stop` or `shutdown` when you are done): an instance
   that nobody stops keeps billing.

```sh
# a service in any language, with the celaut command
celaut acquire --service "$PACKER_ID"                  # {"lease":1,"uri":"10.0.0.9:8080","new":true}
zip -qr /tmp/project.zip Dockerfile service.json
celaut pack 1 /tmp/project.zip --out /tmp/out.celaut.bee    # {"service":"<id>","path":...,"size":...}
celaut release 1 --outcome success
celaut acquire --package /tmp/out.celaut.bee --initial-mu 1000
```

`uri` is the first address that the packer declares in its interface; if you reach the packer
by another address, `celaut pack --uri IP:PORT <zip> --out FILE` takes it.

Keep the budget of the new instance small (`Configuration.initial_mu`). Packing needs the
packer to reach container registries, so give it the network that its `service.json` asks
for. A dependency of the project that names a service by its id (not a git URL or a path
inside the zip) is not in the registry of the packer, which starts empty: `Packer::has_dependency`
(`GET /registry/<id>`) says if it has it, and `Packer::upload_dependency(id, bundle)`
(`POST /registry/<id>`) gives it a gzip tar with `service`, `metadata` (if any) and
`blocks/<id>`, the bundle that `nodo pack` builds. The command has no call for this yet.

## Memory of the service

`resources::ResourceManager` is room for heavy jobs on top of the memory that the service needs
by itself (the `ResourceManager` of the Python library). Build it with `base`, the `mem_limit`
that the node gave the service at the start, and a `Resizer` (`Gateway` is one, through
`ModifyServiceSystemResources`):

```rust
let memory = ResourceManager::new(gateway.clone(), initial_mem_limit);
let lock = memory.lock(job_bytes).await?;   // waits; asks the node for base + job if the room is small
// ... allocate and work ...
lock.release().await;                        // or drop it; the limit goes back to base + what is locked
```

`lock_for(len, limit)` gives up after a time and `try_lock(len)` does not wait. The node
charges a fee per request: the manager asks for `base + locked + waiting` when memory is short,
asks for `base + locked` when the last waiter is served and memory is unlocked, and never asks
twice in a row for the same amount. It never asks for less than `base`, and never for 0: nodo
hibernates an instance with no memory. To hibernate on purpose, `hibernate()` asks for 0; it
fails while a lock is held or waits. `stats()` gives the limit now, the room that is locked and
free, what waits, and the balance in MU that the node reported on the last request. Only a local
instance may use this call.

## Not done yet

- The schema of a signed content (`schema.rs`, `Signed.Body.context`) follows nodo c2a61f6f: the
  formal names the whole `.proto` files. Nodo `dev` builds it from the text of the type and of
  the messages that it reaches (`src/identity/schemas.py`, keys `base`, `class`, `documents`,
  `language`, `type`), and `Service.schema` has the same form. Until `schema.rs` and the
  vectors follow it, a signed message of nodo `dev` is not read as one of this type, and
  `celaut-proto` stays at c2a61f6f: a copy of the newer `celaut.proto` (only its comments
  changed) breaks the check of the signed vectors.
- The optional `dev_client` of the Python library (a `Client` on the start).
- Checking that the id of the service in a package is the hash of its whole Service: the
  blocks are checked one by one, and the node checks the rest.
- Tests against a real node: everything here is tested against a fake node and the vectors
  of nodo only. The registry was read once from the public Explorer (7 objectives at the time, under
  the old name; one with 4 coverages and 5 benchmarks), but a service found there was never started.
- The verifier (`verifier`, `celaut verify`) was tested against an in-process node that signs
  its own ledgers, and the checks of `statement` against vectors that the Python of nodo made (not
  against a real node). Reading the statement of an instance
  from inside a real service, and the ancestors that a relay hides (`relayed`), were not tried.
  `celaut verify` keeps no state between runs: each run reads from the first movement, within
  its budget.
- The offer: the library checks its signature, time and load, but not that its figures are the
  ones that the node computes for the service (that needs the pricing of the node). The check of
  the quote in the `start` movement against the offer (`delegate_execution.stricter_quote`) is
  not done: a service that wants it reads the statement (`celaut account`/`verify`) and compares.
- `peer::verify` does not keep the last `ts` of a peer (anti-replay) or judge the expiry of the
  addresses; a `ReputationProof` is checked for its signature and its work, not for the
  attestation of its `ledger_proofs` or for the faults in it. The invitation (`invite.proto`, a
  QR code) is not read by the library.
- Publishing objectives, coverages, benchmarks and results. The MCP server of the registry does
  it (`create_objective` and the others); this library only reads. The extended objectives were
  checked against a fake Explorer and against the JS of the registry, but no objective of the
  public registry extends another yet, so the inheritance was not read for real.
