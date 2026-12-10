//! `celaut`: what `service-library` does, as a command, for a service in any language.
//!
//! Each command does one thing, prints JSON on stdout and ends; an error is JSON on stderr
//! with a code that is not 0. The instances that the service starts are kept in a file
//! ([`pool`]), so a later command reuses them, and their tokens never reach the service.

mod pool;

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use celaut_proto::celaut::observe::observe_event;
use celaut_proto::celaut::{
    Amount, BytesKeyValue, Configuration, ServiceInstance as Started, Signed,
};
use prost::Message;
use serde_json::{json, Value};
use service_library::chat;
use service_library::config::{grpc_uri, NodeConfig, DEFAULT_CONFIG_PATH};
use service_library::gateway::{amount, Gateway, Node};
use service_library::manager::tcp_is_alive;
use service_library::network;
use service_library::notice;
use service_library::objectives::Objectives;
use service_library::observe::ObserveOptions;
use service_library::offer::{self, CheckedOffer, OfferFault};
use service_library::package::{self, PackageInfo};
use service_library::packer::Packer;
use service_library::receipt;
use service_library::resources::Resizer;
use service_library::statement::{KeptHead, StatementError};
use service_library::verifier::{Expectation, Verifier, VerifierConfig, VerifierError};
use service_library::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use pool::Instance;

const USAGE: &str = "\
celaut: talk to the node of this Celaut service. Every answer is JSON.

Usage: celaut [GLOBAL] <command> [ARGS]

Commands:
  config                       the gateway, the memory limit and the networks
  inspect <file.bee>           the service id of a package
  cost      DEP                the estimated cost of a start, and its signed offer: {cost_mu, ...,
                               offer: {promise, valid_until, usable, fault, hex, ...}}
  acquire   DEP [--new] [--use-offer | --offer HEX|@FILE]
                               an idle instance of DEP, or a new one: {lease, uri}. With
                               --use-offer the start carries the signed offer that the node
                               just gave (Configuration.offer): the node keeps its price until
                               valid_until. --offer sends an EstimatedCost that you kept (hex of
                               its protobuf, or @file). The signature and valid_until are
                               checked first, as the node checks them, and an offer that the
                               node would ignore is an error (exit 1)
  release   <lease> [--outcome success|timeout|failure]
                               give the instance back to the pool
  stop      <lease>            stop the instance now: {refund_mu}
  list                         the instances of the pool (no tokens)
  maintain  [--idle-timeout SECS] [--max-timeouts N] [--max-failures N]
                               stop the idle instances that are old or broken
  shutdown                     stop every instance of the pool
  metrics   <lease>            the balance of the instance
  verify    --budget MU [<lease>] [--depth N (2)]
                               read the signed statements of the instances of the pool and of
                               their children and grandchildren, and say what is wrong: an
                               instance that the node stopped, MU kept, a bad statement. A read
                               costs MU: it never reads more than the budget
  account   --budget MU [--from-seq N] [--rows N (100)] [--to-seq N] [--head SEQ:HASH]
                               the signed statement of THIS service's own account (no lease
                               and no token): {balance_mu, head, keep, movements, ...}. With
                               no --from-seq it reads only the head and the balance, the cheapest
                               read. --head ties the read to an earlier one: pass the `keep` of
                               its answer. A read costs MU: it never reads more than --budget
  pack      <lease> <project.zip> --out FILE [--wait SECS (60)] [--uri IP:PORT]
                               pack a project with the packer service (the instance of
                               <lease>, or --uri): {service, path, size}
  objectives [--explorer URL]  the objectives of the Celaut Registry (celaut-project/registry).
                               It needs the objective type id: --objective-type-id or the
                               variable CELAUT_OBJECTIVE_TYPE_ID. With none, it gives []
  objective <box-id> [--no-inherit]
                               an objective, the services that cover it, its benchmarks and
                               results, with what the objectives that it extends have
                               (inheritedFrom)
  covering  <box-id> [--no-inherit]
                               only the services that cover an objective (and the objectives
                               that it extends): [{serviceId, ...}]
  service-info <service-id>    what the chain says of a service: {data, metadata}
  deposit   <lease> <MU>       move MU to the instance (negative: back to you)
  tunnel    <lease> --slot N   send stdin to a port of the instance; the answer to stdout
  observe   <lease> [--packets] [--receipts]
                               the events of the instance, one JSON per line
  notice    [--device PATH (/dev/hvc0)] [--once] [--shutdown]
                               the notices that the node writes to THIS service before it stops
                               or hibernates it, one JSON per line: {verb, deadline,
                               remaining_secs}. The service has \"notice\": true in its service.json.
                               --once ends after the first. --shutdown also stops every
                               instance of the pool within the time of the notice (it ends
                               after the first): {..., stopped, leaked}
  resize    --mem BYTES        ask the node for a memory limit for this service
  resolve   --tag T [--formal K=V]... [--protocol P]...
                               the members of a network: {tags, peers}. T is one tag of
                               service.json (*, pow:<chain>, a host name or a name); tags
                               are the tags of the kind of the domain; peers are all the
                               members, local instances and peers, each with its slots.
                               --protocol P, bottom first, are the protocols above tcp
                               that a slot must speak (not tcp, udp or tor-onion-v3).
                               The node also opens their addresses in your firewall (a
                               grant)
  chat      --client-id ID [--conversation N] [--topic T] <text>
                               a message to the operator of the node, in the conversation N
                               (0 or none opens one, named by T): {stored, reason,
                               conversation, sequence, entry, fault}. entry is the Signed
                               ChatEntry of the node (hex), its receipt; conversation and
                               sequence are read only if the node signed it for ID (fault
                               says why not)
  thread    --client-id ID [--after N]
                               the messages of ID in all its conversations, with a sequence
                               more than N (0): {latest, peer_id, client_ref, entries}; each
                               entry {sequence, conversation, from_operator, ts, body, fault,
                               entry} is read only if the node signed it for ID

DEP, one of:
  --name NAME                  an entry of <root>/.dependencies, carried under <root>
  --service HEX                carried under <root> if <root>/__services__/HEX exists,
                               otherwise a service that the node has
  --package FILE               a .bee file
and: [--root DIR (/)] [--block-dir DIR (<root>/__block__)] [--env K=V]...
     [--initial-mu MU] [--attempts N (5)] [--no-verify]

The registry is read from an Ergo Explorer (--explorer URL, $CELAUT_EXPLORER_API, or the
public one); it needs no node. The service id of a coverage is what `--service` takes.

GLOBAL:
  --config PATH                the configuration of the node (/__config__)
  --state PATH                 the pool file ($CELAUT_STATE or /tmp/celaut/pool.json)
  --peer-id ID                 the identity of the node, that the receipts must name
  --require-receipt            refuse an instance with no start receipt
  --no-receipt-check           do not check the start receipt
  --objective-type-id HEX      the Type NFT id of an objective (64 hex characters, no default;
                               or $CELAUT_OBJECTIVE_TYPE_ID). With none, `objectives` gives []
  --benchmark-type-id HEX      the same for a benchmark, a coverage and a result: each has a
  --coverage-type-id HEX       default. The variables are $CELAUT_BENCHMARK_TYPE_ID,
  --result-type-id HEX         $CELAUT_COVERAGE_TYPE_ID and $CELAUT_RESULT_TYPE_ID

Exit codes: 0 done, 1 refused or failed, 2 bad arguments, 3 the node is unreachable.
";

/// The flags that take no value.
const SWITCHES: &[&str] = &[
    "new",
    "no-verify",
    "packets",
    "receipts",
    "once",
    "shutdown",
    "no-inherit",
    "require-receipt",
    "no-receipt-check",
    "use-offer",
    "help",
];

/// What went wrong, as the command tells it.
#[derive(Debug)]
enum Fail {
    Usage(String),
    Library(Error),
    Other(String),
}

impl From<Error> for Fail {
    fn from(e: Error) -> Self {
        Fail::Library(e)
    }
}

impl From<std::io::Error> for Fail {
    fn from(e: std::io::Error) -> Self {
        Fail::Other(e.to_string())
    }
}

type Res<T> = Result<T, Fail>;

fn usage(message: impl Into<String>) -> Fail {
    Fail::Usage(message.into())
}

/// The words of the command line: the positional ones, and the flags with their values.
struct Args {
    words: Vec<String>,
    flags: Vec<(String, Option<String>)>,
}

impl Args {
    fn parse(raw: impl Iterator<Item = String>) -> Res<Self> {
        let mut raw = raw.peekable();
        let mut args = Args {
            words: Vec::new(),
            flags: Vec::new(),
        };
        while let Some(word) = raw.next() {
            let Some(flag) = word.strip_prefix("--") else {
                args.words.push(word);
                continue;
            };
            if let Some((name, value)) = flag.split_once('=') {
                args.flags.push((name.to_string(), Some(value.to_string())));
            } else if SWITCHES.contains(&flag) {
                args.flags.push((flag.to_string(), None));
            } else {
                let value = raw
                    .next()
                    .ok_or_else(|| usage(format!("--{flag} needs a value")))?;
                args.flags.push((flag.to_string(), Some(value)));
            }
        }
        Ok(args)
    }

    fn has(&self, name: &str) -> bool {
        self.flags.iter().any(|(n, _)| n == name)
    }

    fn value(&self, name: &str) -> Option<&str> {
        self.flags
            .iter()
            .rev()
            .find(|(n, _)| n == name)
            .and_then(|(_, v)| v.as_deref())
    }

    fn values<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a str> {
        self.flags
            .iter()
            .filter(move |(n, _)| n == name)
            .filter_map(|(_, v)| v.as_deref())
    }

    fn number<T: std::str::FromStr>(&self, name: &str) -> Res<Option<T>> {
        self.value(name)
            .map(|v| {
                v.parse()
                    .map_err(|_| usage(format!("--{name} {v:?} is not a number")))
            })
            .transpose()
    }

    fn word(&self, at: usize, what: &str) -> Res<&str> {
        self.words
            .get(at)
            .map(String::as_str)
            .ok_or_else(|| usage(format!("missing {what}")))
    }

    fn lease(&self) -> Res<u64> {
        let word = self.word(1, "the lease")?;
        word.parse()
            .map_err(|_| usage(format!("{word:?} is not a lease")))
    }
}

/// Where a dependency comes from.
enum Source {
    /// The node has it.
    Hash,
    /// A file, or directories under a root, that the first start sends.
    Package(PathBuf, Box<PackageInfo>),
}

struct Dep {
    id: [u8; 32],
    source: Source,
    configuration: Configuration,
    attempts: u32,
}

impl Dep {
    fn hex(&self) -> String {
        hex::encode(self.id)
    }

    /// The key of the pool: what the instance was started with. The offer is not in it: it
    /// is the price of one start and changes at each one, and it does not change the
    /// instance that the pool holds.
    fn configuration_key(&self) -> String {
        let mut configuration = self.configuration.clone();
        configuration.offer = None;
        hex::encode(configuration.encode_to_vec())
    }
}

fn service_id(text: &str) -> Res<[u8; 32]> {
    let mut id = [0u8; 32];
    hex::decode_to_slice(text.trim(), &mut id)
        .map_err(|_| usage(format!("{text:?} is not a service id (64 hex digits)")))?;
    Ok(id)
}

/// The id of `name` in `<root>/.dependencies`, which the packer writes (`NAME=<hex id>`).
fn named(root: &Path, name: &str) -> Res<[u8; 32]> {
    let path = root.join(".dependencies");
    let text = std::fs::read_to_string(&path)
        .map_err(|e| Fail::Other(format!("{}: {e}", path.display())))?;
    let id = text
        .lines()
        .filter_map(|l| l.split_once('='))
        .find(|(k, _)| k.trim() == name)
        .map(|(_, v)| v.trim())
        .ok_or_else(|| Fail::Other(format!("no {name} in {}", path.display())))?;
    service_id(id)
}

fn configuration(args: &Args) -> Res<Configuration> {
    let mut env = Vec::new();
    for pair in args.values("env") {
        let (key, value) = pair
            .split_once('=')
            .ok_or_else(|| usage(format!("--env {pair:?} is not K=V")))?;
        env.push(BytesKeyValue {
            key: key.to_string(),
            value: Some(value.as_bytes().to_vec()),
        });
    }
    let initial_mu = args
        .number::<u128>("initial-mu")?
        .map(|n| Amount { n: n.to_string() });
    Ok(Configuration {
        environment_variables: env,
        initial_mu,
        ..Default::default()
    })
}

/// The dependency that the flags name. `sent` are the services that the node has already:
/// those start by hash, and their files are not read again.
fn dependency(args: &Args, sent: &[String]) -> Res<Dep> {
    let root = PathBuf::from(args.value("root").unwrap_or("/"));
    let blocks = args
        .value("block-dir")
        .map(PathBuf::from)
        .unwrap_or_else(|| root.join("__block__"));
    let configuration = configuration(args)?;
    let attempts = args.number::<u32>("attempts")?.unwrap_or(5).max(1);
    let was_sent = |id: &[u8; 32]| sent.contains(&hex::encode(id));

    let directory = |id: [u8; 32]| -> Res<Source> {
        if was_sent(&id) {
            return Ok(Source::Hash);
        }
        let info = package::inspect_directory(&root, &blocks, id)?;
        Ok(Source::Package(root.clone(), Box::new(info)))
    };
    let (id, source) = match (
        args.value("name"),
        args.value("service"),
        args.value("package"),
    ) {
        (Some(name), None, None) => {
            let id = named(&root, name)?;
            (id, directory(id)?)
        }
        (None, Some(hex), None) => {
            let id = service_id(hex)?;
            if root.join("__services__").join(hex::encode(id)).exists() {
                (id, directory(id)?)
            } else {
                (id, Source::Hash)
            }
        }
        (None, None, Some(file)) => {
            let info = package::inspect(Path::new(file))?;
            let id = info.service_id;
            if was_sent(&id) {
                (id, Source::Hash)
            } else {
                if !args.has("no-verify") {
                    package::verify_blocks(Path::new(file))?;
                }
                (id, Source::Package(PathBuf::from(file), Box::new(info)))
            }
        }
        _ => return Err(usage("give one of --name, --service or --package")),
    };
    Ok(Dep {
        id,
        source,
        configuration,
        attempts,
    })
}

struct Context {
    config_path: PathBuf,
    state: PathBuf,
    peer_id: Option<String>,
    check_receipt: bool,
    require_receipt: bool,
}

impl Context {
    fn config(&self) -> Res<NodeConfig> {
        Ok(NodeConfig::load_from(&self.config_path)?)
    }

    fn gateway(&self) -> Res<Gateway> {
        let gateway = Gateway::new(&self.config()?.gateway)?;
        Ok(match &self.peer_id {
            Some(peer) => gateway.with_peer_id(peer.clone()),
            None => gateway,
        })
    }

    fn pool<R>(&self, f: impl FnOnce(&mut pool::Pool) -> R) -> Res<R> {
        Ok(pool::with(&self.state, f)?)
    }

    /// The token of a lease that the pool holds.
    fn token(&self, lease: u64) -> Res<String> {
        self.pool(|p| p.get(lease).filter(|i| i.leased).map(|i| i.token.clone()))?
            .ok_or_else(|| Fail::Other(format!("no lease {lease}")))
    }

    /// The faults of the start receipt, if it is checked.
    fn receipt_faults(&self, started: &Started, dep: &Dep) -> Option<String> {
        if !self.check_receipt {
            return None;
        }
        let Some(receipt) = &started.receipt else {
            return self
                .require_receipt
                .then(|| "the node gave no receipt".to_string());
        };
        let initial = dep.configuration.initial_mu.as_ref().map(|a| a.n.as_str());
        let faults = service_library::receipt::check_start(
            receipt,
            &started.envs_salt,
            self.peer_id.as_deref(),
            &started.token,
            &dep.id,
            &dep.configuration.environment_variables,
            initial,
        );
        (!faults.is_empty()).then(|| {
            faults
                .iter()
                .map(|f| f.to_string())
                .collect::<Vec<_>>()
                .join("; ")
        })
    }

    /// Start an instance of `dep`: the attempts that a gateway failure allows, the check of
    /// the receipt and of the address. An instance that is not usable is stopped.
    async fn launch(&self, gateway: &Gateway, dep: &Dep) -> Res<(String, String)> {
        let mut attempt = 1;
        let started = loop {
            let result = match &dep.source {
                Source::Hash => gateway.start(dep.id, dep.configuration.clone()).await,
                Source::Package(path, info) => {
                    gateway
                        .start_package(path, info, dep.configuration.clone())
                        .await
                }
            };
            match result {
                Ok(started) => break started,
                Err(Error::Gateway { .. }) if attempt < dep.attempts => {
                    tokio::time::sleep(Duration::from_millis(500 * u64::from(attempt))).await;
                    attempt += 1;
                }
                Err(Error::Gateway {
                    operation,
                    unreachable,
                    message,
                    ..
                }) => {
                    return Err(Fail::Library(Error::Gateway {
                        operation,
                        attempts: attempt,
                        unreachable,
                        message,
                    }))
                }
                Err(other) => return Err(other.into()),
            }
        };
        if matches!(dep.source, Source::Package(..)) {
            let service = dep.hex();
            self.pool(|p| {
                if !p.sent.contains(&service) {
                    p.sent.push(service);
                }
            })?;
        }
        let unusable = match self.receipt_faults(&started, dep) {
            Some(faults) => Some(Error::Receipt(faults)),
            None => started
                .instance
                .as_ref()
                .ok_or_else(|| Error::Protocol("the node gave no addresses".to_string()))
                .and_then(grpc_uri)
                .err(),
        };
        if let Some(e) = unusable {
            // An instance that the service cannot use or trust must not stay on the node.
            let _ = gateway.stop_with_retries(&started.token).await;
            return Err(e.into());
        }
        let uri = grpc_uri(started.instance.as_ref().expect("checked above"))?;
        Ok((uri, started.token))
    }

    /// Stop the instances `taken` out of the pool. The ones that do not stop go back to it,
    /// so that a later `shutdown` tries them again.
    async fn stop_all(&self, gateway: &Gateway, taken: Vec<Instance>) -> Res<Value> {
        self.stop_all_within(gateway, taken, None).await
    }

    /// Stop the instances, and give the time that `within` says at most (`None`: no limit).
    /// What is not stopped when the time ends stays in the pool as a leak, so a later
    /// `shutdown` can try again: its token is not lost. `timed_out` says it ended that way.
    async fn stop_all_within(
        &self,
        gateway: &Gateway,
        taken: Vec<Instance>,
        within: Option<Duration>,
    ) -> Res<Value> {
        let end = within.map(|d| tokio::time::Instant::now() + d);
        let mut stopped = 0;
        let mut leaked = Vec::new();
        let mut timed_out = false;
        let mut rest = taken.into_iter();
        while let Some(instance) = rest.next() {
            let attempt = gateway.stop_with_retries(&instance.token);
            let result = match end {
                Some(end) => tokio::time::timeout_at(end, attempt).await.ok(),
                None => Some(attempt.await),
            };
            match result {
                Some(Ok(_)) => stopped += 1,
                Some(Err(_)) => leaked.push(Instance {
                    leased: false,
                    ..instance
                }),
                None => {
                    timed_out = true;
                    leaked.push(Instance {
                        leased: false,
                        ..instance
                    });
                    leaked.extend(rest.map(|i| Instance { leased: false, ..i }));
                    break;
                }
            }
        }
        let leaked_count = leaked.len();
        if !leaked.is_empty() {
            self.pool(|p| p.instances.extend(leaked))?;
        }
        let mut report = json!({ "stopped": stopped, "leaked": leaked_count });
        if timed_out {
            report["timed_out"] = json!(true);
        }
        Ok(report)
    }
}

/// The members of a network with all their ports, so the caller picks the port of the
/// protocol it needs.
fn members(instances: &[celaut_proto::celaut::Instance]) -> Vec<Value> {
    instances
        .iter()
        .map(|i| {
            let slots: Vec<Value> = network::slots(i)
                .into_iter()
                .map(|s| {
                    json!({
                        "internal_port": s.internal_port,
                        "transport": s.transport,
                        "protocol_stack": s.protocol_stack,
                        "uris": s.uris,
                    })
                })
                .collect();
            json!({ "slots": slots })
        })
        .collect()
}

/// What a caller can say of the offer that the node gave, as JSON.
fn offer_json(checked: &CheckedOffer) -> Value {
    let cost = &checked.cost;
    let load: serde_json::Map<String, Value> = offer::launch_scarcity(cost)
        .into_iter()
        .map(|(k, v)| (k.to_string(), json!(v)))
        .collect();
    let mut answer = json!({
        "promise": cost.valid_until > 0,
        "valid_until": cost.valid_until,
        "signed": !checked.offer.signature.is_empty(),
        "usable": checked.is_usable(),
        "fault": checked.verdict.as_ref().err().map(|e| e.to_string()),
        "launch_scarcity_ppm": load,
    });
    if cost.valid_until > 0 {
        // The bytes of the Signed offer, to give back with `acquire --offer`.
        answer["hex"] = json!(hex::encode(checked.offer.encode_to_vec()));
    }
    answer
}

/// `--offer HEX|@FILE` is a `Signed` `EstimatedCost` that the caller kept. `--use-offer` asks the
/// node for one now. Either way the offer goes in `Configuration.offer` of `dep` only if the
/// node would keep its price: it has a `valid_until` that is not past, and the signature of the
/// node. An offer that the node would ignore is an error, except a node that makes no promise
/// (`valid_until` 0) with `--use-offer`, which starts as before. The answer is the `offer` of
/// the output of `acquire`, or `None` when no flag asks for one.
async fn attach_offer(args: &Args, gateway: &Gateway, dep: &mut Dep) -> Res<Option<Value>> {
    let now = pool::now() as i64;
    if let Some(source) = args.value("offer") {
        let bytes = match source.strip_prefix('@') {
            Some(path) => std::fs::read(path)
                .map_err(|e| Fail::Other(format!("--offer {path}: {e}")))
                .map(|b| {
                    // A file may hold the hex too.
                    match std::str::from_utf8(&b).ok().map(str::trim).map(hex::decode) {
                        Some(Ok(decoded)) if !decoded.is_empty() => decoded,
                        _ => b,
                    }
                })?,
            None => hex::decode(source.trim())
                .map_err(|_| usage("--offer is the hex of a Signed EstimatedCost, or @FILE"))?,
        };
        let signed = Signed::decode(bytes.as_slice())
            .map_err(|e| usage(format!("--offer is not a Signed: {e}")))?;
        let cost = offer::content(&signed)
            .ok_or_else(|| usage("--offer is not a Signed EstimatedCost".to_string()))?;
        let peer_id = match gateway.peer_id() {
            Some(pinned) => pinned.to_string(),
            None => gateway.verified_peer_info().await?.0,
        };
        let checked = CheckedOffer {
            verdict: offer::check(&signed, &peer_id, now).map(|_| ()),
            offer: signed,
            cost,
            peer_id,
        };
        return finish_offer(checked, dep, false);
    }
    if args.has("use-offer") {
        let checked = gateway
            .checked_offer(dep.id, dep.configuration.clone(), now)
            .await?;
        return finish_offer(checked, dep, true);
    }
    Ok(None)
}

fn finish_offer(
    checked: CheckedOffer,
    dep: &mut Dep,
    tolerate_no_promise: bool,
) -> Res<Option<Value>> {
    let mut status = offer_json(&checked);
    match &checked.verdict {
        Ok(()) => {
            dep.configuration = checked.configuration(dep.configuration.clone());
            status["sent"] = json!(true);
        }
        Err(OfferFault::NoPromise) if tolerate_no_promise => status["sent"] = json!(false),
        Err(fault) => {
            return Err(Fail::Other(format!(
                "the offer would be ignored by the node: {fault}"
            )))
        }
    }
    Ok(Some(status))
}

/// The tags of the domain of a network (`Service.Network.domain`), for the output.
fn domain_tags(network: Option<&celaut_proto::celaut::service::Network>) -> Vec<String> {
    network
        .and_then(|n| n.domain.as_ref())
        .and_then(|d| d.descriptor.as_ref())
        .map(|d| d.tags.clone())
        .unwrap_or_default()
}

fn mu(a: Option<&Amount>) -> Res<String> {
    Ok(amount(a)?.to_string())
}

/// The fields of an event of `observe`, for a reader (`contract/extensions/observe.proto`).
fn event_data(payload: &observe_event::Payload) -> Value {
    use observe_event::Payload;
    match payload {
        Payload::Session(s) => json!({
            "instance_id": s.instance_id,
            "tag": s.tag,
            "capture_mode": s.capture_mode,
            "degraded_reason": s.degraded_reason,
            "link_type": s.link_type,
            "snaplen": s.snaplen,
            "balance": s.balance,
        }),
        Payload::Metrics(m) => json!({
            "alive": m.alive,
            "cpu_percent": m.cpu_percent,
            "cpu_peak_percent": m.cpu_peak_percent,
            "mem_bytes": m.mem_bytes,
            "mem_peak_bytes": m.mem_peak_bytes,
            "disk_read_bytes": m.disk_read_bytes,
            "disk_write_bytes": m.disk_write_bytes,
            "net_rx_bytes": m.net_rx_bytes,
            "net_tx_bytes": m.net_tx_bytes,
            "net_rx_packets": m.net_rx_packets,
            "net_tx_packets": m.net_tx_packets,
            "balance": m.balance,
        }),
        Payload::Packet(p) => json!({
            "direction": p.direction,
            "transport": p.transport,
            "protocol": p.protocol,
            "tcp_flags": p.tcp_flags,
            "src": p.src,
            "dst": p.dst,
            "frame_len": p.frame_len,
            "peer_kind": p.peer_kind,
            "peer_instance_id": p.peer_instance_id,
            "peer_tag": p.peer_tag,
            "peer_relationship": p.peer_relationship,
            "peer_host": p.peer_host,
            "source": p.source,
            "frame_timestamp": p.frame_timestamp,
        }),
        Payload::Notice(n) => json!({ "message": n.message, "degraded": n.degraded }),
        // A Signed ObserveCheckpoint: its fields, and why it is not valid (empty: valid).
        Payload::Receipt(r) => match receipt::read(r) {
            Some(c) => json!({
                "kind": c.kind,
                "plane": c.plane,
                "seq": c.seq,
                "coverage": c.coverage,
                "capture_mode": c.capture_mode,
                "degraded_reason": c.degraded_reason,
                "problems": receipt::problems(r, None, None, None),
            }),
            None => json!({ "problems": receipt::problems(r, None, None, None) }),
        },
    }
}

async fn run(args: Args) -> Res<Value> {
    let ctx = Context {
        config_path: PathBuf::from(args.value("config").unwrap_or(DEFAULT_CONFIG_PATH)),
        state: args
            .value("state")
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("CELAUT_STATE").map(PathBuf::from))
            .unwrap_or_else(|| PathBuf::from(pool::DEFAULT_STATE)),
        peer_id: args.value("peer-id").map(str::to_string),
        check_receipt: !args.has("no-receipt-check"),
        require_receipt: args.has("require-receipt"),
    };
    let command = args.word(0, "a command (see --help)")?;
    match command {
        "config" => {
            let config = ctx.config()?;
            let networks: Vec<Value> = config
                .file
                .network_resolution
                .iter()
                .map(|n| {
                    let peers: Vec<String> = n
                        .peer_instances
                        .iter()
                        .filter_map(|i| grpc_uri(i).ok())
                        .collect();
                    json!({
                        "tags": domain_tags(n.network.as_ref()),
                        "peers": peers,
                        "members": members(&n.peer_instances),
                    })
                })
                .collect();
            Ok(json!({
                "gateway": config.gateway,
                "mem_limit": config.mem_limit,
                "networks": networks,
            }))
        }
        "pack" => {
            // `pack <lease> <zip>`, or `pack --uri IP:PORT <zip>`.
            let zip = args
                .word(if args.has("uri") { 1 } else { 2 }, "the project zip")?
                .to_string();
            let out = args
                .value("out")
                .ok_or_else(|| usage("pack needs --out FILE"))?
                .to_string();
            let wait = args.number::<u64>("wait")?.unwrap_or(60);
            let uri = match args.value("uri") {
                Some(uri) => uri.to_string(),
                None => {
                    let lease = args.lease()?;
                    ctx.pool(|p| {
                        p.instances
                            .iter()
                            .find(|i| i.id == lease)
                            .map(|i| i.uri.clone())
                    })?
                    .ok_or_else(|| Fail::Other(format!("no lease {lease}")))?
                }
            };
            let packer = Packer::new(&uri);
            // A packer that was just started may not answer yet.
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(wait);
            loop {
                match packer.health().await {
                    Ok(()) => break,
                    Err(e) if e.is_unreachable() && std::time::Instant::now() < deadline => {
                        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                    }
                    Err(e) => return Err(e.into()),
                }
            }
            let packed = packer.pack(Path::new(&zip), Path::new(&out)).await?;
            Ok(json!({
                "service": packed.service_id,
                "path": packed.path,
                "size": packed.size,
            }))
        }
        "objectives" | "objective" | "covering" | "service-info" => {
            let mut objectives = match args.value("explorer") {
                Some(url) => Objectives::new(url)?.with_type_ids_from_env()?,
                None => Objectives::from_env()?,
            };
            // A flag wins over the variable.
            if let Some(id) = args.value("objective-type-id") {
                objectives = objectives.with_objective_type_id(id)?;
            }
            if let Some(id) = args.value("benchmark-type-id") {
                objectives = objectives.with_benchmark_type_id(id)?;
            }
            if let Some(id) = args.value("coverage-type-id") {
                objectives = objectives.with_coverage_type_id(id)?;
            }
            if let Some(id) = args.value("result-type-id") {
                objectives = objectives.with_result_type_id(id)?;
            }
            if matches!(command, "objectives" | "objective")
                && objectives.type_ids().objective.is_empty()
            {
                eprintln!("celaut: no objective type id. Set it with --objective-type-id or CELAUT_OBJECTIVE_TYPE_ID.");
            }
            match command {
                "objectives" => Ok(serde_json::to_value(objectives.load_objectives().await?)
                    .map_err(|e| Fail::Other(e.to_string()))?),
                "objective" => Ok(serde_json::to_value(
                    objectives
                        .load_objective_tree_with(
                            args.word(1, "the box id of the objective")?,
                            !args.has("no-inherit"),
                        )
                        .await?,
                )
                .map_err(|e| Fail::Other(e.to_string()))?),
                "covering" => Ok(serde_json::to_value(
                    objectives
                        .load_coverages_inherited(
                            args.word(1, "the box id of the objective")?,
                            !args.has("no-inherit"),
                        )
                        .await?,
                )
                .map_err(|e| Fail::Other(e.to_string()))?),
                _ => {
                    let id = args.word(1, "the service id")?;
                    Ok(json!({
                        "data": objectives.service_data(id).await?,
                        "metadata": objectives.service_metadata(id).await?,
                    }))
                }
            }
        }
        "inspect" => {
            let info = package::inspect(Path::new(args.word(1, "the package")?))?;
            Ok(json!({ "service": hex::encode(info.service_id) }))
        }
        "cost" => {
            let dep = dependency(&args, &[])?;
            let now = pool::now() as i64;
            let checked = ctx
                .gateway()?
                .checked_offer(dep.id, dep.configuration.clone(), now)
                .await?;
            let cost = &checked.cost;
            Ok(json!({
                "service": dep.hex(),
                "cost_mu": mu(cost.cost.as_ref())?,
                "init_maintenance_cost_mu": mu(cost.init_maintenance_cost.as_ref())?,
                "max_maintenance_cost_mu": mu(cost.max_maintenance_cost.as_ref())?,
                "offer": offer_json(&checked),
            }))
        }
        "acquire" => {
            let sent = ctx.pool(|p| p.sent.clone())?;
            let mut dep = dependency(&args, &sent)?;
            let (service, key) = (dep.hex(), dep.configuration_key());
            if !args.has("new") {
                let idle = ctx.pool(|p| {
                    p.take_idle(&service, &key).map(|i| {
                        i.leased = true;
                        (i.id, i.uri.clone())
                    })
                })?;
                if let Some((lease, uri)) = idle {
                    return Ok(json!({ "lease": lease, "uri": uri, "new": false }));
                }
            }
            let gateway = ctx.gateway()?;
            let offer = attach_offer(&args, &gateway, &mut dep).await?;
            let (uri, token) = ctx.launch(&gateway, &dep).await?;
            let lease = ctx.pool(|p| {
                let id = p.next_id();
                p.instances.push(Instance {
                    id,
                    service,
                    configuration: key,
                    uri: uri.clone(),
                    token,
                    leased: true,
                    last_used: pool::now(),
                    timeouts: 0,
                    failures: 0,
                });
                id
            })?;
            let mut answer = json!({ "lease": lease, "uri": uri, "new": true });
            if let Some(offer) = offer {
                answer["offer"] = offer;
            }
            Ok(answer)
        }
        "release" => {
            let lease = args.lease()?;
            let outcome = args.value("outcome");
            if !matches!(outcome, None | Some("success" | "timeout" | "failure")) {
                return Err(usage("--outcome is success, timeout or failure"));
            }
            let found = ctx.pool(|p| {
                let Some(i) = p.get(lease).filter(|i| i.leased) else {
                    return false;
                };
                match outcome {
                    Some("success") => {
                        i.timeouts = 0;
                        i.failures = 0;
                    }
                    Some("timeout") => i.timeouts += 1,
                    Some("failure") => i.failures += 1,
                    _ => {}
                }
                i.leased = false;
                i.last_used = pool::now();
                true
            })?;
            if !found {
                return Err(Fail::Other(format!("no lease {lease}")));
            }
            Ok(json!({}))
        }
        "stop" => {
            let lease = args.lease()?;
            let gateway = ctx.gateway()?;
            let instance = ctx
                .pool(|p| p.remove(lease))?
                .ok_or_else(|| Fail::Other(format!("no lease {lease}")))?;
            match gateway.stop_with_retries(&instance.token).await {
                Ok(refund) => Ok(json!({ "refund_mu": refund.to_string() })),
                Err(e) => {
                    // It may still run: keep it, so that `shutdown` tries again.
                    ctx.pool(|p| p.instances.push(instance))?;
                    Err(e.into())
                }
            }
        }
        "list" => {
            let now = pool::now();
            let instances = ctx.pool(|p| {
                p.instances
                    .iter()
                    .map(|i| {
                        json!({
                            "lease": i.id,
                            "service": i.service,
                            "uri": i.uri,
                            "leased": i.leased,
                            "idle_secs": if i.leased { 0 } else { now.saturating_sub(i.last_used) },
                            "timeouts": i.timeouts,
                            "failures": i.failures,
                        })
                    })
                    .collect::<Vec<_>>()
            })?;
            Ok(json!({ "instances": instances }))
        }
        "maintain" => {
            let idle_timeout = args.number::<u64>("idle-timeout")?.unwrap_or(60 * 60);
            let max_timeouts = args.number::<u32>("max-timeouts")?.unwrap_or(5);
            let max_failures = args.number::<u32>("max-failures")?.unwrap_or(20);
            let gateway = ctx.gateway()?;
            let now = pool::now();
            // The candidates leave the pool for the pass, so no `acquire` takes them.
            let candidates = ctx.pool(|p| {
                let (out, keep) = p.instances.drain(..).partition(|i: &Instance| {
                    !i.leased
                        && (now.saturating_sub(i.last_used) > idle_timeout
                            || i.timeouts > max_timeouts
                            || i.failures > max_failures)
                });
                p.instances = keep;
                out
            })?;
            let mut to_stop = Vec::new();
            let mut kept = Vec::new();
            for i in candidates {
                let idle_too_long = now.saturating_sub(i.last_used) > idle_timeout;
                // A slow instance that still answers is kept.
                let dead = i.failures > max_failures
                    || (i.timeouts > max_timeouts && !tcp_is_alive(i.uri.clone()).await);
                if idle_too_long || dead {
                    to_stop.push(i);
                } else {
                    kept.push(i);
                }
            }
            if !kept.is_empty() {
                ctx.pool(|p| p.instances.extend(kept))?;
            }
            ctx.stop_all(&gateway, to_stop).await
        }
        "shutdown" => {
            let gateway = ctx.gateway()?;
            let all = ctx.pool(|p| std::mem::take(&mut p.instances))?;
            ctx.stop_all(&gateway, all).await
        }
        "metrics" => {
            let token = ctx.token(args.lease()?)?;
            let m = ctx.gateway()?.metrics(&token).await?;
            Ok(json!({ "balance_mu": mu(m.balance.as_ref())?, "hibernated": m.hibernated }))
        }
        "verify" => {
            let budget = args.number::<u128>("budget")?.ok_or_else(|| {
                usage("verify needs --budget MU: a read of a statement costs MU".to_string())
            })?;
            let mut config = VerifierConfig::with_budget(budget);
            if let Some(depth) = args.number::<u32>("depth")? {
                config.max_depth = depth;
            }
            let only = match args.words.get(1) {
                Some(_) => Some(args.lease()?),
                None => None,
            };
            let instances: Vec<(u64, String)> = ctx.pool(|p| {
                p.instances
                    .iter()
                    .filter(|i| only.is_none_or(|id| i.id == id))
                    .map(|i| (i.id, i.token.clone()))
                    .collect()
            })?;
            if let Some(id) = only {
                if instances.is_empty() {
                    return Err(Fail::Other(format!("no lease {id}")));
                }
            }
            let verifier =
                Verifier::connect(ctx.gateway()?, config)
                    .await
                    .map_err(|e| match e {
                        VerifierError::Node(e) => Fail::Library(e),
                        other => Fail::Other(other.to_string()),
                    })?;
            let mut reports = Vec::new();
            for (lease, token) in instances {
                let report = verifier.check(&token, Expectation::default()).await;
                reports.push(json!({ "lease": lease, "report": report }));
            }
            let (spent, left) = verifier.budget();
            Ok(json!({
                "identity_pinned": verifier.identity_pinned(),
                "spent_mu": spent,
                "budget_left_mu": left,
                "instances": reports,
            }))
        }
        "account" => {
            let budget = args.number::<u128>("budget")?.ok_or_else(|| {
                usage("account needs --budget MU: a read of a statement costs MU".to_string())
            })?;
            let from_seq = args.number::<u64>("from-seq")?.unwrap_or(0);
            let rows = args.number::<u64>("rows")?.unwrap_or(100).max(1);
            let to_seq = match args.number::<u64>("to-seq")? {
                Some(to) => to,
                // No range: the head only. A start: that many rows, and not all of them.
                None if from_seq == 0 => 0,
                None => from_seq + rows - 1,
            };
            let kept = args.value("head").map(parse_head).transpose()?;
            let verifier = Verifier::connect(ctx.gateway()?, VerifierConfig::with_budget(budget))
                .await
                .map_err(|e| match e {
                    VerifierError::Node(e) => Fail::Library(e),
                    other => Fail::Other(other.to_string()),
                })?;
            let read = verifier
                .read_own_account(from_seq, to_seq, kept.as_ref())
                .await
                .map_err(statement_fail)?;
            let movements: Vec<Value> = read
                .movements
                .iter()
                .map(|m| {
                    json!({
                        "seq": m.seq,
                        "ts": m.ts,
                        "kind": m.kind.name(),
                        "amount_mu": m.amount.to_string(),
                        "balance_after_mu": m.balance_after.to_string(),
                        "instance_ref": m.instance_ref,
                        "detail": m.detail,
                        "hash": m.hash,
                    })
                })
                .collect();
            let (spent, left) = verifier.budget();
            Ok(json!({
                "account_ref": service_library::statement::hex_of(&read.statement.account_ref),
                "balance_mu": read.balance.to_string(),
                "head": { "seq": read.head.seq, "hash": read.head.hash },
                // What `--head` takes in the next read.
                "keep": format!("{}:{}", read.head.seq, read.head.hash),
                "movements": movements,
                "next_from_seq": read.next_from_seq,
                "gap": read.gap,
                "relayed": read.relayed,
                "identity_pinned": verifier.identity_pinned(),
                "spent_mu": spent,
                "budget_left_mu": left,
            }))
        }
        "deposit" => {
            let token = ctx.token(args.lease()?)?;
            let text = args.word(2, "the MU to move")?;
            let difference: i128 = text
                .parse()
                .map_err(|_| usage(format!("{text:?} is not a number of MU")))?;
            let out = ctx.gateway()?.modify_deposit(&token, difference).await?;
            Ok(json!({ "success": out.accepted, "message": out.reason }))
        }
        "tunnel" => {
            let token = ctx.token(args.lease()?)?;
            let slot = args
                .number::<u16>("slot")?
                .ok_or_else(|| usage("tunnel needs --slot"))?;
            let mut payload = Vec::new();
            tokio::io::stdin().read_to_end(&mut payload).await?;
            let answer = ctx.gateway()?.tunnel(&token, slot, &payload).await?;
            let mut out = tokio::io::stdout();
            out.write_all(&answer).await?;
            out.flush().await?;
            Ok(Value::Null)
        }
        "observe" => {
            let token = ctx.token(args.lease()?)?;
            let options = ObserveOptions {
                packets: args.has("packets"),
                receipts: args.has("receipts"),
            };
            let mut observation = ctx.gateway()?.observe(&token, options).await?;
            let mut out = tokio::io::stdout();
            while let Some(event) = observation.events.recv().await {
                let event = event?;
                let line = json!({
                    "time": event.time,
                    "kind": event.kind,
                    "data": event.payload.as_ref().map(event_data),
                    "payload": event.payload.map(|p| format!("{p:?}")),
                });
                out.write_all(format!("{line}\n").as_bytes()).await?;
                out.flush().await?;
            }
            Ok(Value::Null)
        }
        "notice" => {
            let device = args.value("device").unwrap_or(notice::DEVICE);
            let shutdown = args.has("shutdown");
            let once = args.has("once") || shutdown;
            let mut notices = notice::watch_device(device).await?;
            let mut out = tokio::io::stdout();
            while let Some(received) = notices.next().await {
                let remaining = received.remaining();
                let mut line = json!({
                    "verb": received.verb,
                    "deadline": received.deadline,
                    "remaining_secs": remaining.as_secs(),
                });
                if shutdown {
                    // Both verbs: a hibernation ends the VM too, and the pool file of this
                    // service is on the disk that is kept, but the instances go on billing.
                    let all = ctx.pool(|p| std::mem::take(&mut p.instances))?;
                    // A service with no dependencies needs no gateway to say so.
                    let report = if all.is_empty() {
                        json!({ "stopped": 0, "leaked": 0 })
                    } else {
                        let gateway = ctx.gateway()?;
                        ctx.stop_all_within(&gateway, all, Some(remaining)).await?
                    };
                    if let (Some(line), Some(report)) = (line.as_object_mut(), report.as_object()) {
                        line.extend(report.clone());
                    }
                }
                out.write_all(format!("{line}\n").as_bytes()).await?;
                out.flush().await?;
                if once {
                    break;
                }
            }
            Ok(Value::Null)
        }
        "resize" => {
            let mem = args
                .number::<u64>("mem")?
                .ok_or_else(|| usage("resize needs --mem BYTES"))?;
            let resized = ctx.gateway()?.resize(mem).await?;
            Ok(json!({
                "mem_limit": resized.mem_limit,
                "balance_mu": resized.balance_mu.to_string(),
            }))
        }
        "resolve" => {
            let tags: Vec<&str> = args.values("tag").collect();
            let [tag] = tags[..] else {
                return Err(usage("resolve needs one --tag: one tag is one domain"));
            };
            if args.value("prose").is_some() {
                return Err(usage(
                    "resolve takes no --prose: the formal of the kind of the domain decides",
                ));
            }
            let mut pairs = Vec::new();
            for pair in args.values("formal") {
                pairs.push(
                    pair.split_once('=')
                        .ok_or_else(|| usage(format!("--formal {pair:?} is not K=V")))?,
                );
            }
            let protocols: Vec<&str> = args.values("protocol").collect();
            let request = network::request(tag, &pairs, &protocols)?;
            let resolved = ctx.gateway()?.resolve_network(request).await?;
            Ok(json!({
                "tags": domain_tags(resolved.network.as_ref()),
                "peers": members(&resolved.peer_instances),
            }))
        }
        "chat" => {
            let client_id = args
                .value("client-id")
                .ok_or_else(|| usage("chat needs --client-id"))?;
            let conversation = match args.value("conversation") {
                Some(n) => n
                    .parse::<u64>()
                    .map_err(|_| usage("--conversation is a number"))?,
                None => 0,
            };
            let body = args.words[1..].join(" ");
            let gateway = ctx.gateway()?;
            // The node is known before the message goes: a lookup that fails after a
            // stored message would lose its receipt, and a retry would send it twice
            // (nodo src/manager/chat.py:open_conversation knows its peer_id before
            // _send_to_peer).
            let peer_id = gateway.node_peer_id().await?;
            let ack = gateway
                .chat(client_id, &body, conversation, args.value("topic"))
                .await?;
            // The entry is read only when the node signed it for this client
            // (`chat_signature.open_entry`).
            let verdict = ack
                .entry
                .as_ref()
                .map(|signed| chat::open_entry(signed, &chat::client_ref(client_id), &peer_id));
            let entry = verdict.as_ref().and_then(|v| v.as_ref().ok());
            Ok(json!({
                "stored": ack.stored,
                "reason": ack.reason,
                "conversation": entry.map(|e| e.conversation_id),
                "sequence": entry.map(|e| e.sequence),
                "entry": ack.entry.map(|e| hex::encode(e.encode_to_vec())),
                "fault": verdict.and_then(|v| v.err()).map(|e| e.to_string()),
            }))
        }
        "thread" => {
            let client_id = args
                .value("client-id")
                .ok_or_else(|| usage("thread needs --client-id"))?;
            let after = match args.value("after") {
                Some(n) => n.parse::<u64>().map_err(|_| usage("--after is a number"))?,
                None => 0,
            };
            let thread = ctx.gateway()?.chat_thread(client_id, after).await?;
            let entries: Vec<Value> = thread
                .entries
                .iter()
                .map(|e| {
                    let entry = e.verdict.as_ref().ok();
                    json!({
                        "sequence": entry.map(|x| x.sequence),
                        "conversation": entry.map(|x| x.conversation_id),
                        "from_operator": entry.map(|x| x.from_operator),
                        "ts": entry.map(|x| x.ts),
                        "body": entry.map(|x| x.body.clone()),
                        "fault": e.verdict.as_ref().err().map(|f| f.to_string()),
                        "entry": hex::encode(e.signed.encode_to_vec()),
                    })
                })
                .collect();
            Ok(json!({
                "latest": thread.latest,
                "peer_id": thread.peer_id,
                "client_ref": thread.client_ref,
                "entries": entries,
            }))
        }
        other => Err(usage(format!("{other:?} is not a command (see --help)"))),
    }
}

fn main() -> ExitCode {
    let args = match Args::parse(std::env::args().skip(1)) {
        Ok(args) => args,
        Err(e) => return report(e),
    };
    if args.has("help") || args.words.first().map(String::as_str) == Some("help") {
        print!("{USAGE}");
        return ExitCode::SUCCESS;
    }
    // One thread: a command waits on the node, and does not need more.
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(e) => return report(Fail::Other(e.to_string())),
    };
    match runtime.block_on(run(args)) {
        Ok(Value::Null) => ExitCode::SUCCESS,
        Ok(answer) => {
            println!("{answer}");
            ExitCode::SUCCESS
        }
        Err(e) => report(e),
    }
}

/// `SEQ:HASH`, the head that an earlier read gave (`keep`).
fn parse_head(text: &str) -> Res<KeptHead> {
    let bad = || usage(format!("--head {text:?} is not SEQ:HASH"));
    let (seq, hash) = text.split_once(':').ok_or_else(bad)?;
    let seq = seq.parse::<u64>().map_err(|_| bad())?;
    if hash.len() != 64
        || !hash
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(bad());
    }
    Ok(KeptHead {
        seq,
        hash: hash.to_string(),
    })
}

/// A refused or failed read of a statement, as the command tells it: a node that does not
/// answer is exit code 3, a request that is wrong is 2, anything else is 1.
fn statement_fail(error: StatementError) -> Fail {
    match error {
        StatementError::Wire(e) => Fail::Library(e),
        StatementError::BadRequest(m) => usage(m),
        other => Fail::Other(other.to_string()),
    }
}

fn report(fail: Fail) -> ExitCode {
    let (code, kind, unreachable, message) = match fail {
        Fail::Usage(m) => (2, "usage", false, m),
        Fail::Other(m) => (1, "failed", false, m),
        Fail::Library(e) => {
            let unreachable = e.is_unreachable();
            let kind = match &e {
                Error::Config(_) => "config",
                Error::Gateway { .. } => "gateway",
                Error::Receipt(_) => "receipt",
                Error::Resources(_) => "resources",
                Error::Protocol(_) => "protocol",
                Error::Notice(_) => "notice",
                Error::Packer { .. } => "packer",
                Error::Registry { .. } => "registry",
            };
            (
                if unreachable { 3 } else { 1 },
                kind,
                unreachable,
                e.to_string(),
            )
        }
    };
    eprintln!(
        "{}",
        json!({ "error": message, "kind": kind, "unreachable": unreachable })
    );
    ExitCode::from(code)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(line: &str) -> Args {
        Args::parse(line.split_whitespace().map(str::to_string)).unwrap()
    }

    #[test]
    fn flags_take_values_and_switches_do_not() {
        let a = args("acquire --new --env A=1 --env=B=2 --service ab --attempts 3");
        assert_eq!(a.words, ["acquire"]);
        assert!(a.has("new"));
        assert_eq!(a.values("env").collect::<Vec<_>>(), ["A=1", "B=2"]);
        assert_eq!(a.value("service"), Some("ab"));
        assert_eq!(a.number::<u32>("attempts").unwrap(), Some(3));
    }

    #[test]
    fn a_flag_without_its_value_is_a_usage_error() {
        assert!(matches!(
            Args::parse(["--service".to_string()].into_iter()),
            Err(Fail::Usage(_))
        ));
    }

    #[test]
    fn the_configuration_has_the_env_and_the_budget() {
        let c = configuration(&args("x --env K=v=w --initial-mu 10")).unwrap();
        assert_eq!(c.environment_variables[0].key, "K");
        assert_eq!(
            c.environment_variables[0].value.as_deref(),
            Some(&b"v=w"[..])
        );
        assert_eq!(c.initial_mu.unwrap().n, "10");
        assert!(matches!(
            configuration(&args("x --initial-mu lots")),
            Err(Fail::Usage(_))
        ));
    }

    #[test]
    fn a_name_comes_from_the_dependencies_file() {
        let dir = std::env::temp_dir().join(format!("celaut-named-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let id = "ab".repeat(32);
        std::fs::write(dir.join(".dependencies"), format!("OTHER=00\nMOCK={id}\n")).unwrap();
        assert_eq!(named(&dir, "MOCK").unwrap(), [0xab; 32]);
        assert!(named(&dir, "NONE").is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_service_that_was_sent_starts_by_hash() {
        let id = "cd".repeat(32);
        let dep = dependency(
            &args(&format!("acquire --service {id} --root /nonexistent")),
            &[],
        )
        .unwrap();
        assert!(matches!(dep.source, Source::Hash));
        assert_eq!(dep.hex(), id);
    }
}
