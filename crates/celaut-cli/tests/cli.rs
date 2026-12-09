//! The `celaut` command against an in-process gRPC server that answers as a node does:
//! `StartService`, `StopService` and `GetMetrics`.

use std::convert::Infallible;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};

use bee_rpc::buffer::Buffer;
use bee_rpc::frame::{serialize_part, ParseOptions, Parser, Part};
use celaut_proto::celaut::chat::{ChatAck, ChatMessage, ChatThread, ChatThreadRequest};
use celaut_proto::celaut::instance::UriSlot;
use celaut_proto::celaut::observe::{
    observe_event, ObserveCheckpoint, ObserveEvent, ObserveRequest,
};
use celaut_proto::celaut::service::{api::Slot, Api};
use celaut_proto::celaut::{
    configuration_file::NetworkResolution, service::Network, Amount, BalanceMovement,
    BalanceStatement, BalanceStatementRequest, ConfigurationFile, Descriptor, EstimatedCost,
    Instance, InstanceState, Layer, Peer, Policy, Rate, Refund, ServiceInstance, Signed, Uri,
};
use prost::Message;
use serde_json::Value;
use service_library::descriptors;
use service_library::statement::{
    account_ref, genesis_hash, movement_hash, sign_with_seed, to_hash,
};
use tokio::sync::mpsc;
use tokio_stream::wrappers::{ReceiverStream, TcpListenerStream};
use tokio_stream::Stream;
use tonic::codegen::{http, Body, BoxFuture, Service, StdError};
use tonic::{Status, Streaming};

type Reply = Pin<Box<dyn Stream<Item = Result<Buffer, Status>> + Send>>;

const SEED: [u8; 32] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25,
    26, 27, 28, 29, 30, 31,
];
const PEER_ID: &str = "03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8";

/// What the mock node does with the price of a start.
#[derive(Clone, Copy, PartialEq)]
enum Offers {
    /// It signs the offer, valid for 60 seconds.
    Valid,
    /// It makes no promise: `valid_until` 0 (nodo signs it all the same).
    NoPromise,
    /// It signs the offer, but its time is past.
    Expired,
    /// It names a time with no signature of its own: the time was moved after the signature.
    Forged,
    /// It signs the offer, with a load for the cpu only (`offer_honor.honored` ignores it).
    PartLoad,
}

struct Counts {
    started: AtomicUsize,
    stopped: AtomicUsize,
    offers: Offers,
    /// The `Configuration.offer` of each `StartService`, as the node got it.
    offers_seen: std::sync::Mutex<Vec<Option<Signed>>>,
    /// The `Chat/Send` that reached the node.
    chats_sent: AtomicUsize,
    /// `GetPeerInfo` fails: the node cannot be identified.
    no_peer_info: bool,
}

impl Default for Counts {
    fn default() -> Self {
        Counts {
            started: AtomicUsize::new(0),
            stopped: AtomicUsize::new(0),
            offers: Offers::Valid,
            offers_seen: Default::default(),
            chats_sent: AtomicUsize::new(0),
            no_peer_info: false,
        }
    }
}

static ROW_TS: std::sync::OnceLock<u64> = std::sync::OnceLock::new();

fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

/// The offer of the node, as `generate_estimated_cost` and `signed_offer.seal` make it,
/// with the promise `launch-load` (`terms.launch_load`).
fn node_offer(mode: Offers) -> Signed {
    let load: &[(&str, u64)] = if mode == Offers::PartLoad {
        &[("cpu", 250_000)]
    } else {
        &[("cpu", 250_000), ("mem", 500_000), ("disk", 0)]
    };
    let offer = EstimatedCost {
        cost: mu(10),
        init_maintenance_cost: mu(7),
        max_maintenance_cost: mu(9),
        maintenance_seconds_loop: 60,
        promises: vec![service_library::offer::launch_load(load)],
        ..Default::default()
    };
    let until = match mode {
        Offers::NoPromise => 0,
        Offers::Expired => unix_now() as u64 - 5,
        _ => unix_now() as u64 + 60,
    };
    let (_, signed) = service_library::offer::seal_with_seed(&offer, until, &SEED).unwrap();
    if mode != Offers::Forged {
        return signed;
    }
    // The time moved after the signature.
    let mut moved = service_library::offer::content(&signed).unwrap();
    moved.valid_until += 3600;
    let mut body = celaut_proto::celaut::signed::Body::decode(signed.body.as_slice()).unwrap();
    body.content = moved.encode_to_vec();
    Signed {
        body: body.encode_to_vec(),
        signature: signed.signature,
    }
}

/// Every part of a request: the first piece that arrived, and the rest of the stream.
async fn all_parts(first: Buffer, request: &mut Streaming<Buffer>, accepted: &[i32]) -> Vec<Part> {
    let mut parser = Parser::new(ParseOptions::accepting(accepted.iter().copied()));
    let mut parts = parser.push(first).unwrap();
    while let Some(Ok(buffer)) = request.message().await.transpose() {
        parts.extend(parser.push(buffer).unwrap());
    }
    parts
}

fn instance(ip: &str, port: u32) -> Instance {
    Instance {
        api: Some(Api {
            slot: vec![Slot {
                port: 8000,
                ..Default::default()
            }],
            ..Default::default()
        }),
        uri_slot: vec![UriSlot {
            internal_port: 8000,
            uri: vec![Uri {
                ip: ip.into(),
                port,
                ..Default::default()
            }],
        }],
    }
}

fn mu(n: u32) -> Option<Amount> {
    Some(Amount { n: n.to_string() })
}

#[derive(Clone)]
struct Server(Arc<Counts>);

impl tonic::server::NamedService for Server {
    const NAME: &'static str = "celaut.Gateway";
}

struct Method(String, Arc<Counts>);

impl tonic::server::StreamingService<Buffer> for Method {
    type Response = Buffer;
    type ResponseStream = Reply;
    type Future = BoxFuture<tonic::Response<Reply>, Status>;

    fn call(&mut self, request: tonic::Request<Streaming<Buffer>>) -> Self::Future {
        let (tx, rx) = mpsc::channel(16);
        let (path, counts) = (self.0.clone(), self.1.clone());
        let mut request = request.into_inner();
        tokio::spawn(async move {
            // The first piece of the request is enough to answer.
            let first = request.message().await;
            let answer = match path.as_str() {
                "/celaut.Gateway/ResolveNetwork" => {
                    let mut parser = Parser::new(ParseOptions::accepting([1]));
                    let part = parser
                        .push(first.unwrap().unwrap())
                        .unwrap()
                        .into_iter()
                        .next()
                        .unwrap();
                    let network = Network::decode(part.data.as_slice()).unwrap();
                    // The node declared db.engine=postgresql, and refuses the rest.
                    let value = network.domain.as_ref().unwrap().value.clone();
                    let body = String::from_utf8(value).unwrap();
                    if !body.lines().any(|l| l == "db.engine=postgresql") {
                        let _ = tx
                            .send(Err(Status::permission_denied("a fixed key changed")))
                            .await;
                        return;
                    }
                    // A member with no gRPC port: postgresql, and a second port.
                    let mut member = instance("10.0.0.9", 5432);
                    let layer = |t: &str, above: Vec<Layer>| Layer {
                        protocol: Some(Descriptor {
                            tags: vec![t.into()],
                            ..Default::default()
                        }),
                        above,
                    };
                    // Only 5432 is declared: 9187 has no protocol, and is not guessed.
                    member.api = Some(Api {
                        slot: vec![Slot {
                            port: 5432,
                            protocol: vec![layer("tcp", vec![layer("postgresql", vec![])])],
                            ..Default::default()
                        }],
                        ..Default::default()
                    });
                    member.uri_slot[0].internal_port = 5432;
                    member.uri_slot.push(UriSlot {
                        internal_port: 9187,
                        uri: vec![Uri {
                            ip: "10.0.0.9".into(),
                            port: 9187,
                            ..Default::default()
                        }],
                    });
                    NetworkResolution {
                        network: Some(network),
                        peer_instances: vec![member],
                    }
                    .encode_to_vec()
                }
                "/celaut.Gateway/GetPeerInfo" if counts.no_peer_info => {
                    let _ = tx.send(Err(Status::unavailable("no peer info"))).await;
                    return;
                }
                "/celaut.Gateway/GetPeerInfo" => {
                    let rate = |formal: &str, n: &str| Rate {
                        descriptor: Some(Descriptor {
                            formal: formal.as_bytes().to_vec(),
                            ..Default::default()
                        }),
                        value: Some(Amount { n: n.into() }),
                        ..Default::default()
                    };
                    let peer = Peer {
                        ts: unix_now() as u64,
                        rates: vec![
                            rate(descriptors::STATEMENT_QUERY_RATE, "100"),
                            rate(descriptors::STATEMENT_ROW_RATE, "1"),
                        ],
                        ..Default::default()
                    };
                    service_library::peer::sign_with_seed(&peer, &SEED)
                        .unwrap()
                        .encode_to_vec()
                }
                "/celaut.Gateway/GetBalanceStatement" => {
                    let mut parser = Parser::new(ParseOptions::accepting([1]));
                    let part = parser
                        .push(first.unwrap().unwrap())
                        .unwrap()
                        .into_iter()
                        .next()
                        .unwrap();
                    let request = BalanceStatementRequest::decode(part.data.as_slice()).unwrap();
                    // The account of every instance: one credit of 42 MU, signed by the node.
                    let now = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap()
                        .as_secs();
                    let account = account_ref(&request.token);
                    let credit = descriptors::MOVEMENT_KINDS
                        .iter()
                        .find(|(stem, _)| *stem == "credit")
                        .unwrap()
                        .1;
                    let row = BalanceMovement {
                        seq: 1,
                        // The same date at every read: the hash of a row covers it.
                        ts: *ROW_TS.get_or_init(|| now - 10),
                        amount: mu(42),
                        balance_after: mu(42),
                        kind: Some(Policy {
                            descriptor: Some(Descriptor {
                                formal: credit.as_bytes().to_vec(),
                                ..Default::default()
                            }),
                            value: Vec::new(),
                        }),
                        instance_ref: None,
                        prev_hash: to_hash(&genesis_hash(&account)),
                    };
                    let statement = BalanceStatement {
                        account_ref: to_hash(&account),
                        from_seq: request.from_seq,
                        to_seq: request.to_seq,
                        head_seq: 1,
                        head_hash: to_hash(&movement_hash(&row)),
                        movements: if request.from_seq == 1 {
                            vec![row]
                        } else {
                            vec![]
                        },
                        balance: mu(42),
                        oldest_seq: 1,
                        ts: now,
                        ..Default::default()
                    };
                    sign_with_seed(&statement, &SEED).unwrap().1.encode_to_vec()
                }
                "/celaut.Gateway/GetServiceEstimatedCost" => {
                    node_offer(counts.offers).encode_to_vec()
                }
                "/celaut.Gateway/StartService" => {
                    let parts = all_parts(first.unwrap().unwrap(), &mut request, &[3, 4]).await;
                    let configuration = parts.iter().find(|p| p.index == 3).map(|p| {
                        celaut_proto::celaut::Configuration::decode(p.data.as_slice()).unwrap()
                    });
                    counts
                        .offers_seen
                        .lock()
                        .unwrap()
                        .push(configuration.and_then(|c| c.offer));
                    let n = counts.started.fetch_add(1, Ordering::SeqCst);
                    ServiceInstance {
                        token: format!("token-{n}"),
                        instance: Some(instance("10.0.0.9", 9000 + n as u32)),
                        envs_salt: Vec::new(),
                        receipt: None,
                    }
                    .encode_to_vec()
                }
                "/celaut.Gateway/StopService" => {
                    counts.stopped.fetch_add(1, Ordering::SeqCst);
                    Refund { amount: mu(7) }.encode_to_vec()
                }
                "/celaut.Gateway/GetMetrics" => InstanceState {
                    balance: mu(42),
                    ..Default::default()
                }
                .encode_to_vec(),
                other => {
                    let _ = tx.send(Err(Status::unimplemented(other.to_string()))).await;
                    return;
                }
            };
            for b in serialize_part(&Part::new(1, answer)) {
                let _ = tx.send(Ok(b)).await;
            }
        });
        let reply: Reply = Box::pin(ReceiverStream::new(rx));
        Box::pin(async move { Ok(tonic::Response::new(reply)) })
    }
}

impl<B> Service<http::Request<B>> for Server
where
    B: Body + Send + 'static,
    B::Error: Into<StdError> + Send + 'static,
{
    type Response = http::Response<tonic::body::Body>;
    type Error = Infallible;
    type Future = BoxFuture<Self::Response, Self::Error>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, request: http::Request<B>) -> Self::Future {
        let method = Method(request.uri().path().to_string(), self.0.clone());
        Box::pin(async move {
            let codec = tonic_prost::ProstCodec::<Buffer, Buffer>::default();
            let mut grpc = tonic::server::Grpc::new(codec);
            Ok(grpc.streaming(method, request).await)
        })
    }
}

/// The extension `celaut.observe.Observe` of the node (`contract/extensions/observe.proto`):
/// plain gRPC. `Watch` sends a session, a packet and a receipt, then ends.
#[derive(Clone)]
struct Observe;

impl tonic::server::NamedService for Observe {
    const NAME: &'static str = "celaut.observe.Observe";
}

struct Watch;

type Events = Pin<Box<dyn Stream<Item = Result<ObserveEvent, Status>> + Send>>;

/// A valid `Signed` `ObserveCheckpoint` of the key `SEED` (`execution_receipt._shape`).
fn observe_checkpoint() -> Signed {
    let blake2b =
        |data: &[u8]| hex::decode(service_library::receipt::blake2b_256_hex(data)).unwrap();
    let hash = |data: &[u8]| {
        Some(celaut_proto::celaut::Hash {
            r#type: blake2b(b""),
            value: blake2b(data),
        })
    };
    let chain = |head: &[u8]| {
        Some(celaut_proto::celaut::EventChain {
            events: 0,
            bytes: 0,
            head: hash(head),
        })
    };
    let checkpoint = ObserveCheckpoint {
        ts: 1,
        execution_name: hash(b"name"),
        session: vec![7; 16],
        seq: 1,
        close: false,
        into_instance: chain(b"in"),
        from_instance: chain(b"out"),
        coverage: "counters-only".into(),
        capture_mode: "counters".into(),
        degraded_reason: String::new(),
    };
    service_library::signing::seal(
        &SEED,
        "celaut.observe.ObserveCheckpoint",
        checkpoint.encode_to_vec(),
    )
    .unwrap()
}

impl tonic::server::ServerStreamingService<ObserveRequest> for Watch {
    type Response = ObserveEvent;
    type ResponseStream = Events;
    type Future = BoxFuture<tonic::Response<Events>, Status>;

    fn call(&mut self, request: tonic::Request<ObserveRequest>) -> Self::Future {
        use observe_event::{Packet, Payload, Session};
        let request = request.into_inner();
        let event = |kind: &str, payload: Payload| ObserveEvent {
            time: "12:00:00".into(),
            kind: kind.into(),
            payload: Some(payload),
        };
        let mut events = vec![event(
            "session",
            Payload::Session(Session {
                instance_id: request.instance_id.clone(),
                capture_mode: "pcap".into(),
                ..Default::default()
            }),
        )];
        if request.include_packets {
            events.push(event(
                "packet",
                Payload::Packet(Packet {
                    direction: "IN".into(),
                    peer_kind: "external".into(),
                    peer_host: "93.184.216.34".into(),
                    raw_frame: vec![1, 2, 3],
                    ..Default::default()
                }),
            ));
        }
        if request.include_receipts {
            events.push(event("receipt", Payload::Receipt(observe_checkpoint())));
        }
        Box::pin(async move {
            let stream: Events = Box::pin(tokio_stream::iter(events.into_iter().map(Ok)));
            Ok(tonic::Response::new(stream))
        })
    }
}

impl<B> Service<http::Request<B>> for Observe
where
    B: Body + Send + 'static,
    B::Error: Into<StdError> + Send + 'static,
{
    type Response = http::Response<tonic::body::Body>;
    type Error = Infallible;
    type Future = BoxFuture<Self::Response, Self::Error>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, request: http::Request<B>) -> Self::Future {
        Box::pin(async move {
            let codec = tonic_prost::ProstCodec::<ObserveEvent, ObserveRequest>::default();
            Ok(tonic::server::Grpc::new(codec)
                .server_streaming(Watch, request)
                .await)
        })
    }
}

/// The entries of `node_chat.json`, made by nodo c2a61f6f (`chat_entries`).
fn nodo_chat() -> Value {
    serde_json::from_str(include_str!(
        "../../service-library/tests/data/node_chat.json"
    ))
    .unwrap()
}

fn nodo_chat_bytes(key: &str) -> Vec<u8> {
    let v = nodo_chat();
    let text = match key {
        "thread" => v["thread"].as_str().unwrap().to_string(),
        _ => v["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["name"] == key)
            .unwrap()["bytes"]
            .as_str()
            .unwrap()
            .to_string(),
    };
    hex::decode(text).unwrap()
}

/// The chat of the node: `Send` stores each message and gives the first entry of
/// `node_chat.json` as its receipt; `GetThread` gives the thread of `node_chat.json`.
#[derive(Clone)]
struct Chat(Arc<Counts>);

impl tonic::server::NamedService for Chat {
    const NAME: &'static str = "celaut.chat.Chat";
}

struct ChatSend(Arc<Counts>);

impl tonic::server::UnaryService<ChatMessage> for ChatSend {
    type Response = ChatAck;
    type Future = BoxFuture<tonic::Response<ChatAck>, Status>;

    fn call(&mut self, _request: tonic::Request<ChatMessage>) -> Self::Future {
        self.0.chats_sent.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move {
            Ok(tonic::Response::new(ChatAck {
                stored: true,
                reason: String::new(),
                entry: Some(Signed::decode(nodo_chat_bytes("first").as_slice()).unwrap()),
            }))
        })
    }
}

struct ChatGetThread;

impl tonic::server::UnaryService<ChatThreadRequest> for ChatGetThread {
    type Response = ChatThread;
    type Future = BoxFuture<tonic::Response<ChatThread>, Status>;

    fn call(&mut self, _request: tonic::Request<ChatThreadRequest>) -> Self::Future {
        Box::pin(async move {
            Ok(tonic::Response::new(
                ChatThread::decode(nodo_chat_bytes("thread").as_slice()).unwrap(),
            ))
        })
    }
}

impl<B> Service<http::Request<B>> for Chat
where
    B: Body + Send + 'static,
    B::Error: Into<StdError> + Send + 'static,
{
    type Response = http::Response<tonic::body::Body>;
    type Error = Infallible;
    type Future = BoxFuture<Self::Response, Self::Error>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, request: http::Request<B>) -> Self::Future {
        let path = request.uri().path().to_string();
        let counts = self.0.clone();
        Box::pin(async move {
            Ok(match path.as_str() {
                "/celaut.chat.Chat/Send" => {
                    let codec = tonic_prost::ProstCodec::<ChatAck, ChatMessage>::default();
                    tonic::server::Grpc::new(codec)
                        .unary(ChatSend(counts), request)
                        .await
                }
                "/celaut.chat.Chat/GetThread" => {
                    let codec = tonic_prost::ProstCodec::<ChatThread, ChatThreadRequest>::default();
                    tonic::server::Grpc::new(codec)
                        .unary(ChatGetThread, request)
                        .await
                }
                other => Status::unimplemented(other.to_string()).into_http(),
            })
        })
    }
}

/// A node, and a directory with its `__config__` and the pool file.
async fn node() -> (Arc<Counts>, PathBuf) {
    node_with(Offers::Valid).await
}

async fn node_with(offers: Offers) -> (Arc<Counts>, PathBuf) {
    serve(Counts {
        offers,
        ..Default::default()
    })
    .await
}

async fn serve(counts: Counts) -> (Arc<Counts>, PathBuf) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let counts = Arc::new(counts);
    tokio::spawn(
        tonic::transport::Server::builder()
            .add_service(Server(counts.clone()))
            .add_service(Observe)
            .add_service(Chat(counts.clone()))
            .serve_with_incoming(TcpListenerStream::new(listener)),
    );
    (counts, dir_for(port))
}

fn dir_for(port: u16) -> PathBuf {
    static N: AtomicUsize = AtomicUsize::new(0);
    let dir = std::env::temp_dir().join(format!(
        "celaut-cli-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::SeqCst)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let file = ConfigurationFile {
        gateway: Some(instance("127.0.0.1", port.into())),
        initial_resources: vec![service_library::resources::memory_quantity(1 << 20)],
        ..Default::default()
    };
    std::fs::write(dir.join("__config__"), file.encode_to_vec()).unwrap();
    dir
}

/// Run `celaut` with the config and the pool of `dir`: the exit code, and the JSON of
/// stdout (or of stderr if it failed).
async fn celaut(dir: &Path, args: &[&str]) -> (i32, Value) {
    let out = tokio::process::Command::new(env!("CARGO_BIN_EXE_celaut"))
        .arg("--config")
        .arg(dir.join("__config__"))
        .arg("--state")
        .arg(dir.join("pool.json"))
        .args(args)
        .output()
        .await
        .unwrap();
    let code = out.status.code().unwrap();
    let text = if code == 0 { out.stdout } else { out.stderr };
    (code, serde_json::from_slice(&text).unwrap())
}

const SERVICE: &str = "abababababababababababababababababababababababababababababababab";

const DEP: [&str; 4] = ["--service", SERVICE, "--root", "/nonexistent"];

#[tokio::test(flavor = "multi_thread")]
async fn cost_gives_the_signed_offer_and_checks_it() {
    let (_, dir) = node().await;
    let (code, cost) = celaut(&dir, &[&["cost"][..], &DEP].concat()).await;
    assert_eq!(code, 0, "{cost}");
    assert_eq!(cost["cost_mu"], "10");
    let offer = &cost["offer"];
    assert_eq!(offer["promise"], true);
    assert_eq!(offer["signed"], true);
    assert_eq!(offer["usable"], true);
    assert_eq!(offer["fault"], Value::Null);
    assert_eq!(offer["launch_scarcity_ppm"]["cpu"], 250_000);
    assert_eq!(offer["launch_scarcity_ppm"]["mem"], 500_000);
    assert_eq!(offer["launch_scarcity_ppm"]["disk"], 0);
    // The hex is the Signed offer, with the signature that verifies for the node.
    let bytes = hex::decode(offer["hex"].as_str().unwrap()).unwrap();
    let kept = Signed::decode(bytes.as_slice()).unwrap();
    let cost = service_library::offer::verify(&kept, PEER_ID).unwrap();
    assert_eq!(cost.valid_until, offer["valid_until"].as_u64().unwrap());
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn cost_says_that_an_offer_is_not_usable_and_why() {
    for (mode, fault) in [
        (Offers::NoPromise, "no promise"),
        (Offers::Expired, "past its valid_until"),
        (Offers::Forged, "not signed"),
        (Offers::PartLoad, "no load for mem"),
    ] {
        let (_, dir) = node_with(mode).await;
        let (code, cost) = celaut(&dir, &[&["cost"][..], &DEP].concat()).await;
        assert_eq!(code, 0, "{cost}");
        assert_eq!(cost["offer"]["usable"], false);
        let text = cost["offer"]["fault"].as_str().unwrap();
        assert!(text.contains(fault), "{text}");
        std::fs::remove_dir_all(dir).unwrap();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn acquire_with_use_offer_sends_the_signed_offer_in_the_configuration() {
    let (counts, dir) = node().await;
    let (code, got) = celaut(&dir, &[&["acquire", "--use-offer"][..], &DEP].concat()).await;
    assert_eq!(code, 0, "{got}");
    assert_eq!(got["offer"]["sent"], true);
    let seen = counts.offers_seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 1);
    let offer = seen[0]
        .clone()
        .expect("the node got the offer in Configuration.offer");
    let cost = service_library::offer::verify(&offer, PEER_ID).unwrap();
    assert!(cost.valid_until > unix_now() as u64);
    // The pool keeps one instance for the configuration: the offer does not split it.
    let (_, release) = celaut(&dir, &["release", &got["lease"].to_string()]).await;
    let _ = release;
    let (_, again) = celaut(&dir, &[&["acquire"][..], &DEP].concat()).await;
    assert_eq!(again["new"], false);
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn acquire_with_a_kept_offer_sends_it_and_refuses_one_that_the_node_would_ignore() {
    let (counts, dir) = node().await;
    let kept = node_offer(Offers::Valid);
    let hex_offer = hex::encode(kept.encode_to_vec());
    let (code, got) = celaut(
        &dir,
        &[&["acquire", "--offer", &hex_offer][..], &DEP].concat(),
    )
    .await;
    assert_eq!(code, 0, "{got}");
    assert_eq!(got["offer"]["sent"], true);
    assert_eq!(counts.offers_seen.lock().unwrap()[0].as_ref(), Some(&kept));

    // From a file.
    let path = dir.join("offer.bin");
    std::fs::write(&path, kept.encode_to_vec()).unwrap();
    let at_file = format!("@{}", path.display());
    let (code, got) = celaut(
        &dir,
        &[&["acquire", "--new", "--offer", &at_file][..], &DEP].concat(),
    )
    .await;
    assert_eq!(code, 0, "{got}");

    // An expired offer, and one with a moved time, are errors and start nothing.
    let started = counts.started.load(Ordering::SeqCst);
    for mode in [Offers::Expired, Offers::Forged, Offers::NoPromise] {
        let bad = hex::encode(node_offer(mode).encode_to_vec());
        let (code, error) = celaut(
            &dir,
            &[&["acquire", "--new", "--offer", &bad][..], &DEP].concat(),
        )
        .await;
        assert_eq!(code, 1, "{error}");
        assert!(error["error"]
            .as_str()
            .unwrap()
            .contains("would be ignored by the node"));
    }
    assert_eq!(counts.started.load(Ordering::SeqCst), started);
    let (code, _) = celaut(
        &dir,
        &[&["acquire", "--new", "--offer", "zz"][..], &DEP].concat(),
    )
    .await;
    assert_eq!(code, 2);
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_node_that_makes_no_promise_starts_without_an_offer_with_use_offer() {
    let (counts, dir) = node_with(Offers::NoPromise).await;
    let (code, got) = celaut(&dir, &[&["acquire", "--use-offer"][..], &DEP].concat()).await;
    assert_eq!(code, 0, "{got}");
    assert_eq!(got["offer"]["sent"], false);
    assert_eq!(counts.offers_seen.lock().unwrap()[0], None);
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn an_offer_signed_by_another_node_than_the_pinned_one_is_refused() {
    let (_, dir) = node().await;
    let other = "ab".repeat(32);
    let (code, error) = celaut(
        &dir,
        &[&["--peer-id", &other, "acquire", "--use-offer"][..], &DEP].concat(),
    )
    .await;
    assert_eq!(code, 1, "{error}");
    assert!(error["error"].as_str().unwrap().contains("not signed"));
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn an_instance_is_reused_between_commands_and_stopped_at_the_end() {
    let (counts, dir) = node().await;
    let dep = ["--service", SERVICE, "--root", "/nonexistent"];

    let (code, first) = celaut(&dir, &[&["acquire"][..], &dep].concat()).await;
    assert_eq!(code, 0, "{first}");
    assert_eq!(first["uri"], "10.0.0.9:9000");
    assert_eq!(first["new"], true);
    let lease = first["lease"].to_string();

    let (_, metrics) = celaut(&dir, &["metrics", &lease]).await;
    assert_eq!(metrics["balance_mu"], "42");

    let (code, _) = celaut(&dir, &["release", &lease, "--outcome", "success"]).await;
    assert_eq!(code, 0);
    let (_, again) = celaut(&dir, &[&["acquire"][..], &dep].concat()).await;
    assert_eq!(again["lease"], first["lease"]);
    assert_eq!(again["new"], false);
    assert_eq!(counts.started.load(Ordering::SeqCst), 1);

    // Another configuration is another instance.
    let (_, other) = celaut(&dir, &[&["acquire", "--env", "A=1"][..], &dep].concat()).await;
    assert_eq!(other["new"], true);

    let (_, list) = celaut(&dir, &["list"]).await;
    assert_eq!(list["instances"].as_array().unwrap().len(), 2);
    assert!(
        !list.to_string().contains("token-"),
        "no token leaves the pool"
    );

    let (_, report) = celaut(&dir, &["shutdown"]).await;
    assert_eq!(report["stopped"], 2);
    assert_eq!(report["leaked"], 0);
    assert_eq!(counts.stopped.load(Ordering::SeqCst), 2);
    let (_, list) = celaut(&dir, &["list"]).await;
    assert!(list["instances"].as_array().unwrap().is_empty());
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn stop_gives_the_refund_and_forgets_the_lease() {
    let (_, dir) = node().await;
    let (_, lease) = celaut(&dir, &["acquire", "--service", SERVICE, "--root", "/x"]).await;
    let lease = lease["lease"].to_string();
    let (code, stopped) = celaut(&dir, &["stop", &lease]).await;
    assert_eq!(code, 0);
    assert_eq!(stopped["refund_mu"], "7");
    let (code, error) = celaut(&dir, &["metrics", &lease]).await;
    assert_eq!(code, 1);
    assert_eq!(error["kind"], "failed");
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_node_that_does_not_answer_is_exit_code_3() {
    // A port that nobody listens on.
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let dir = dir_for(port);
    let (code, error) = celaut(
        &dir,
        &[
            "acquire",
            "--service",
            SERVICE,
            "--root",
            "/x",
            "--attempts",
            "1",
        ],
    )
    .await;
    assert_eq!(code, 3, "{error}");
    assert_eq!(error["unreachable"], true);
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn bad_arguments_are_exit_code_2() {
    let dir = dir_for(1);
    let (code, error) = celaut(&dir, &["acquire"]).await;
    assert_eq!(code, 2);
    assert_eq!(error["kind"], "usage");
    let (code, config) = celaut(&dir, &["config"]).await;
    assert_eq!(code, 0);
    assert_eq!(config["mem_limit"], 1 << 20);
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn resolve_gives_every_slot_of_a_member_with_its_internal_port() {
    let (_, dir) = node().await;
    let (code, out) = celaut(
        &dir,
        &[
            "resolve",
            "--tag",
            "postgres:personal-nutrition",
            "--formal",
            "db.schema=personal-nutrition",
            "--formal",
            "db.engine=postgresql",
            "--formal",
            "db.cluster=abc",
            "--protocol",
            "postgresql",
        ],
    )
    .await;
    assert_eq!(code, 0, "{out}");
    // The tags of the kind of the domain, not the tag of service.json.
    assert_eq!(out["tags"][0], "celaut-instances");
    let slots = &out["peers"][0]["slots"];
    assert_eq!(slots[0]["internal_port"], 5432);
    assert_eq!(slots[0]["uris"][0], "10.0.0.9:5432");
    assert_eq!(slots[0]["transport"][0], "tcp");
    assert_eq!(slots[0]["protocol_stack"][0][0], "postgresql");
    assert_eq!(slots[1]["internal_port"], 9187);
    assert!(slots[1]["protocol_stack"].as_array().unwrap().is_empty());
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn resolve_refuses_an_unfilled_variable_before_the_node_and_a_changed_key_at_the_node() {
    let (_, dir) = node().await;
    let (code, error) = celaut(
        &dir,
        &[
            "resolve",
            "--tag",
            "t",
            "--formal",
            "db.cluster=${NUTRITION_DB_CLUSTER}",
        ],
    )
    .await;
    assert_eq!(code, 1, "{error}");
    assert!(
        error["error"].as_str().unwrap().contains("variable"),
        "{error}"
    );

    let (code, error) = celaut(
        &dir,
        &["resolve", "--tag", "t", "--formal", "db.engine=mysql"],
    )
    .await;
    assert_eq!(code, 1, "{error}");
    assert_eq!(error["unreachable"], false);

    let (code, error) = celaut(&dir, &["resolve", "--formal", "a=b"]).await;
    assert_eq!(code, 2, "{error}");
    let (code, error) = celaut(&dir, &["resolve", "--tag", "a", "--tag", "b"]).await;
    assert_eq!(code, 2, "{error}");
    let (code, error) = celaut(&dir, &["resolve", "--tag", "t", "--prose", "p"]).await;
    assert_eq!(code, 2, "{error}");
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn resolve_with_no_node_is_exit_code_3() {
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let dir = dir_for(port);
    let (code, error) = celaut(&dir, &["resolve", "--tag", "t"]).await;
    assert_eq!(code, 3, "{error}");
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn config_keeps_every_slot_of_a_member_that_has_no_grpc_port() {
    let dir = dir_for(1);
    let mut file =
        ConfigurationFile::decode(std::fs::read(dir.join("__config__")).unwrap().as_slice())
            .unwrap();
    // A postgresql member: no gRPC slot, so `peers` drops it, and `members` keeps it.
    let mut member = instance("10.0.0.9", 5432);
    member.api = None;
    member.uri_slot[0].internal_port = 5432;
    file.network_resolution = vec![NetworkResolution {
        network: Some(Network {
            domain: Some(Policy {
                descriptor: Some(Descriptor {
                    tags: vec!["postgres:x".into()],
                    ..Default::default()
                }),
                value: Vec::new(),
            }),
            ..Default::default()
        }),
        peer_instances: vec![member],
    }];
    std::fs::write(dir.join("__config__"), file.encode_to_vec()).unwrap();
    let (code, config) = celaut(&dir, &["config"]).await;
    assert_eq!(code, 0, "{config}");
    let network = &config["networks"][0];
    assert_eq!(network["peers"].as_array().unwrap().len(), 0);
    assert_eq!(network["members"][0]["slots"][0]["internal_port"], 5432);
    assert_eq!(
        network["members"][0]["slots"][0]["uris"][0],
        "10.0.0.9:5432"
    );
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn verify_reads_the_signed_statement_of_the_instances_of_the_pool() {
    let (_, dir) = node().await;
    let dep = ["--service", SERVICE, "--root", "/nonexistent"];
    let (_, first) = celaut(&dir, &[&["acquire"][..], &dep].concat()).await;
    let lease = first["lease"].to_string();

    let (code, report) = celaut(&dir, &["verify", "--budget", "100000"]).await;

    assert_eq!(code, 0, "{report}");
    assert_eq!(report["identity_pinned"], false);
    let instance = &report["instances"][0];
    assert_eq!(instance["lease"].to_string(), lease);
    assert_eq!(instance["report"]["state"]["state"], "alive");
    assert_eq!(instance["report"]["balance_mu"], 42);
    assert_eq!(instance["report"]["findings"].as_array().unwrap().len(), 0);
    assert_eq!(instance["report"]["depth"], 0);
    let spent = report["spent_mu"].as_u64().unwrap();
    assert!(spent > 0 && spent + report["budget_left_mu"].as_u64().unwrap() == 100000);

    // One lease only, and the pinned identity.
    let (code, one) = celaut(
        &dir,
        &["--peer-id", PEER_ID, "verify", "--budget", "100000", &lease],
    )
    .await;
    assert_eq!(code, 0, "{one}");
    assert_eq!(one["identity_pinned"], true);
    assert_eq!(one["instances"].as_array().unwrap().len(), 1);
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn verify_reads_nothing_beyond_its_budget_and_needs_one() {
    let (_, dir) = node().await;
    let dep = ["--service", SERVICE, "--root", "/nonexistent"];
    celaut(&dir, &[&["acquire"][..], &dep].concat()).await;

    let (code, error) = celaut(&dir, &["verify"]).await;
    assert_eq!(code, 2, "{error}");
    assert_eq!(error["kind"], "usage");

    let (code, report) = celaut(&dir, &["verify", "--budget", "0"]).await;
    assert_eq!(code, 0, "{report}");
    assert_eq!(report["spent_mu"], 0);
    assert_eq!(
        report["instances"][0]["report"]["findings"][0]["kind"],
        "budget_exhausted"
    );

    let (code, error) = celaut(&dir, &["verify", "--budget", "10", "99"]).await;
    assert_eq!(code, 1, "{error}");
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn observe_gives_the_fields_of_each_event_as_json() {
    let (_, dir) = node().await;
    let dep = ["--service", SERVICE, "--root", "/nonexistent"];
    let (_, first) = celaut(&dir, &[&["acquire"][..], &dep].concat()).await;
    let lease = first["lease"].to_string();

    let out = tokio::process::Command::new(env!("CARGO_BIN_EXE_celaut"))
        .arg("--config")
        .arg(dir.join("__config__"))
        .arg("--state")
        .arg(dir.join("pool.json"))
        .args(["observe", &lease, "--packets", "--receipts"])
        .output()
        .await
        .unwrap();

    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let lines: Vec<Value> = String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 3);
    assert_eq!(lines[0]["kind"], "session");
    assert_eq!(lines[0]["data"]["capture_mode"], "pcap");
    assert_eq!(lines[0]["data"]["instance_id"], "token-0");
    assert_eq!(lines[1]["kind"], "packet");
    assert_eq!(lines[1]["data"]["direction"], "IN");
    assert_eq!(lines[1]["data"]["peer_kind"], "external");
    assert_eq!(lines[1]["data"]["peer_host"], "93.184.216.34");
    assert!(
        lines[1]["data"].get("raw_frame").is_none(),
        "the frame bytes are left out"
    );
    assert!(lines[1]["payload"].is_string(), "the old field stays");
    // The receipt is a Signed ObserveCheckpoint, read and checked as nodo reads it.
    assert_eq!(lines[2]["kind"], "receipt");
    assert_eq!(lines[2]["data"]["plane"], "observe");
    assert_eq!(lines[2]["data"]["kind"], "checkpoint");
    assert_eq!(lines[2]["data"]["coverage"], "counters-only");
    assert_eq!(lines[2]["data"]["seq"], 1);
    assert_eq!(lines[2]["data"]["problems"], serde_json::json!([]));
    std::fs::remove_dir_all(dir).unwrap();
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// A file that stands for the device of the notice, with `lines` in it.
fn device(dir: &Path, lines: &str) -> PathBuf {
    let path = dir.join("hvc0");
    std::fs::write(&path, lines).unwrap();
    path
}

#[tokio::test(flavor = "multi_thread")]
async fn notice_gives_each_line_of_the_node_as_json() {
    let (_, dir) = node().await;
    let path = device(
        &dir,
        &format!("garbage\nSTOP {}\nHIBERNATE 1\n", now_secs() + 30),
    );
    let out = tokio::process::Command::new(env!("CARGO_BIN_EXE_celaut"))
        .arg("--config")
        .arg(dir.join("__config__"))
        .args(["notice", "--device"])
        .arg(&path)
        .output()
        .await
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let lines: Vec<Value> = String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(
        lines.len(),
        2,
        "one JSON for each notice, and not for garbage"
    );
    assert_eq!(lines[0]["verb"], "stop");
    assert!(lines[0]["remaining_secs"].as_u64().unwrap() <= 30);
    assert_eq!(lines[1]["verb"], "hibernate");
    assert_eq!(lines[1]["deadline"], 1);
    assert_eq!(lines[1]["remaining_secs"], 0);
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn notice_once_ends_after_the_first() {
    let (_, dir) = node().await;
    let path = device(&dir, &format!("STOP {}\nSTOP 2\n", now_secs() + 30));
    let (code, line) = celaut(
        &dir,
        &["notice", "--once", "--device", path.to_str().unwrap()],
    )
    .await;
    assert_eq!(code, 0, "{line}");
    assert_eq!(line["verb"], "stop");
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn notice_shutdown_stops_the_instances_of_the_pool_within_the_time_of_the_notice() {
    let (counts, dir) = node().await;
    for env in ["A=1", "A=2"] {
        let (code, _) = celaut(
            &dir,
            &[
                "acquire",
                "--service",
                SERVICE,
                "--root",
                "/x",
                "--env",
                env,
            ],
        )
        .await;
        assert_eq!(code, 0);
    }
    let path = device(&dir, &format!("STOP {}\nSTOP 2\n", now_secs() + 60));
    let (code, line) = celaut(
        &dir,
        &["notice", "--shutdown", "--device", path.to_str().unwrap()],
    )
    .await;
    assert_eq!(code, 0, "{line}");
    assert_eq!(line["verb"], "stop");
    assert_eq!(line["stopped"], 2);
    assert_eq!(line["leaked"], 0);
    assert!(line.get("timed_out").is_none());
    assert_eq!(counts.stopped.load(Ordering::SeqCst), 2);
    let (_, list) = celaut(&dir, &["list"]).await;
    assert!(list["instances"].as_array().unwrap().is_empty());
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn notice_shutdown_with_no_time_left_keeps_the_instances_in_the_pool() {
    let (_, dir) = node().await;
    let (code, _) = celaut(&dir, &["acquire", "--service", SERVICE, "--root", "/x"]).await;
    assert_eq!(code, 0);
    // The time of the notice has passed: nothing can be stopped in it, and nothing is lost.
    let path = device(&dir, &format!("HIBERNATE {}\n", now_secs() - 5));
    let (code, line) = celaut(
        &dir,
        &["notice", "--shutdown", "--device", path.to_str().unwrap()],
    )
    .await;
    assert_eq!(code, 0, "{line}");
    assert_eq!(line["timed_out"], true);
    assert_eq!(line["stopped"], 0);
    assert_eq!(line["leaked"], 1);
    let (_, list) = celaut(&dir, &["list"]).await;
    assert_eq!(
        list["instances"].as_array().unwrap().len(),
        1,
        "a later shutdown can try again"
    );
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn notice_with_no_device_says_what_the_service_has_to_declare() {
    let (_, dir) = node().await;
    let (code, error) = celaut(&dir, &["notice", "--device", "/nonexistent/hvc0"]).await;
    assert_eq!(code, 1);
    assert_eq!(error["kind"], "notice");
    assert!(error["error"]
        .as_str()
        .unwrap()
        .contains("notice_declaration"));
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn notice_shutdown_with_an_empty_pool_needs_no_gateway() {
    // No node and no configuration: the service has no dependencies, so there is nothing to ask.
    let dir = std::env::temp_dir().join(format!("celaut-cli-empty-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = device(&dir, &format!("STOP {}\n", now_secs() + 30));
    let out = tokio::process::Command::new(env!("CARGO_BIN_EXE_celaut"))
        .arg("--config")
        .arg(dir.join("no-such-config"))
        .arg("--state")
        .arg(dir.join("pool.json"))
        .args(["notice", "--shutdown", "--device"])
        .arg(&path)
        .output()
        .await
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let line: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(line["stopped"], 0);
    assert_eq!(line["leaked"], 0);
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn account_reads_the_own_account_of_the_service_with_no_lease() {
    let (_, dir) = node().await;

    // No lease and no instance in the pool: the account is the one of this service.
    let (code, head) = celaut(&dir, &["account", "--budget", "100000"]).await;
    assert_eq!(code, 0, "{head}");
    assert_eq!(head["balance_mu"], "42");
    assert_eq!(head["head"]["seq"], 1);
    assert_eq!(
        head["movements"].as_array().unwrap().len(),
        0,
        "the head only"
    );
    assert_eq!(head["identity_pinned"], false);
    assert_eq!(
        head["keep"].as_str().unwrap(),
        format!("1:{}", head["head"]["hash"].as_str().unwrap())
    );
    let spent = head["spent_mu"].as_u64().unwrap();
    assert!(spent > 0 && spent + head["budget_left_mu"].as_u64().unwrap() == 100_000);

    // A range gives the movements, typed.
    let (code, rows) = celaut(&dir, &["account", "--budget", "100000", "--from-seq", "1"]).await;
    assert_eq!(code, 0, "{rows}");
    let movements = rows["movements"].as_array().unwrap();
    assert_eq!(movements.len(), 1);
    assert_eq!(movements[0]["kind"], "credit");
    assert_eq!(movements[0]["amount_mu"], "42");
    assert_eq!(movements[0]["balance_after_mu"], "42");
    assert_eq!(movements[0]["seq"], 1);

    // The pinned identity.
    let (code, pinned) = celaut(
        &dir,
        &["--peer-id", PEER_ID, "account", "--budget", "100000"],
    )
    .await;
    assert_eq!(code, 0, "{pinned}");
    assert_eq!(pinned["identity_pinned"], true);
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn account_ties_a_later_read_to_the_head_that_the_first_one_gave() {
    let (_, dir) = node().await;
    let (_, first) = celaut(&dir, &["account", "--budget", "100000"]).await;
    let keep = first["keep"].as_str().unwrap().to_string();

    let (code, again) = celaut(&dir, &["account", "--budget", "100000", "--head", &keep]).await;
    assert_eq!(code, 0, "{again}");

    // The node shows another hash at the seq that was kept: the read is refused.
    let wrong = format!("1:{}", "0".repeat(64));
    let (code, error) = celaut(&dir, &["account", "--budget", "100000", "--head", &wrong]).await;
    assert_eq!(code, 1, "{error}");
    assert!(error["error"]
        .as_str()
        .unwrap()
        .contains("invalid statement"));
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn account_needs_a_budget_and_never_reads_beyond_it() {
    let (_, dir) = node().await;

    let (code, error) = celaut(&dir, &["account"]).await;
    assert_eq!(code, 2, "{error}");
    assert!(error["error"].as_str().unwrap().contains("--budget"));

    let (code, error) = celaut(&dir, &["account", "--budget", "0"]).await;
    assert_eq!(code, 1, "{error}");
    assert!(error["error"].as_str().unwrap().contains("budget"));

    for bad in [
        "nonsense",
        "x:abc",
        "1:short",
        &format!("1:{}", "G".repeat(64)),
    ] {
        let (code, error) = celaut(&dir, &["account", "--budget", "100000", "--head", bad]).await;
        assert_eq!(code, 2, "{bad}: {error}");
    }
    std::fs::remove_dir_all(dir).unwrap();
}

/// Run `celaut objectives` with the type id variables removed: the exit code, stdout, stderr.
async fn objectives(args: &[&str]) -> (i32, String, String) {
    let out = tokio::process::Command::new(env!("CARGO_BIN_EXE_celaut"))
        .env_remove("CELAUT_OBJECTIVE_TYPE_ID")
        .env_remove("CELAUT_BENCHMARK_TYPE_ID")
        .env_remove("CELAUT_COVERAGE_TYPE_ID")
        .env_remove("CELAUT_RESULT_TYPE_ID")
        // Nothing listens here: a command that reached the network would fail.
        .args(["objectives", "--explorer", "127.0.0.1:1"])
        .args(args)
        .output()
        .await
        .unwrap();
    (
        out.status.code().unwrap(),
        String::from_utf8(out.stdout).unwrap(),
        String::from_utf8(out.stderr).unwrap(),
    )
}

#[tokio::test]
async fn objectives_without_a_type_id_is_empty_and_gives_a_hint() {
    let (code, stdout, stderr) = objectives(&[]).await;
    assert_eq!(code, 0, "{stderr}");
    assert_eq!(stdout.trim(), "[]");
    assert!(stderr.contains("CELAUT_OBJECTIVE_TYPE_ID"), "{stderr}");
    assert!(stderr.contains("--objective-type-id"), "{stderr}");
    assert_eq!(stderr.trim().lines().count(), 1);
}

#[tokio::test]
async fn a_type_id_that_is_not_64_hex_characters_is_refused() {
    for bad in ["abc", &"zz".repeat(32), &"ab".repeat(33)] {
        let (code, _, stderr) = objectives(&["--objective-type-id", bad]).await;
        assert_eq!(code, 1, "{stderr}");
        let error: Value = serde_json::from_str(&stderr).unwrap();
        assert_eq!(error["kind"], "config", "{stderr}");
        assert!(
            error["error"].as_str().unwrap().contains("64 hex"),
            "{stderr}"
        );
    }
    let (code, _, stderr) = objectives(&["--result-type-id", "nope"]).await;
    assert_eq!(code, 1, "{stderr}");
}

/// `thread` reads the thread of the client and checks each entry as nodo checks it
/// (`chat_signature.open_entry`): with the node that signed them pinned, every entry is
/// read; with another node pinned, none is.
#[tokio::test]
async fn thread_reads_each_entry_that_the_node_signed_for_the_client() {
    let (_, dir) = node().await;
    let v = nodo_chat();
    let peer = v["peer_id"].as_str().unwrap();
    let (code, out) = celaut(
        &dir,
        &["--peer-id", peer, "thread", "--client-id", "client-1"],
    )
    .await;
    assert_eq!(code, 0, "{out}");
    assert_eq!(out["latest"], 2);
    assert_eq!(out["client_ref"], v["client_ref"]);
    let entries = out["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[1]["body"], "hello, how can I help?");
    assert_eq!(entries[1]["from_operator"], true);
    assert!(entries.iter().all(|e| e["fault"].is_null()));
    let other = "ab".repeat(32);
    let (code, out) = celaut(
        &dir,
        &["--peer-id", &other, "thread", "--client-id", "client-1"],
    )
    .await;
    assert_eq!(code, 0, "{out}");
    for e in out["entries"].as_array().unwrap() {
        assert!(e["body"].is_null());
        assert!(
            e["fault"].as_str().unwrap().contains("not by the node"),
            "{e}"
        );
    }
    let (code, _) = celaut(&dir, &["thread", "--client-id", "client-1", "--after", "x"]).await;
    assert_eq!(code, 2);
}

/// `chat` reads the receipt of the node only when the node signed it for the client.
#[tokio::test]
async fn chat_reads_the_receipt_only_for_the_client() {
    let (_, dir) = node().await;
    let v = nodo_chat();
    let peer = v["peer_id"].as_str().unwrap();
    let (code, out) = celaut(
        &dir,
        &[
            "--peer-id",
            peer,
            "chat",
            "--client-id",
            "client-1",
            "hello",
        ],
    )
    .await;
    assert_eq!(code, 0, "{out}");
    assert_eq!(
        (out["conversation"].clone(), out["sequence"].clone()),
        (1.into(), 1.into())
    );
    assert!(out["fault"].is_null());
    let (code, out) = celaut(
        &dir,
        &[
            "--peer-id",
            peer,
            "chat",
            "--client-id",
            "client-2",
            "hello",
        ],
    )
    .await;
    assert_eq!(code, 0, "{out}");
    assert!(out["sequence"].is_null());
    assert!(
        out["fault"].as_str().unwrap().contains("of the client"),
        "{out}"
    );
}

/// With no `--peer-id`, `chat` finds the key of the node before it sends: a node that cannot
/// be identified gets no message, so a retry does not send it twice.
#[tokio::test]
async fn chat_sends_nothing_to_a_node_that_cannot_be_identified() {
    let (counts, dir) = serve(Counts {
        no_peer_info: true,
        ..Default::default()
    })
    .await;
    let (code, out) = celaut(&dir, &["chat", "--client-id", "client-1", "hello"]).await;
    assert_eq!(code, 3, "{out}");
    assert_eq!(counts.chats_sent.load(Ordering::SeqCst), 0);
    // The same node with the key given: the message goes.
    let peer = nodo_chat()["peer_id"].as_str().unwrap().to_string();
    let args = [
        "--peer-id",
        &peer,
        "chat",
        "--client-id",
        "client-1",
        "hello",
    ];
    let (code, out) = celaut(&dir, &args).await;
    assert_eq!(code, 0, "{out}");
    assert_eq!(counts.chats_sent.load(Ordering::SeqCst), 1);
}
