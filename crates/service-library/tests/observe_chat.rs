//! `Observe` and `Chat`: the extension services `celaut.observe.Observe` and
//! `celaut.chat.Chat` of nodo c2a61f6f (`contract/extensions/`), plain gRPC with no bee-rpc
//! (nodo `src/gateway/extension_services.py`, `src/utils/bee_client.py` `chat`).

use std::convert::Infallible;
use std::pin::Pin;
use std::task::{Context, Poll};

use celaut_proto::celaut::chat::{ChatAck, ChatMessage, ChatThread, ChatThreadRequest};
use celaut_proto::celaut::observe::{observe_event, ObserveEvent, ObserveRequest};
use prost::Message;
use service_library::chat::EntryFault;
use service_library::gateway::Gateway;
use service_library::observe::ObserveOptions;
use service_library::Error;
use tokio_stream::wrappers::TcpListenerStream;
use tokio_stream::Stream;
use tonic::codegen::{http, Body, BoxFuture, Service, StdError};
use tonic::Status;

type Events = Pin<Box<dyn Stream<Item = Result<ObserveEvent, Status>> + Send>>;

fn event(kind: &str) -> ObserveEvent {
    ObserveEvent {
        time: "12:00:00".into(),
        kind: kind.into(),
        payload: (kind == "notice").then(|| {
            observe_event::Payload::Notice(observe_event::Notice {
                message: "stopped".into(),
                degraded: false,
            })
        }),
    }
}

struct Watch;

impl tonic::server::ServerStreamingService<ObserveRequest> for Watch {
    type Response = ObserveEvent;
    type ResponseStream = Events;
    type Future = BoxFuture<tonic::Response<Events>, Status>;

    fn call(&mut self, request: tonic::Request<ObserveRequest>) -> Self::Future {
        let request = request.into_inner();
        Box::pin(async move {
            if request.instance_id == "unknown" {
                return Err(Status::not_found("no such instance"));
            }
            let mut kinds = vec!["session", "metrics"];
            if request.include_packets {
                kinds.push("packet");
            }
            if request.instance_id == "gone" {
                kinds = vec!["notice"];
            }
            let events: Vec<Result<ObserveEvent, Status>> =
                kinds.into_iter().map(|k| Ok(event(k))).collect();
            let stream: Events = Box::pin(tokio_stream::iter(events));
            Ok(tonic::Response::new(stream))
        })
    }
}

struct SendChat;

impl tonic::server::UnaryService<ChatMessage> for SendChat {
    type Response = ChatAck;
    type Future = BoxFuture<tonic::Response<ChatAck>, Status>;

    fn call(&mut self, request: tonic::Request<ChatMessage>) -> Self::Future {
        let message = request.into_inner();
        Box::pin(async move {
            let ack = if message.body.is_empty() {
                ChatAck {
                    stored: false,
                    reason: "empty".into(),
                    entry: None,
                }
            } else {
                // The fields that the node got, for the test to read back.
                ChatAck {
                    stored: true,
                    reason: format!(
                        "{}#{}:{}:{}",
                        message.client_id,
                        message.conversation_id,
                        message.topic.unwrap_or_default(),
                        message.body
                    ),
                    entry: None,
                }
            };
            Ok(tonic::Response::new(ack))
        })
    }
}

/// `GetThread`: the thread of `node_chat.json` (made by nodo, `chat_entries`) for the
/// client `client-1`, and an empty one with `latest` 0 for any other client.
struct GetThread;

fn nodo_chat() -> serde_json::Value {
    serde_json::from_str(include_str!("data/node_chat.json")).unwrap()
}

impl tonic::server::UnaryService<ChatThreadRequest> for GetThread {
    type Response = ChatThread;
    type Future = BoxFuture<tonic::Response<ChatThread>, Status>;

    fn call(&mut self, request: tonic::Request<ChatThreadRequest>) -> Self::Future {
        let r = request.into_inner();
        Box::pin(async move {
            let client = r.client.map(|c| c.client_id).unwrap_or_default();
            let thread = if client == "client-1" && r.after_sequence == 0 {
                let v = nodo_chat();
                ChatThread::decode(
                    hex::decode(v["thread"].as_str().unwrap())
                        .unwrap()
                        .as_slice(),
                )
                .unwrap()
            } else {
                ChatThread::default()
            };
            Ok(tonic::Response::new(thread))
        })
    }
}

/// A node that serves the two extensions, or none of them.
#[derive(Clone)]
struct Node {
    extensions: bool,
}

impl tonic::server::NamedService for Node {
    const NAME: &'static str = "celaut.observe.Observe";
}

/// The same node under the name of the chat: the server routes by the name of the service.
#[derive(Clone)]
struct ChatNode(Node);

impl tonic::server::NamedService for ChatNode {
    const NAME: &'static str = "celaut.chat.Chat";
}

impl<B> Service<http::Request<B>> for ChatNode
where
    B: Body + Send + 'static,
    B::Error: Into<StdError> + Send + 'static,
{
    type Response = http::Response<tonic::body::Body>;
    type Error = Infallible;
    type Future = BoxFuture<Self::Response, Self::Error>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        <Node as Service<http::Request<B>>>::poll_ready(&mut self.0, cx)
    }

    fn call(&mut self, request: http::Request<B>) -> Self::Future {
        <Node as Service<http::Request<B>>>::call(&mut self.0, request)
    }
}

impl<B> Service<http::Request<B>> for Node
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
        let extensions = self.extensions;
        Box::pin(async move {
            Ok(match path.as_str() {
                "/celaut.observe.Observe/Watch" if extensions => {
                    let codec = tonic_prost::ProstCodec::<ObserveEvent, ObserveRequest>::default();
                    tonic::server::Grpc::new(codec)
                        .server_streaming(Watch, request)
                        .await
                }
                "/celaut.chat.Chat/Send" if extensions => {
                    let codec = tonic_prost::ProstCodec::<ChatAck, ChatMessage>::default();
                    tonic::server::Grpc::new(codec)
                        .unary(SendChat, request)
                        .await
                }
                "/celaut.chat.Chat/GetThread" if extensions => {
                    let codec = tonic_prost::ProstCodec::<ChatThread, ChatThreadRequest>::default();
                    tonic::server::Grpc::new(codec)
                        .unary(GetThread, request)
                        .await
                }
                other => Status::unimplemented(other.to_string()).into_http(),
            })
        })
    }
}

async fn gateway(extensions: bool) -> Gateway {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(
        tonic::transport::Server::builder()
            .add_service(Node { extensions })
            .add_service(ChatNode(Node { extensions }))
            .serve_with_incoming(TcpListenerStream::new(listener)),
    );
    let channel = tonic::transport::Endpoint::from_shared(format!("http://{addr}"))
        .unwrap()
        .connect()
        .await
        .unwrap();
    Gateway::from_channel(channel)
}

async fn kinds(g: &Gateway, token: &str, options: ObserveOptions) -> Vec<String> {
    let mut observation = g.observe(token, options).await.unwrap();
    let mut kinds = Vec::new();
    while let Some(event) = observation.events.recv().await {
        kinds.push(event.unwrap().kind);
    }
    kinds
}

#[tokio::test]
async fn observe_streams_the_events_of_the_instance() {
    let g = gateway(true).await;
    assert_eq!(
        kinds(&g, "tok", ObserveOptions::default()).await,
        ["session", "metrics"]
    );
    let packets = ObserveOptions {
        packets: true,
        receipts: false,
    };
    assert_eq!(
        kinds(&g, "tok", packets).await,
        ["session", "metrics", "packet"]
    );
}

#[tokio::test]
async fn observe_ends_when_the_instance_stops() {
    let g = gateway(true).await;
    let mut observation = g.observe("gone", ObserveOptions::default()).await.unwrap();
    let notice = observation.events.recv().await.unwrap().unwrap();
    assert_eq!(notice.kind, "notice");
    assert!(matches!(
        notice.payload,
        Some(observe_event::Payload::Notice(ref n)) if n.message == "stopped"
    ));
    assert!(observation.events.recv().await.is_none());
}

#[tokio::test]
async fn observe_gives_the_status_of_the_node() {
    let g = gateway(true).await;
    let e = g
        .observe("unknown", ObserveOptions::default())
        .await
        .unwrap_err();
    assert!(
        matches!(e, Error::Gateway { unreachable: false, ref message, .. } if message.contains("no such instance")),
        "{e}"
    );
}

#[tokio::test]
async fn chat_sends_the_message_and_gives_the_ack() {
    let g = gateway(true).await;
    let ack = g.chat("c1", "hello", 0, Some("help")).await.unwrap();
    assert!(ack.stored);
    assert_eq!(ack.reason, "c1#0:help:hello");
    let ack = g.chat("c1", "again", 3, None).await.unwrap();
    assert_eq!(ack.reason, "c1#3::again");
    let ack = g.chat("c1", "", 3, None).await.unwrap();
    assert!(!ack.stored);
    assert_eq!(ack.reason, "empty");
}

/// `GetThread` gives the thread of the client, and each entry is checked as nodo checks it
/// (`chat_signature.open_entry`) against the node that the gateway pins.
#[tokio::test]
async fn chat_thread_reads_the_thread_and_checks_each_entry() {
    let v = nodo_chat();
    let peer_id = v["peer_id"].as_str().unwrap();
    let g = gateway(true).await.with_peer_id(peer_id);
    let thread = g.chat_thread("client-1", 0).await.unwrap();
    assert_eq!(thread.latest, 2);
    let bodies: Vec<String> = thread
        .entries
        .iter()
        .map(|e| e.verdict.as_ref().unwrap().body.clone())
        .collect();
    assert_eq!(bodies, ["hello", "hello, how can I help?"]);
    let raw = g.signed_chat_thread("client-1", 0).await.unwrap();
    assert_eq!(raw.entries.len(), 2);
    let empty = g.chat_thread("client-2", 0).await.unwrap();
    assert_eq!((empty.latest, empty.entries.len()), (0, 0));
    // The same entries, with another node pinned: no entry is taken.
    let g = gateway(true).await.with_peer_id("ab".repeat(32));
    let thread = g.chat_thread("client-1", 0).await.unwrap();
    assert!(thread
        .entries
        .iter()
        .all(|e| matches!(e.verdict, Err(EntryFault::WrongSigner { .. }))));
}

#[tokio::test]
async fn a_node_without_the_extensions_answers_unimplemented() {
    let g = gateway(false).await;
    let e = g.chat("c1", "hello", 0, None).await.unwrap_err();
    assert!(
        matches!(e, Error::Gateway { unreachable: false, ref message, .. } if message.contains("celaut.chat.Chat/Send")
            || message.contains("not implemented")),
        "{e}"
    );
    let e = g
        .observe("tok", ObserveOptions::default())
        .await
        .unwrap_err();
    assert!(
        e.to_string().contains("celaut.observe.Observe/Watch"),
        "{e}"
    );
}
