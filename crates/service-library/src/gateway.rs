//! The calls of a service to the gateway of its node.
//!
//! A service is an *instance* of the node, so it needs no `Client`: each instance that it
//! starts has the service as its father, and the token of the instance is the credential
//! (`token` auth of `docs/celaut/wire.md` in chatui, and `token+client` where the father is
//! a node or an instance). The connection is plain HTTP/2 to the address of the config
//! file: it is local to the node.

use std::future::Future;
use std::time::Duration;

use bee_rpc::frame::{ParseOptions, Part};
use celaut_proto::celaut::chat::{ChatAck, ChatMessage, ChatThread, ChatThreadRequest};
use celaut_proto::celaut::configuration_file::NetworkResolution;
use celaut_proto::celaut::service::Network;
use celaut_proto::celaut::{
    Ack, Amount, Client, Configuration, Hash, InstanceState, ModifyDepositInput,
    ModifyServiceSystemResourcesInput, Peer, Quantity, Refund, ServiceInstance, Signed,
    TokenMessage, TunnelRequest,
};
use prost::Message;
use tonic::codegen::http::uri::PathAndQuery;
use tonic::transport::{Channel, Endpoint};

use crate::error::is_unreachable;
use crate::statement::{KeptHead, Rates, StatementError, StatementRequest, VerifiedStatement};
use crate::Error;

/// The type id of SHA3-256: the digest of the empty input.
pub const SHA3_256_TYPE: [u8; 32] = [
    0xa7, 0xff, 0xc6, 0xf8, 0xbf, 0x1e, 0xd7, 0x66, 0x51, 0xc1, 0x47, 0x56, 0xa0, 0x61, 0xd6, 0x62,
    0xf5, 0x80, 0xff, 0x4d, 0xe4, 0x3b, 0x49, 0xfa, 0x82, 0xd8, 0x0a, 0x4b, 0x80, 0xf8, 0x43, 0x4a,
];

/// How many times [`Gateway::stop_with_retries`] tries. Unbounded retries turn an
/// unreachable gateway into a hung task instead of a reportable error.
pub const STOP_MAX_ATTEMPTS: u32 = 5;

/// The time limit of a simple call.
pub const CALL_TIMEOUT: Duration = Duration::from_secs(30);

/// The time limit of `StartService`: the node can build the service and boot it before it
/// answers.
pub const START_TIMEOUT: Duration = Duration::from_secs(600);

/// What the pool needs from a node: start an instance, and stop it. [`Gateway`] is the real
/// one, and a test can give another.
pub trait Node: Send + Sync + 'static {
    /// Start the service `service_hash` (SHA3-256, 32 bytes) with `configuration`.
    fn start(
        &self,
        service_hash: [u8; 32],
        configuration: Configuration,
    ) -> impl Future<Output = Result<ServiceInstance, Error>> + Send;

    /// Start the service of the `.bee` file at `path`, sending the file: for a node that does
    /// not have it. `info` comes from [`crate::package::inspect`]. A node that has the
    /// service already answers after the hash and the file stops there; a node that has
    /// only some of its blocks asks for them to be skipped (nodo#584).
    fn start_package(
        &self,
        path: &std::path::Path,
        info: &crate::package::PackageInfo,
        configuration: Configuration,
    ) -> impl Future<Output = Result<ServiceInstance, Error>> + Send;

    /// Stop the instance with `token`. It gives back the MU that the instance did not use.
    ///
    /// Not always at the answer: if the service of the instance declared a notice, the node
    /// writes it, marks the instance to stop at the end of the notice (15 seconds by default)
    /// and answers at once with **0**. The MU that it did not use come back to you when the
    /// stop ends, and the signed ledger has them then. So 0 is not proof that nothing came
    /// back. A service with no notice is stopped at once, and the answer has the refund.
    fn stop(&self, token: &str) -> impl Future<Output = Result<u128, Error>> + Send;
}

/// The gateway of the node of this service.
#[derive(Clone)]
pub struct Gateway {
    channel: Channel,
    peer_id: Option<String>,
}

impl Gateway {
    /// A gateway at `address` (`ip:port`). It connects at the first call.
    pub fn new(address: &str) -> Result<Self, Error> {
        let endpoint = Endpoint::from_shared(format!("http://{address}"))
            .map_err(|e| Error::Config(format!("the gateway address {address}: {e}")))?
            .tcp_nodelay(true);
        Ok(Gateway {
            channel: endpoint.connect_lazy(),
            peer_id: None,
        })
    }

    async fn call(
        &self,
        method: &str,
        parts: Vec<Part>,
        accepted: &[i32],
        timeout: Duration,
    ) -> Result<Vec<Part>, bee_rpc::Error> {
        let options = bee_rpc::grpc::CallOptions {
            parse: ParseOptions::accepting(accepted.iter().copied()),
            block_skip: false,
            timeout: Some(timeout),
        };
        let path = format!("/celaut.Gateway/{method}");
        bee_rpc::grpc::call(self.channel.clone(), &path, parts, options).await
    }

    pub(crate) fn failed(operation: &str, attempts: u32, error: bee_rpc::Error) -> Error {
        Error::Gateway {
            operation: operation.to_string(),
            attempts,
            unreachable: is_unreachable(&error),
            message: error.to_string(),
        }
    }

    /// `GetServiceEstimatedCost` for a service that the node already has: the offer of the
    /// node, an `EstimatedCost` in a `Signed` (nodo `protos/gateway_bee.py`).
    pub async fn estimated_cost(
        &self,
        service_hash: [u8; 32],
        configuration: Configuration,
    ) -> Result<Signed, Error> {
        let answer = self
            .call(
                "GetServiceEstimatedCost",
                start_parts(service_hash, &configuration),
                &[1],
                CALL_TIMEOUT,
            )
            .await
            .map_err(|e| Self::failed("estimating the cost of a service", 1, e))?;
        find(&answer, "Signed EstimatedCost")
    }

    /// `GetServiceEstimatedCost`, and the check of the offer in it: the `EstimatedCost`, and
    /// whether the node would keep its price for a start at `now` (unix seconds). The offer
    /// is signed by the node with a `valid_until`; the caller sends it back in
    /// `Configuration.offer` ([`crate::offer::CheckedOffer::configuration`]) and the node
    /// prices the instance at the load of the offer. An offer that is not usable
    /// ([`crate::offer::OfferFault`]) is returned all the same, with its verdict: the node
    /// would ignore it and price the start at its price of now.
    ///
    /// The identity that must have signed it is the `peer_id` that the gateway pins
    /// ([`Gateway::with_peer_id`]); with none, the key of the signed `Peer` of the node
    /// ([`Gateway::verified_peer_info`]).
    pub async fn checked_offer(
        &self,
        service_hash: [u8; 32],
        configuration: Configuration,
        now: i64,
    ) -> Result<crate::offer::CheckedOffer, Error> {
        let offer = self.estimated_cost(service_hash, configuration).await?;
        let cost = crate::offer::content(&offer).ok_or_else(|| {
            Error::Protocol("the offer of the node is not an EstimatedCost".to_string())
        })?;
        // An offer with no promise needs no identity: the node keeps no price.
        let (peer_id, verdict) = if cost.valid_until == 0 {
            (String::new(), Err(crate::offer::OfferFault::NoPromise))
        } else {
            let peer_id = match &self.peer_id {
                Some(pinned) => pinned.clone(),
                None => self.verified_peer_info().await?.0,
            };
            let verdict = crate::offer::check(&offer, &peer_id, now).map(|_| ());
            (peer_id, verdict)
        };
        Ok(crate::offer::CheckedOffer {
            offer,
            cost,
            peer_id,
            verdict,
        })
    }

    /// `GetPeerInfo`, and the check of its signature ([`crate::peer::verify`]): the `Peer`
    /// is signed with the identity key of the node, so a `Peer` that does not verify is an
    /// error. It gives the signer (the `peer_id`) and the `Peer`. If the gateway pins a
    /// `peer_id`, the signer must be that one.
    pub async fn verified_peer_info(&self) -> Result<(String, Peer), Error> {
        let signed = self.signed_peer_info().await?;
        let (signer, peer) = crate::peer::verify(&signed)
            .map_err(|e| Error::Protocol(format!("the peer info of the node: {e}")))?;
        match &self.peer_id {
            Some(pinned) if *pinned != signer => Err(Error::Protocol(format!(
                "the node advertises the key {signer}, and the pinned peer_id is {pinned}"
            ))),
            _ => Ok((signer, peer)),
        }
    }

    /// `GetPeerInfo`: the addresses and the rates of the node, once its signature verifies
    /// ([`Gateway::verified_peer_info`]): a `Peer` with no signature, or with one that does
    /// not verify, is refused, as nodo refuses it (`manager.open_peer`, no fallback). It is
    /// free, and the node answers anyone.
    pub async fn peer_info(&self) -> Result<Peer, Error> {
        Ok(self.verified_peer_info().await?.1)
    }

    /// `GetPeerInfo` as the node gives it: the `Peer` in a `Signed` by its identity key
    /// (nodo `protos/gateway_bee.py`). The signer is only what the node says about itself,
    /// so to pin the identity give it to [`Gateway::with_peer_id`].
    pub async fn signed_peer_info(&self) -> Result<Signed, Error> {
        // The call takes a `Client` at index 1 and a service has none: an empty one.
        let part = Part::new(1, Client::default().encode_to_vec());
        let answer = self
            .call("GetPeerInfo", vec![part], &[1], CALL_TIMEOUT)
            .await
            .map_err(|e| Self::failed("reading the peer info of the node", 1, e))?;
        find(&answer, "Signed Peer")
    }

    /// `GetBalanceStatement`: read the signed movements of the account of an instance that
    /// this service holds (`request.token`), or, with `request.instance_ref`, of a
    /// descendant of it (nodo#631).
    ///
    /// A read costs MU and writes a `statement_query` movement on the node, so the caller
    /// passes `max_mu`: the call sends nothing and gives [`StatementError::OverBudget`] when
    /// [`StatementRequest::max_mu_needed`] is more than `max_mu`. It never repeats a read.
    ///
    /// `peer_id` is the identity that must have signed the statement, `rates` the rates of
    /// the node ([`Rates::from_peer`]), `kept` the head of an earlier read of the same
    /// account, and `now` the time of this service in Unix seconds. The answer is checked as
    /// [`crate::statement::verify`] says. A service has no `Client`: the instance token
    /// names the account. Use [`crate::verifier::Verifier`] to read and keep the state.
    ///
    /// An empty `request.token` reads the account of this service itself: the node knows the
    /// caller by its address, as it does for every call that a service makes. The library
    /// cannot check that the account of the answer is the one of this service, because a
    /// service does not know its own token. The signature of the node, the hash chain and the
    /// head are checked as always. `kept` ties a later read to the first as far as the read
    /// shows: a head that goes back, or a row at the kept seq or just after it that does not
    /// hang from the kept hash, is refused. A read that holds none of those rows cannot tell
    /// that the node changed the account.
    pub async fn balance_statement(
        &self,
        request: &StatementRequest,
        peer_id: &str,
        rates: &Rates,
        max_mu: u128,
        kept: Option<&KeptHead>,
        now: i64,
    ) -> Result<VerifiedStatement, StatementError> {
        request.check()?;
        let needed = request.max_mu_needed(rates);
        if needed > max_mu {
            return Err(StatementError::OverBudget {
                needed,
                max: max_mu,
            });
        }
        let answer = self
            .call(
                "GetBalanceStatement",
                vec![Part::new(1, request.to_proto().encode_to_vec())],
                &[1],
                CALL_TIMEOUT,
            )
            .await
            .map_err(|e| Self::failed("reading a balance statement", 1, e))?;
        let statement: Signed = find(&answer, "Signed BalanceStatement")?;
        crate::statement::verify(request, peer_id, &statement, kept, now)
    }

    /// `GetMetrics` of an instance: its state, with its balance in MU (nodo
    /// `protos/gateway_bee.py`: `InstanceState`). No part means an empty state.
    pub async fn metrics(&self, token: &str) -> Result<InstanceState, Error> {
        let answer = self
            .call("GetMetrics", token_parts(token), &[1], CALL_TIMEOUT)
            .await
            .map_err(|e| Self::failed("reading the metrics of an instance", 1, e))?;
        match answer.iter().find(|p| p.index == 1) {
            Some(part) => decode(part, "InstanceState"),
            None => Ok(InstanceState::default()),
        }
    }

    /// `ModifyDeposit`: move `difference_mu` MU between this service and the instance
    /// `token`. A positive value moves balance to the instance, a negative one takes it
    /// back. The node says in `reason` why it moved nothing.
    pub async fn modify_deposit(&self, token: &str, difference_mu: i128) -> Result<Ack, Error> {
        let input = ModifyDepositInput {
            difference: Some(Amount {
                n: difference_mu.to_string(),
            }),
            service_token: token.to_string(),
        };
        let answer = self
            .call(
                "ModifyDeposit",
                vec![Part::new(1, input.encode_to_vec())],
                &[1],
                CALL_TIMEOUT,
            )
            .await
            .map_err(|e| Self::failed("moving the balance of an instance", 1, e))?;
        match answer.iter().find(|p| p.index == 1) {
            Some(part) => decode(part, "Ack"),
            // A false bool and an empty text have no bytes.
            None => Ok(Ack::default()),
        }
    }

    /// `ResolveNetwork`: ask the node for the members of `network` that it can find. Build the
    /// request with [`crate::network::request`]. A service sends no `Client`: the node knows
    /// the caller by its address.
    ///
    /// The node checks the request against the networks that this service declared (a fixed
    /// key unchanged, a `${VAR}` filled, keys added). If it fits, the call is **a grant**:
    /// the node also opens the returned addresses in the firewall of this service. The
    /// answer is what the node believes, not a proof. The node does not ask other nodes for
    /// a network that is not `pow:` (nodo#619), so the list can grow later.
    ///
    /// The node refuses a network that its policy does not allow, one that does not fit the
    /// declaration, and one with an unfilled `${VAR}`: that is an [`Error::Gateway`] with
    /// `unreachable: false`. The `tag` `*` gives no peers.
    pub async fn resolve_network(&self, network: Network) -> Result<NetworkResolution, Error> {
        let answer = self
            .call(
                "ResolveNetwork",
                vec![Part::new(1, network.encode_to_vec())],
                &[1],
                CALL_TIMEOUT,
            )
            .await
            .map_err(|e| Self::failed("resolving a network", 1, e))?;
        match answer.iter().find(|p| p.index == 1) {
            Some(part) => decode(part, "NetworkResolution"),
            // A network with no tags and no peers has no bytes.
            None => Ok(NetworkResolution::default()),
        }
    }

    /// A gateway on a channel that the caller made: for a test, or for a connection with its
    /// own settings.
    pub fn from_channel(channel: Channel) -> Self {
        Gateway {
            channel,
            peer_id: None,
        }
    }

    /// `celaut.chat.Chat/Send`: send a text message to the operator of the node, in the
    /// conversation `conversation_id` of the client (0 opens one; `topic` is kept only
    /// then). The answer is the `ChatAck` of the node, with the entry that it stored as
    /// its receipt.
    ///
    /// The chat is an extension of a node (`contract/extensions/chat.proto`): a plain gRPC
    /// service, with no bee-rpc (nodo `src/utils/bee_client.py` `chat`). A node that does
    /// not serve it answers `UNIMPLEMENTED`.
    pub async fn chat(
        &self,
        client_id: &str,
        body: &str,
        conversation_id: u64,
        topic: Option<&str>,
    ) -> Result<ChatAck, Error> {
        let message = ChatMessage {
            client_id: client_id.to_string(),
            conversation_id,
            topic: topic.map(str::to_string),
            body: body.to_string(),
            service: Vec::new(),
        };
        let mut request = tonic::Request::new(message);
        request.set_timeout(CALL_TIMEOUT);
        let operation = "sending a chat message";
        let mut client = self.typed_client(operation).await?;
        client
            .unary(
                request,
                PathAndQuery::from_static("/celaut.chat.Chat/Send"),
                tonic_prost::ProstCodec::<ChatMessage, ChatAck>::default(),
            )
            .await
            .map(tonic::Response::into_inner)
            .map_err(|status| Self::failed_status(operation, status))
    }

    /// `celaut.chat.Chat/GetThread`: the thread of the client `client_id` as the node gives
    /// it, the entries with a sequence more than `after_sequence` (0 from the first), with
    /// no check (nodo `bee_client.get_chat_thread`). It is free. Use [`Gateway::chat_thread`]
    /// to read the entries.
    pub async fn signed_chat_thread(
        &self,
        client_id: &str,
        after_sequence: u64,
    ) -> Result<ChatThread, Error> {
        let message = ChatThreadRequest {
            after_sequence,
            client: Some(Client {
                client_id: client_id.to_string(),
                ..Default::default()
            }),
        };
        let mut request = tonic::Request::new(message);
        request.set_timeout(CALL_TIMEOUT);
        let operation = "reading the chat thread";
        let mut client = self.typed_client(operation).await?;
        client
            .unary(
                request,
                PathAndQuery::from_static("/celaut.chat.Chat/GetThread"),
                tonic_prost::ProstCodec::<ChatThreadRequest, ChatThread>::default(),
            )
            .await
            .map(tonic::Response::into_inner)
            .map_err(|status| Self::failed_status(operation, status))
    }

    /// [`Gateway::signed_chat_thread`] with each entry checked as nodo checks it
    /// ([`crate::chat::open_entry`], `chat_signature.open_entry`): signed as a
    /// `celaut.chat.ChatEntry` by the node, for the `client_ref` of `client_id`. The node is
    /// the `peer_id` that the gateway pins ([`Gateway::with_peer_id`]); with none, the key of
    /// the signed `Peer` of the node ([`Gateway::verified_peer_info`]). An entry that does not
    /// pass is kept with its fault.
    pub async fn chat_thread(
        &self,
        client_id: &str,
        after_sequence: u64,
    ) -> Result<crate::chat::CheckedThread, Error> {
        let thread = self.signed_chat_thread(client_id, after_sequence).await?;
        let peer_id = self.node_peer_id().await?;
        Ok(crate::chat::check_thread(thread, client_id, &peer_id))
    }

    /// The `peer_id` that the gateway pins, or else the signer of the `Peer` of the node
    /// ([`Gateway::verified_peer_info`]): the node that must have signed what it gives.
    pub async fn node_peer_id(&self) -> Result<String, Error> {
        match &self.peer_id {
            Some(pinned) => Ok(pinned.clone()),
            None => Ok(self.verified_peer_info().await?.0),
        }
    }

    /// A client of plain gRPC on the channel of the gateway, for the extension services of
    /// a node (`contract/extensions/`), once the channel is ready.
    pub(crate) async fn typed_client(
        &self,
        operation: &str,
    ) -> Result<tonic::client::Grpc<Channel>, Error> {
        let mut client = tonic::client::Grpc::new(self.channel.clone());
        client.ready().await.map_err(|e| Error::Gateway {
            operation: operation.to_string(),
            attempts: 1,
            unreachable: true,
            message: e.to_string(),
        })?;
        Ok(client)
    }

    /// The error of a plain gRPC call that the node answered with `status`. A time limit or
    /// an unavailable node is unreachable.
    pub(crate) fn failed_status(operation: &str, status: tonic::Status) -> Error {
        Error::Gateway {
            operation: operation.to_string(),
            attempts: 1,
            unreachable: matches!(
                status.code(),
                tonic::Code::Unavailable | tonic::Code::DeadlineExceeded
            ),
            message: status.to_string(),
        }
    }

    /// The channel of the gateway, for the tunnel.
    pub fn channel(&self) -> Channel {
        self.channel.clone()
    }

    /// The `peer_id` that the receipts of a tunnel must name. A service does not know the
    /// identity of its node unless it was told: see [`Gateway::with_peer_id`].
    pub fn peer_id(&self) -> Option<&str> {
        self.peer_id.as_deref()
    }

    /// The same gateway, with the `peer_id` of the node that the receipts must name.
    pub fn with_peer_id(mut self, peer_id: impl Into<String>) -> Self {
        self.peer_id = Some(peer_id.into());
        self
    }

    /// `ServiceTunnel`: send `payload` to the port `slot` of the local instance `token`, close
    /// the write side, and give everything that comes back. For an instance that has no
    /// address that the service can reach. The node takes the traffic cost from the balance
    /// of the instance. It holds the whole answer in memory: for a stream, open the tunnel
    /// with `bee_rpc` directly.
    pub async fn tunnel(&self, token: &str, slot: u16, payload: &[u8]) -> Result<Vec<u8>, Error> {
        let answer = self
            .call(
                "ServiceTunnel",
                tunnel_parts(token, slot, payload),
                &[0],
                START_TIMEOUT,
            )
            .await
            .map_err(|e| Self::failed("using the tunnel of an instance", 1, e))?;
        Ok(answer
            .into_iter()
            .filter(|p| p.index == 0)
            .flat_map(|p| p.data)
            .collect())
    }

    /// `ModifyServiceSystemResources`: ask the node for the `resources` for this service.
    /// Only a local instance may call it, and the node takes a fee from the balance of the
    /// instance. It gives the state of the instance now: its resources and its balance in MU.
    pub async fn modify_resources(&self, resources: Vec<Quantity>) -> Result<InstanceState, Error> {
        let input = ModifyServiceSystemResourcesInput {
            resources,
            // No token: the node changes the local instance that sends the request.
            service_token: String::new(),
            // No device change: the instance keeps its devices.
            devices: None,
            // No change of hibernation.
            hibernated: None,
        };
        let answer = self
            .call(
                "ModifyServiceSystemResources",
                vec![Part::new(1, input.encode_to_vec())],
                &[1],
                CALL_TIMEOUT,
            )
            .await
            .map_err(|e| Self::failed("changing the resources of the service", 1, e))?;
        match answer.iter().find(|p| p.index == 1) {
            Some(part) => decode(part, "InstanceState"),
            None => Ok(InstanceState::default()),
        }
    }

    /// [`Node::stop`], tried up to [`STOP_MAX_ATTEMPTS`] times with a pause that grows.
    /// If every attempt fails, the instance can still be running and billing: the error
    /// says so, with the last error of the node.
    pub async fn stop_with_retries(&self, token: &str) -> Result<u128, Error> {
        let mut last = None;
        for attempt in 1..=STOP_MAX_ATTEMPTS {
            match self
                .call("StopService", token_parts(token), &[1], CALL_TIMEOUT)
                .await
            {
                Ok(answer) => {
                    return match answer.iter().find(|p| p.index == 1) {
                        Some(part) => {
                            let refund: Refund = decode(part, "Refund")?;
                            amount(refund.amount.as_ref())
                        }
                        // A Refund of 0 has no bytes.
                        None => Ok(0),
                    };
                }
                Err(e) => {
                    last = Some(e);
                    if attempt < STOP_MAX_ATTEMPTS {
                        tokio::time::sleep(Duration::from_millis(250 * u64::from(attempt))).await;
                    }
                }
            }
        }
        Err(stop_error(token, last.expect("at least one attempt")))
    }
}

/// The error of a stop that failed on every attempt. It names the instance by its
/// [`token_tag`], and not by the token: the token is a credential, and an error is logged.
fn stop_error(token: &str, last: bee_rpc::Error) -> Error {
    Gateway::failed(
        &format!(
            "stopping the instance {} (it may still be running)",
            crate::instance::token_tag(token)
        ),
        STOP_MAX_ATTEMPTS,
        last,
    )
}

impl Node for Gateway {
    async fn start(
        &self,
        service_hash: [u8; 32],
        configuration: Configuration,
    ) -> Result<ServiceInstance, Error> {
        let answer = self
            .call(
                "StartService",
                start_parts(service_hash, &configuration),
                &[1],
                START_TIMEOUT,
            )
            .await
            .map_err(|e| Self::failed("starting a service", 1, e))?;
        let instance: ServiceInstance = find(&answer, "ServiceInstance")?;
        if instance.token.is_empty() {
            return Err(Error::Protocol(
                "the node gave an instance with no token".to_string(),
            ));
        }
        Ok(instance)
    }

    async fn start_package(
        &self,
        path: &std::path::Path,
        info: &crate::package::PackageInfo,
        configuration: Configuration,
    ) -> Result<ServiceInstance, Error> {
        use tokio_stream::StreamExt;
        // The head: the Configuration (3) and the Hash (4). Then the Metadata and the
        // Service of the file, without the blocks that the node says it holds. A node that
        // has the service answers after the Hash, and the call stops sending the file.
        let head = start_parts(info.service_id, &configuration);
        let file: crate::relay::Buffers = Box::pin(
            crate::package::read_package(path.to_path_buf(), info)
                .map(|item| item.map_err(|e| Error::Protocol(format!("the package: {e}")))),
        );
        let skips = crate::skips::Skips::new();
        let answer = crate::relay::call_with_service(
            self.channel.clone(),
            "/celaut.Gateway/StartService",
            head,
            skips.wrap(file),
            &[1],
            START_TIMEOUT,
            crate::relay::EARLY_ANSWER_WAIT,
            &skips,
        )
        .await?;
        let instance: ServiceInstance = find(&answer, "ServiceInstance")?;
        if instance.token.is_empty() {
            return Err(Error::Protocol(
                "the node gave an instance with no token".to_string(),
            ));
        }
        Ok(instance)
    }

    async fn stop(&self, token: &str) -> Result<u128, Error> {
        self.stop_with_retries(token).await
    }
}

/// The bytes of one message of a tunnel: the node reads the bytes at index 0 in pieces.
pub const TUNNEL_PIECE: usize = 64 * 1024;

/// The parts of a `ServiceTunnel` request: the handshake, a `TunnelRequest(token, port)`
/// at 1 (nodo `src/tunneling/rpc_tunnel.py`), then `payload` at index 0 in pieces of
/// [`TUNNEL_PIECE`]. The end of the request half-closes the connection to the service.
pub fn tunnel_parts(token: &str, slot: u16, payload: &[u8]) -> Vec<Part> {
    let handshake = TunnelRequest {
        token: token.to_string(),
        port: u32::from(slot),
        ..Default::default()
    };
    let mut parts = vec![Part::new(1, handshake.encode_to_vec())];
    parts.extend(
        payload
            .chunks(TUNNEL_PIECE)
            .map(|c| Part::new(0, c.to_vec())),
    );
    parts
}

/// The parts of `StartService` for a service that the node has: the Configuration (3, only
/// if it has bytes: a receiver drops a part with none) and the Hash (4). A service has no
/// `Client` (index 1) and sends no `RecursionGuard` (2): the node knows who calls.
pub fn start_parts(service_hash: [u8; 32], configuration: &Configuration) -> Vec<Part> {
    let mut parts = Vec::new();
    let bytes = configuration.encode_to_vec();
    if !bytes.is_empty() {
        parts.push(Part::new(3, bytes));
    }
    let hash = Hash {
        r#type: SHA3_256_TYPE.to_vec(),
        value: service_hash.to_vec(),
    };
    parts.push(Part::new(4, hash.encode_to_vec()));
    parts
}

fn token_parts(token: &str) -> Vec<Part> {
    let message = TokenMessage {
        token: token.to_string(),
    };
    vec![Part::new(1, message.encode_to_vec())]
}

/// `client_id` as a `Client` part, for the calls that a service makes on behalf of a
/// client (a service that holds a `client_id` on another node).
pub fn client_part(index: i32, client_id: &str) -> Part {
    let client = Client {
        client_id: client_id.to_string(),
        ..Default::default()
    };
    Part::new(index, client.encode_to_vec())
}

fn decode<M: Message + Default>(part: &Part, what: &str) -> Result<M, Error> {
    M::decode(part.data.as_slice())
        .map_err(|e| Error::Protocol(format!("the {what} does not decode: {e}")))
}

fn find<M: Message + Default>(answer: &[Part], what: &str) -> Result<M, Error> {
    match answer.iter().find(|p| p.index == 1) {
        Some(part) => decode(part, what),
        None => Err(Error::Protocol(format!("the node gave no {what}"))),
    }
}

/// An `Amount` in MU. No amount is 0.
pub fn amount(amount: Option<&Amount>) -> Result<u128, Error> {
    match amount {
        None => Ok(0),
        Some(a) if a.n.is_empty() => Ok(0),
        Some(a) => {
            a.n.parse()
                .map_err(|_| Error::Protocol(format!("the amount {:?} is not a number", a.n)))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_start_has_the_hash_at_four_and_no_client() {
        let parts = start_parts([7; 32], &Configuration::default());
        assert_eq!(parts.len(), 1);
        assert_eq!(parts[0].index, 4);
        let hash = Hash::decode(parts[0].data.as_slice()).unwrap();
        assert_eq!(hash.r#type, SHA3_256_TYPE);
        assert_eq!(hash.value, vec![7; 32]);
    }

    #[test]
    fn the_offer_of_a_configuration_goes_to_the_node_in_the_start() {
        let offer = Signed {
            body: vec![1],
            signature: vec![2],
        };
        let configuration = crate::offer::with_offer(Configuration::default(), offer.clone());
        let parts = start_parts([1; 32], &configuration);
        assert_eq!(
            parts.iter().map(|p| p.index).collect::<Vec<_>>(),
            vec![3, 4]
        );
        let sent = Configuration::decode(parts[0].data.as_slice()).unwrap();
        assert_eq!(sent.offer, Some(offer));
    }

    #[test]
    fn a_configuration_with_bytes_goes_at_three_before_the_hash() {
        let configuration = Configuration {
            initial_mu: Some(Amount { n: "5".into() }),
            ..Default::default()
        };
        let parts = start_parts([1; 32], &configuration);
        assert_eq!(
            parts.iter().map(|p| p.index).collect::<Vec<_>>(),
            vec![3, 4]
        );
    }

    #[test]
    fn a_tunnel_request_has_the_handshake_then_the_bytes_in_pieces() {
        let payload = vec![7u8; TUNNEL_PIECE + 10];
        let parts = tunnel_parts("tok", 8080, &payload);
        assert_eq!(
            parts.iter().map(|p| p.index).collect::<Vec<_>>(),
            vec![1, 0, 0]
        );
        let handshake = TunnelRequest::decode(parts[0].data.as_slice()).unwrap();
        assert_eq!(handshake.token, "tok");
        assert_eq!(handshake.port, 8080);
        assert_eq!(parts[1].data.len(), TUNNEL_PIECE);
        assert_eq!(parts[2].data.len(), 10);
    }

    #[test]
    fn an_empty_payload_sends_only_the_handshake() {
        assert_eq!(tunnel_parts("t", 1, &[]).len(), 1);
    }

    #[test]
    fn the_error_of_a_failed_stop_does_not_hold_the_token() {
        let token = "0123456789abcdef-secret-token";
        let e = stop_error(token, bee_rpc::Error::Transport("down".into()));
        let text = e.to_string();
        assert!(!text.contains(token) && !text.contains("secret"), "{text}");
        assert!(text.contains(&crate::instance::token_tag(token)), "{text}");
        assert!(text.contains("may still be running"));
    }

    #[test]
    fn amounts_parse_and_a_missing_one_is_zero() {
        assert_eq!(amount(None).unwrap(), 0);
        assert_eq!(amount(Some(&Amount { n: "42".into() })).unwrap(), 42);
        assert!(amount(Some(&Amount { n: "x".into() })).is_err());
    }
}
