//! `Observe`: the live events of an instance that this service started (metrics, traffic,
//! notices), as a stream.

use celaut_proto::celaut::observe::{ObserveEvent, ObserveRequest};
use tokio::sync::mpsc;
use tonic::codegen::http::uri::PathAndQuery;

use crate::gateway::Gateway;
use crate::Error;

/// What to ask the node to send, besides the session, the metrics and the notices.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ObserveOptions {
    /// One event for each packet. It can be a lot of events.
    pub packets: bool,
    /// The checkpoints of the execution receipt, as events of kind `receipt`: each one a
    /// `Signed` `celaut.observe.ObserveCheckpoint` (see [`crate::receipt::read`]).
    pub receipts: bool,
}

/// An observation that is open. Drop it to end it.
#[derive(Debug)]
pub struct Observation {
    /// The events, in order. An error is the last item. The channel closes when the
    /// instance stops.
    pub events: mpsc::Receiver<Result<ObserveEvent, Error>>,
}

/// The request of `Watch` for the instance `token`.
pub fn observe_request(token: &str, options: ObserveOptions) -> ObserveRequest {
    ObserveRequest {
        instance_id: token.to_string(),
        include_packets: options.packets,
        include_receipts: options.receipts,
    }
}

impl Gateway {
    /// Observe the instance `token`, a local instance of the node: `celaut.observe.Observe/Watch`.
    ///
    /// The observation is an extension of a node (`contract/extensions/observe.proto`): a
    /// plain gRPC service with a stream of `ObserveEvent`, with no bee-rpc (nodo
    /// `src/gateway/extension_services.py` `ObserveService`). A node that does not serve
    /// it answers `UNIMPLEMENTED`.
    pub async fn observe(
        &self,
        token: &str,
        options: ObserveOptions,
    ) -> Result<Observation, Error> {
        let operation = "observing an instance";
        let mut client = self.typed_client(operation).await?;
        let mut response = client
            .server_streaming(
                tonic::Request::new(observe_request(token, options)),
                PathAndQuery::from_static("/celaut.observe.Observe/Watch"),
                tonic_prost::ProstCodec::<ObserveRequest, ObserveEvent>::default(),
            )
            .await
            .map_err(|status| Self::failed_status(operation, status))?
            .into_inner();
        let (tx, rx) = mpsc::channel(64);
        tokio::spawn(async move {
            loop {
                let event = match response.message().await {
                    Ok(Some(event)) => Ok(event),
                    Ok(None) => return,
                    Err(status) => Err(Self::failed_status(operation, status)),
                };
                let failed = event.is_err();
                if tx.send(event).await.is_err() || failed {
                    return;
                }
            }
        });
        Ok(Observation { events: rx })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_request_names_the_instance_and_what_to_send() {
        let request = observe_request(
            "tok",
            ObserveOptions {
                packets: true,
                receipts: false,
            },
        );
        assert_eq!(request.instance_id, "tok");
        assert!(request.include_packets);
        assert!(!request.include_receipts);
    }
}
