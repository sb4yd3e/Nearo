use std::{sync::Arc, time::Duration};

use nearo_core::{NetworkContext, RoutePlanner};
use thiserror::Error;
use tokio::{sync::mpsc, task::JoinSet, time::timeout};

use crate::{ConnectedPeer, PeerTarget, TransportAdapter, TransportError};

pub struct HybridConnector {
    planner: RoutePlanner,
    adapters: Vec<Arc<dyn TransportAdapter>>,
    probe_timeout: Duration,
    connect_timeout: Duration,
    route_stagger: Duration,
    relay_fallback_delay: Duration,
}

impl HybridConnector {
    #[must_use]
    pub fn new(planner: RoutePlanner) -> Self {
        Self {
            planner,
            adapters: Vec::new(),
            probe_timeout: Duration::from_secs(3),
            connect_timeout: Duration::from_secs(8),
            route_stagger: Duration::from_millis(150),
            relay_fallback_delay: Duration::from_millis(750),
        }
    }

    #[must_use]
    pub fn with_adapter(mut self, adapter: Arc<dyn TransportAdapter>) -> Self {
        self.adapters.push(adapter);
        self
    }

    #[must_use]
    pub fn with_timings(
        mut self,
        probe_timeout: Duration,
        connect_timeout: Duration,
        route_stagger: Duration,
        relay_fallback_delay: Duration,
    ) -> Self {
        self.probe_timeout = probe_timeout;
        self.connect_timeout = connect_timeout;
        self.route_stagger = route_stagger;
        self.relay_fallback_delay = relay_fallback_delay;
        self
    }

    pub async fn connect(
        &self,
        peer: &PeerTarget,
        context: NetworkContext,
    ) -> Result<ConnectedPeer, HybridConnectorError> {
        let mut probes = JoinSet::new();
        let probe_timeout = self.probe_timeout;
        for adapter in &self.adapters {
            let adapter = Arc::clone(adapter);
            let peer = peer.clone();
            probes.spawn(async move {
                let result = timeout(probe_timeout, adapter.probe(&peer, context)).await;
                (adapter, result)
            });
        }

        let mut candidates = Vec::new();
        while let Some(result) = probes.join_next().await {
            let (adapter, probe) = result.map_err(HybridConnectorError::ProbeTask)?;
            if let Ok(Ok(candidate)) = probe {
                candidates.push((candidate, adapter));
            }
        }

        let ranked = self.planner.rank(
            candidates.iter().map(|(candidate, _)| candidate.clone()),
            context,
        );
        if ranked.is_empty() {
            return Err(HybridConnectorError::NoViableRoute);
        }

        let (winner_tx, mut winner_rx) = mpsc::channel(1);
        let mut attempts = JoinSet::new();
        let mut longest_delay = Duration::ZERO;
        for (index, ranked_candidate) in ranked.into_iter().enumerate() {
            let Some((_, adapter)) = candidates
                .iter()
                .find(|(candidate, _)| candidate.route == ranked_candidate.route)
            else {
                continue;
            };
            let adapter = Arc::clone(adapter);
            let peer = peer.clone();
            let winner_tx = winner_tx.clone();
            let connect_timeout = self.connect_timeout;
            let delay = if ranked_candidate.direct {
                self.route_stagger
                    .saturating_mul(u32::try_from(index).unwrap_or(u32::MAX))
            } else {
                self.relay_fallback_delay
            };
            longest_delay = longest_delay.max(delay);
            attempts.spawn(async move {
                tokio::time::sleep(delay).await;
                if let Ok(Ok(connection)) = timeout(connect_timeout, adapter.connect(&peer)).await {
                    let _ = winner_tx.send(connection).await;
                }
            });
        }
        drop(winner_tx);

        // Every attempt already carries its own connect timeout; the overall
        // budget must also cover the stagger and relay-fallback delays, or a
        // viable late route is cancelled before it is given its full attempt.
        let overall_timeout = self.connect_timeout.saturating_add(longest_delay);
        let winner = timeout(overall_timeout, winner_rx.recv())
            .await
            .map_err(|_| HybridConnectorError::ConnectTimeout)?
            .ok_or(HybridConnectorError::AllRoutesFailed)?;
        attempts.abort_all();
        Ok(winner)
    }
}

#[derive(Debug, Error)]
pub enum HybridConnectorError {
    #[error("no encrypted route satisfies the current policy")]
    NoViableRoute,
    #[error("all route connection attempts failed")]
    AllRoutesFailed,
    #[error("connection attempts timed out")]
    ConnectTimeout,
    #[error("route probe task failed: {0}")]
    ProbeTask(#[from] tokio::task::JoinError),
    #[error("transport failed: {0}")]
    Transport(#[from] TransportError),
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ConnectionMetadata, TransportError};
    use async_trait::async_trait;
    use nearo_core::RouteCandidate;
    use nearo_protocol::TransferRoute;
    use uuid::Uuid;

    struct FakeAdapter {
        route: TransferRoute,
        direct: bool,
        connect_delay: Duration,
        succeeds: bool,
    }

    #[async_trait]
    impl TransportAdapter for FakeAdapter {
        fn route(&self) -> TransferRoute {
            self.route
        }

        async fn probe(
            &self,
            _peer: &PeerTarget,
            _context: NetworkContext,
        ) -> Result<RouteCandidate, TransportError> {
            Ok(RouteCandidate {
                route: self.route,
                reachable: true,
                direct: self.direct,
                encrypted: true,
                estimated_rtt_ms: Some(10),
                estimated_mbps: Some(100),
                metered: false,
                requires_user_action: false,
            })
        }

        async fn connect(&self, _peer: &PeerTarget) -> Result<ConnectedPeer, TransportError> {
            tokio::time::sleep(self.connect_delay).await;
            if !self.succeeds {
                return Err(TransportError::Unavailable("test route failed".to_owned()));
            }
            let (stream, guard) = tokio::io::duplex(64);
            let (reader, writer) = tokio::io::split(stream);
            Ok(ConnectedPeer::new(
                Box::pin(reader),
                Box::pin(writer),
                ConnectionMetadata {
                    route: self.route,
                    remote_address: None,
                    direct: self.direct,
                    encrypted: true,
                },
                Box::new(guard),
            ))
        }
    }

    fn target() -> PeerTarget {
        PeerTarget {
            device_id: Uuid::now_v7(),
            addresses: Vec::new(),
            identity_fingerprint: "test".to_owned(),
        }
    }

    #[tokio::test]
    async fn direct_route_gets_a_head_start_over_relay() {
        let connector = HybridConnector::new(RoutePlanner::default())
            .with_timings(
                Duration::from_millis(50),
                Duration::from_millis(300),
                Duration::from_millis(5),
                Duration::from_millis(80),
            )
            .with_adapter(Arc::new(FakeAdapter {
                route: TransferRoute::RelayQuic,
                direct: false,
                connect_delay: Duration::ZERO,
                succeeds: true,
            }))
            .with_adapter(Arc::new(FakeAdapter {
                route: TransferRoute::LanQuic,
                direct: true,
                connect_delay: Duration::from_millis(20),
                succeeds: true,
            }));

        let connection = connector
            .connect(&target(), NetworkContext::default())
            .await
            .expect("connection");
        assert_eq!(connection.metadata.route, TransferRoute::LanQuic);
    }

    #[tokio::test]
    async fn relay_is_used_when_direct_routes_fail() {
        let connector = HybridConnector::new(RoutePlanner::default())
            .with_timings(
                Duration::from_millis(50),
                Duration::from_millis(300),
                Duration::from_millis(5),
                Duration::from_millis(20),
            )
            .with_adapter(Arc::new(FakeAdapter {
                route: TransferRoute::LanQuic,
                direct: true,
                connect_delay: Duration::from_millis(5),
                succeeds: false,
            }))
            .with_adapter(Arc::new(FakeAdapter {
                route: TransferRoute::RelayQuic,
                direct: false,
                connect_delay: Duration::ZERO,
                succeeds: true,
            }));

        let connection = connector
            .connect(&target(), NetworkContext::default())
            .await
            .expect("relay connection");
        assert_eq!(connection.metadata.route, TransferRoute::RelayQuic);
    }
}
