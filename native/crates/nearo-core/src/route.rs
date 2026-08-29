use nearo_protocol::TransferRoute;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkContext {
    pub on_metered_network: bool,
    pub battery_saver: bool,
    pub allow_relay: bool,
    pub allow_cellular: bool,
}

impl Default for NetworkContext {
    fn default() -> Self {
        Self {
            on_metered_network: false,
            battery_saver: false,
            allow_relay: true,
            allow_cellular: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteCandidate {
    pub route: TransferRoute,
    pub reachable: bool,
    pub direct: bool,
    pub encrypted: bool,
    pub estimated_rtt_ms: Option<u32>,
    pub estimated_mbps: Option<u32>,
    pub metered: bool,
    pub requires_user_action: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RoutePolicy {
    /// Require authenticated encryption. Nearo should never disable this in release builds.
    pub require_encryption: bool,
    pub prefer_direct: bool,
    pub avoid_metered: bool,
}

impl Default for RoutePolicy {
    fn default() -> Self {
        Self {
            require_encryption: true,
            prefer_direct: true,
            avoid_metered: true,
        }
    }
}

#[derive(Debug, Default)]
pub struct RoutePlanner {
    policy: RoutePolicy,
}

impl RoutePlanner {
    #[must_use]
    pub fn new(policy: RoutePolicy) -> Self {
        Self { policy }
    }

    #[must_use]
    pub fn rank(
        &self,
        candidates: impl IntoIterator<Item = RouteCandidate>,
        context: NetworkContext,
    ) -> Vec<RouteCandidate> {
        let mut viable: Vec<_> = candidates
            .into_iter()
            .filter(|candidate| candidate.reachable)
            .filter(|candidate| !self.policy.require_encryption || candidate.encrypted)
            .filter(|candidate| context.allow_relay || candidate.direct)
            .filter(|candidate| context.allow_cellular || !candidate.metered)
            .collect();
        viable.sort_by_key(|candidate| self.score(candidate, context));
        viable
    }

    #[must_use]
    pub fn select(
        &self,
        candidates: impl IntoIterator<Item = RouteCandidate>,
        context: NetworkContext,
    ) -> Option<RouteCandidate> {
        self.rank(candidates, context).into_iter().next()
    }

    fn score(&self, candidate: &RouteCandidate, context: NetworkContext) -> u64 {
        let base: u64 = match candidate.route {
            TransferRoute::LanQuic => 0,
            TransferRoute::PeerToPeerWifi => 100,
            TransferRoute::DirectIpv6Quic => 200,
            TransferRoute::InternetQuic => 300,
            TransferRoute::WebRtcData => 400,
            TransferRoute::RelayQuic => 1_000,
        };
        let relay_penalty = u64::from(self.policy.prefer_direct && !candidate.direct) * 600;
        let metered_penalty =
            u64::from(self.policy.avoid_metered && context.on_metered_network && candidate.metered)
                * 500;
        let action_penalty = u64::from(candidate.requires_user_action) * 150;
        let battery_penalty = u64::from(context.battery_saver && !candidate.direct) * 100;
        let latency = u64::from(candidate.estimated_rtt_ms.unwrap_or(250));
        let bandwidth_credit = u64::from(candidate.estimated_mbps.unwrap_or(0).min(200));
        (base + relay_penalty + metered_penalty + action_penalty + battery_penalty + latency)
            .saturating_sub(bandwidth_credit)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn candidate(route: TransferRoute, direct: bool, rtt: u32) -> RouteCandidate {
        RouteCandidate {
            route,
            reachable: true,
            direct,
            encrypted: true,
            estimated_rtt_ms: Some(rtt),
            estimated_mbps: Some(100),
            metered: false,
            requires_user_action: false,
        }
    }

    #[test]
    fn lan_wins_over_remote_routes() {
        let planner = RoutePlanner::default();
        let selected = planner
            .select(
                [
                    candidate(TransferRoute::RelayQuic, false, 10),
                    candidate(TransferRoute::WebRtcData, true, 30),
                    candidate(TransferRoute::LanQuic, true, 5),
                ],
                NetworkContext::default(),
            )
            .expect("route");
        assert_eq!(selected.route, TransferRoute::LanQuic);
    }

    #[test]
    fn relay_is_removed_when_user_disallows_it() {
        let planner = RoutePlanner::default();
        let context = NetworkContext {
            allow_relay: false,
            ..NetworkContext::default()
        };
        assert!(
            planner
                .select([candidate(TransferRoute::RelayQuic, false, 10)], context)
                .is_none()
        );
    }
}
