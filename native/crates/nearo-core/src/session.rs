use nearo_protocol::TransferRoute;
use thiserror::Error;
use uuid::Uuid;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionState {
    Idle,
    Discovering,
    Pairing,
    Negotiating,
    AwaitingAcceptance,
    Transferring {
        route: TransferRoute,
        bytes_confirmed: u64,
    },
    Verifying,
    Completed,
    Failed(String),
    Cancelled,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionEvent {
    StartDiscovery,
    PeerSelected,
    IdentityConfirmed,
    OfferSent,
    Accepted { route: TransferRoute },
    Progress { bytes_confirmed: u64 },
    PayloadComplete,
    VerificationPassed,
    VerificationFailed { reason: String },
    RouteMigrated { route: TransferRoute },
    Cancel,
}

#[derive(Debug)]
pub struct SessionMachine {
    id: Uuid,
    state: SessionState,
}

impl SessionMachine {
    #[must_use]
    pub fn new() -> Self {
        Self {
            id: Uuid::now_v7(),
            state: SessionState::Idle,
        }
    }

    #[must_use]
    pub fn id(&self) -> Uuid {
        self.id
    }

    #[must_use]
    pub fn state(&self) -> &SessionState {
        &self.state
    }

    pub fn apply(&mut self, event: SessionEvent) -> Result<&SessionState, SessionError> {
        let current = self.state.clone();
        self.state = match (&current, event) {
            (SessionState::Idle, SessionEvent::StartDiscovery) => SessionState::Discovering,
            (SessionState::Discovering, SessionEvent::PeerSelected) => SessionState::Pairing,
            (SessionState::Pairing, SessionEvent::IdentityConfirmed) => SessionState::Negotiating,
            (SessionState::Negotiating, SessionEvent::OfferSent) => {
                SessionState::AwaitingAcceptance
            }
            (SessionState::AwaitingAcceptance, SessionEvent::Accepted { route }) => {
                SessionState::Transferring {
                    route,
                    bytes_confirmed: 0,
                }
            }
            (
                SessionState::Transferring { route, .. },
                SessionEvent::Progress { bytes_confirmed },
            ) => SessionState::Transferring {
                route: *route,
                bytes_confirmed,
            },
            (
                SessionState::Transferring {
                    bytes_confirmed, ..
                },
                SessionEvent::RouteMigrated { route },
            ) => SessionState::Transferring {
                route,
                bytes_confirmed: *bytes_confirmed,
            },
            (SessionState::Transferring { .. }, SessionEvent::PayloadComplete) => {
                SessionState::Verifying
            }
            (SessionState::Verifying, SessionEvent::VerificationPassed) => SessionState::Completed,
            (SessionState::Verifying, SessionEvent::VerificationFailed { reason }) => {
                SessionState::Failed(reason)
            }
            (
                SessionState::Completed | SessionState::Failed(_) | SessionState::Cancelled,
                event,
            ) => return Err(SessionError::TerminalState { current, event }),
            (_, SessionEvent::Cancel) => SessionState::Cancelled,
            (_, event) => return Err(SessionError::InvalidTransition { current, event }),
        };
        Ok(&self.state)
    }
}

impl Default for SessionMachine {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Error)]
pub enum SessionError {
    #[error("invalid transfer state transition from {current:?} using {event:?}")]
    InvalidTransition {
        current: SessionState,
        event: SessionEvent,
    },
    #[error("transfer is already terminal at {current:?}; rejected {event:?}")]
    TerminalState {
        current: SessionState,
        event: SessionEvent,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transfer_reaches_verified_completion() {
        let mut machine = SessionMachine::new();
        for event in [
            SessionEvent::StartDiscovery,
            SessionEvent::PeerSelected,
            SessionEvent::IdentityConfirmed,
            SessionEvent::OfferSent,
            SessionEvent::Accepted {
                route: TransferRoute::LanQuic,
            },
            SessionEvent::PayloadComplete,
            SessionEvent::VerificationPassed,
        ] {
            machine.apply(event).expect("valid transition");
        }
        assert_eq!(machine.state(), &SessionState::Completed);
    }

    #[test]
    fn cannot_complete_before_verification() {
        let mut machine = SessionMachine::new();
        assert!(machine.apply(SessionEvent::VerificationPassed).is_err());
    }
}
