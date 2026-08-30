//! Transport-independent routing and transfer lifecycle for Nearo clients.

mod receiver;
mod route;
mod session;

pub use receiver::{ReceiverError, TransferReceiver, sweep_abandoned_staging};
pub use route::{NetworkContext, RouteCandidate, RoutePlanner, RoutePolicy};
pub use session::{SessionError, SessionEvent, SessionMachine, SessionState};
