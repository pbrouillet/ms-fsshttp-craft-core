//! One serialized event stream per open document. All time inputs are monotonic milliseconds.

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Operation {
    Join,
    Refresh,
    Exit,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Presence {
    Alone,
    Coauthoring,
}

use std::sync::Arc;

pub const TIMEOUT_SECONDS: u32 = 3600;
const DURATION_MS: u64 = TIMEOUT_SECONDS as u64 * 1000;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Phase {
    Idle,
    Joining,
    Reconciling,
    Active,
    Refreshing,
    Suspended,
    Leaving,
    Closed,
}

/// Local evidence of a shared session. Never a storage write authorization.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SessionView {
    pub phase: Phase,
    pub participants: Option<Presence>,
    pub renew_at_ms: Option<u64>,
}

impl SessionView {
    pub fn can_submit(self) -> bool {
        self.phase == Phase::Active
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SessionError {
    InvalidTime,
    InvalidTransition,
}

/// Capture this handle in the transport callback. Clones refer to the same exchange.
#[derive(Clone, Debug)]
pub struct Request(Arc<Operation>);
impl Request {
    pub fn operation(&self) -> Operation {
        *self.0
    }
    fn matches(&self, other: &Option<Request>) -> bool {
        other.as_ref().is_some_and(|r| Arc::ptr_eq(&self.0, &r.0))
    }
}

/// Create one instance per document, account and schema. Serialize events at the application boundary.
#[derive(Debug)]
pub struct Session {
    phase: Phase,
    presence: Option<Presence>,
    last: u64,
    started: u64,
    sent: u64,
    continuous: bool,
    pending: Option<Request>,
    lease: Option<Request>,
}

impl Default for Session {
    fn default() -> Self {
        Self {
            phase: Phase::Idle,
            presence: None,
            last: 0,
            started: 0,
            sent: 0,
            continuous: false,
            pending: None,
            lease: None,
        }
    }
}

impl Session {
    pub(crate) fn is_pending(&self, request: &Request) -> bool {
        request.matches(&self.pending)
    }

    pub(crate) fn is_reconciling(&self, request: &Request) -> bool {
        self.phase == Phase::Reconciling && request.matches(&self.lease)
    }

    fn advance(&mut self, now_ms: u64) -> Result<(), SessionError> {
        if now_ms < self.last || now_ms > i64::MAX as u64 {
            return Err(SessionError::InvalidTime);
        }
        self.last = now_ms;
        if now_ms - self.started >= DURATION_MS {
            if self.phase == Phase::Refreshing {
                self.continuous = false;
            }
            if matches!(self.phase, Phase::Active | Phase::Reconciling) {
                self.suspend();
            }
        }
        Ok(())
    }

    pub fn inspect(&mut self, now_ms: u64) -> Result<SessionView, SessionError> {
        self.advance(now_ms)?;
        Ok(SessionView {
            phase: self.phase,
            participants: self.presence,
            renew_at_ms: matches!(self.phase, Phase::Active | Phase::Reconciling)
                .then_some(self.started + DURATION_MS / 2),
        })
    }

    pub fn begin(&mut self, operation: Operation, now_ms: u64) -> Result<Request, SessionError> {
        self.advance(now_ms)?;
        let next = match (operation, self.phase) {
            (Operation::Join, Phase::Idle | Phase::Suspended) => Phase::Joining,
            (Operation::Refresh, Phase::Active | Phase::Reconciling) => Phase::Refreshing,
            (Operation::Exit, Phase::Active | Phase::Reconciling | Phase::Suspended) => {
                Phase::Leaving
            }
            _ => return Err(SessionError::InvalidTransition),
        };
        if now_ms > i64::MAX as u64 - DURATION_MS {
            return Err(SessionError::InvalidTime);
        }
        self.continuous = self.phase == Phase::Active;
        self.phase = next;
        self.presence = None;
        self.sent = now_ms;
        let request = Request(Arc::new(operation));
        self.pending = Some(request.clone());
        Ok(request)
    }

    /// Accept only a validated SOAP reply. False means the callback is stale.
    pub fn complete(
        &mut self,
        request: &Request,
        participants: Option<Presence>,
        now_ms: u64,
    ) -> Result<bool, SessionError> {
        self.advance(now_ms)?;
        if !request.matches(&self.pending) {
            return Ok(false);
        }
        self.pending = None;
        if request.operation() == Operation::Exit && participants.is_none() {
            self.phase = Phase::Closed;
        } else if request.operation() == Operation::Exit
            || participants.is_none()
            || now_ms - self.sent >= DURATION_MS
        {
            self.suspend();
        } else {
            // A refresh crossing the previous deadline can be a new join.
            self.started = self.sent;
            self.lease = Some(request.clone());
            self.presence = participants;
            self.phase = if request.operation() == Operation::Refresh && self.continuous {
                Phase::Active
            } else {
                Phase::Reconciling
            };
        }
        Ok(true)
    }

    /// Transport, parsing or service failure. Never retry writes here.
    pub fn fail(&mut self, request: &Request, now_ms: u64) -> Result<bool, SessionError> {
        self.advance(now_ms)?;
        if !request.matches(&self.pending) {
            return Ok(false);
        }
        self.suspend();
        Ok(true)
    }

    /// Invalidate outstanding callbacks on sleep, connectivity loss or uncertain state.
    pub fn suspend(&mut self) {
        if matches!(self.phase, Phase::Idle | Phase::Closed) {
            return;
        }
        self.phase = Phase::Suspended;
        self.pending = None;
        self.presence = None;
        self.continuous = false;
    }

    /// Only call after validating the remote head against the local snapshot.
    pub fn confirm_head(&mut self, request: &Request, now_ms: u64) -> Result<bool, SessionError> {
        if !self.is_reconciling(request) {
            return Ok(false);
        }
        self.advance(now_ms)?;
        if self.phase != Phase::Reconciling {
            return Ok(false);
        }
        self.phase = Phase::Active;
        Ok(true)
    }
}
