//! Document-bound facade for a desktop event loop. Supply monotonic milliseconds.
//! The caller owns the transport, request deadlines and reconciliation.

use crate::session::{Operation, Request, Session, SessionError, SessionView};
use crate::soap::{self, CoauthResponse, SoapError, Uuid};
use std::fmt;

#[derive(Debug)]
pub enum ClientError {
    Soap(SoapError),
    Session(SessionError),
}
impl From<SessionError> for ClientError {
    fn from(e: SessionError) -> Self {
        Self::Session(e)
    }
}
impl From<SoapError> for ClientError {
    fn from(e: SoapError) -> Self {
        Self::Soap(e)
    }
}
impl fmt::Display for ClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for ClientError {}

pub struct Exchange {
    handle: Request,
    xml: String,
}

impl Exchange {
    pub fn operation(&self) -> Operation {
        self.handle.operation()
    }
    pub fn xml(&self) -> &str {
        &self.xml
    }
}

pub struct DocumentClient {
    document_url: String,
    client_id: Uuid,
    schema_lock_id: Uuid,
    session: Session,
}

impl DocumentClient {
    pub fn new(document_url: impl Into<String>, client_id: Uuid, schema_lock_id: Uuid) -> Self {
        Self {
            document_url: document_url.into(),
            client_id,
            schema_lock_id,
            session: Session::default(),
        }
    }

    /// Send this XML via the host transport. Retain the exchange for its callback.
    pub fn begin(
        &mut self,
        operation: Operation,
        correlation_id: Uuid,
        now_ms: u64,
    ) -> Result<Exchange, ClientError> {
        let xml = soap::build_request(
            operation,
            &self.document_url,
            self.client_id,
            self.schema_lock_id,
            correlation_id,
        )?;
        Ok(Exchange {
            handle: self.session.begin(operation, now_ms)?,
            xml,
        })
    }

    /// None denotes a stale exchange. Invalid responses suspend the session before returning an error.
    pub fn receive(
        &mut self,
        exchange: &Exchange,
        xml: &str,
        now_ms: u64,
    ) -> Result<Option<CoauthResponse>, ClientError> {
        if !self.session.is_pending(&exchange.handle) {
            return Ok(None);
        }
        let reply = match soap::parse_response(exchange.operation(), xml) {
            Ok(reply) => reply,
            Err(error) => {
                self.fail(exchange, now_ms)?;
                return Err(error.into());
            }
        };
        self.session
            .complete(&exchange.handle, reply.presence, now_ms)?;
        Ok(Some(reply))
    }

    pub(crate) fn is_pending(&self, exchange: &Exchange) -> bool {
        self.session.is_pending(&exchange.handle)
    }

    pub(crate) fn is_reconciling(&self, exchange: &Exchange) -> bool {
        self.session.is_reconciling(&exchange.handle)
    }

    pub fn fail(&mut self, exchange: &Exchange, now_ms: u64) -> Result<bool, ClientError> {
        if !self.is_pending(exchange) {
            return Ok(false);
        }
        Ok(self.session.fail(&exchange.handle, now_ms)?)
    }
    pub fn suspend(&mut self) {
        self.session.suspend();
    }
    pub fn inspect(&mut self, now_ms: u64) -> Result<SessionView, ClientError> {
        Ok(self.session.inspect(now_ms)?)
    }
    /// Only after external verification of the remote head for this exchange.
    pub fn confirm_head(&mut self, exchange: &Exchange, now_ms: u64) -> Result<bool, ClientError> {
        Ok(self.session.confirm_head(&exchange.handle, now_ms)?)
    }
}
