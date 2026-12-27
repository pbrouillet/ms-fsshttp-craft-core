//! Authentication boundary for the desktop host. The host owns the verified
//! account, approved credentials and trusted site. Use the transport feature
//! for HTTPS dispatch or enforce the same checks in the host HTTP stack.
//! Disable redirects before dispatch. Checking the final URL cannot undo a leak.

use crate::{
    client::{ClientError, DocumentClient, Exchange},
    session::{Operation, Phase, SessionView},
    soap::{CoauthResponse, Uuid},
};
use std::fmt;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AuthMode {
    DelegatedOAuth,
    FederatedSession,
}

/// A signal classified by the host. Never pass a token, claims payload or login URL.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Challenge {
    None,
    Claims,
    Forms,
}

/// HTTP response metadata and the decoded SOAP root, bound to one exchange.
pub struct HttpReply<'a> {
    pub actual_endpoint: &'a str,
    pub status: u16,
    pub challenge: Challenge,
    pub xml: &'a str,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Outcome {
    Accepted(CoauthResponse),
    Ignored,
    ContextChanged,
    RedirectRejected,
    ClaimsRequired,
    SignInRequired,
    FormsRequired,
    Forbidden,
    HttpFailure,
    Expired,
}

pub enum DelegatedError {
    InvalidIdentity,
    InvalidSite,
    InvalidDocument,
    ContextChanged,
    Client(ClientError),
}

impl From<ClientError> for DelegatedError {
    fn from(error: ClientError) -> Self {
        Self::Client(error)
    }
}

// Server-supplied fault details may include user data.
impl fmt::Debug for DelegatedError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidIdentity => "InvalidIdentity",
            Self::InvalidSite => "InvalidSite",
            Self::InvalidDocument => "InvalidDocument",
            Self::ContextChanged => "ContextChanged",
            Self::Client(ClientError::Soap(_)) => "SoapError",
            Self::Client(ClientError::Session(_)) => "SessionError",
        })
    }
}
impl fmt::Display for DelegatedError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self, f)
    }
}
impl std::error::Error for DelegatedError {}

/// Host-verified opaque identity IDs. Use one immutable binding per signed-in
/// account and SharePoint web. The site must come from trusted configuration.
#[derive(Clone, Eq, PartialEq)]
pub struct UserBinding {
    tenant: String,
    account: String,
    origin: String,
    endpoint: String,
    mode: AuthMode,
}

impl UserBinding {
    pub fn new(
        tenant: &str,
        account: &str,
        site: &str,
        mode: AuthMode,
    ) -> Result<Self, DelegatedError> {
        if [tenant, account]
            .iter()
            .any(|id| id.trim().is_empty() || id.chars().any(char::is_control))
        {
            return Err(DelegatedError::InvalidIdentity);
        }
        let (origin, path) = parse_https(site).ok_or(DelegatedError::InvalidSite)?;
        let web = path.strip_suffix('/').unwrap_or(path);
        let endpoint = format!("{origin}{web}/_vti_bin/cellstorage.svc");
        Ok(Self {
            tenant: tenant.to_owned(),
            account: account.to_owned(),
            origin,
            endpoint,
            mode,
        })
    }
    pub fn account(&self) -> &str {
        &self.account
    }
    pub fn tenant(&self) -> &str {
        &self.tenant
    }
    pub fn origin(&self) -> &str {
        &self.origin
    }
    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }
    pub fn mode(&self) -> AuthMode {
        self.mode
    }
}

// Reject ambiguous input before any URI implementation can normalize it.
// Only the canonical ASCII DNS + optional port profile is supported here.
fn parse_https(value: &str) -> Option<(String, &str)> {
    if value.len() > 8192 || !value.is_ascii() {
        return None;
    }
    let rest = value.strip_prefix("https://")?;
    let (authority, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
    let host = match authority.split_once(':') {
        None => authority,
        Some((host, port)) => {
            if port.starts_with('0')
                || !port.bytes().all(|b| b.is_ascii_digit())
                || port.parse::<u16>().ok()? == 443
            {
                return None;
            }
            host
        }
    };
    if host.len() > 253
        || host.split('.').all(|label| {
            label.bytes().all(|c| c.is_ascii_digit())
                || label
                    .strip_prefix("0x")
                    .is_some_and(|s| s.bytes().all(|c| c.is_ascii_hexdigit()))
        })
        || host.split('.').any(|label| {
            label.is_empty()
                || label.len() > 63
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .bytes()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
        })
    {
        return None;
    }
    if path.contains("//") || path.split('/').any(|s| matches!(s, "." | "..")) {
        return None;
    }
    let mut i = 0;
    while i < path.len() {
        let c = path.as_bytes()[i];
        if c == b'%' {
            let digits = path.get(i + 1..i + 3)?;
            if !digits.bytes().all(|d| d.is_ascii_hexdigit()) {
                return None;
            }
            let decoded = u8::from_str_radix(digits, 16).ok()?;
            if decoded.is_ascii_control()
                || matches!(decoded, b'.' | b'/' | b'\\' | b'%' | b'?' | b'#')
            {
                return None;
            }
            i += 3;
        } else if c.is_ascii_alphanumeric() || b"/-._~".contains(&c) {
            i += 1;
        } else {
            return None;
        }
    }
    Some((format!("https://{authority}"), path))
}

/// Credential-free coordinator for one open document. Keep authentication UI
/// outside the exchange. Rejoin explicitly after sign-in and reconcile the head.
pub struct DelegatedClient {
    binding: UserBinding,
    client: DocumentClient,
}

impl DelegatedClient {
    pub fn new(
        binding: UserBinding,
        document_url: &str,
        client_id: Uuid,
        schema_lock_id: Uuid,
    ) -> Result<Self, DelegatedError> {
        let (origin, path) = parse_https(document_url).ok_or(DelegatedError::InvalidDocument)?;
        if origin != binding.origin || path.is_empty() || path.ends_with('/') {
            return Err(DelegatedError::InvalidDocument);
        }
        Ok(Self {
            binding,
            client: DocumentClient::new(format!("{origin}{path}"), client_id, schema_lock_id),
        })
    }

    pub fn binding(&self) -> &UserBinding {
        &self.binding
    }

    fn verify(&mut self, active: &UserBinding) -> Result<(), DelegatedError> {
        if active != &self.binding {
            self.suspend();
            return Err(DelegatedError::ContextChanged);
        }
        Ok(())
    }

    /// The host must authenticate first. Send only to active.endpoint().
    pub fn begin(
        &mut self,
        operation: Operation,
        correlation_id: Uuid,
        active: &UserBinding,
        now_ms: u64,
    ) -> Result<Exchange, DelegatedError> {
        self.verify(active)?;
        Ok(self.client.begin(operation, correlation_id, now_ms)?)
    }

    /// No implicit retry, redirect or prompt. Never use a stale callback to
    /// update the clock, invalidate a new session or drive a new login.
    pub fn receive(
        &mut self,
        exchange: &Exchange,
        active: &UserBinding,
        reply: HttpReply<'_>,
        now_ms: u64,
    ) -> Result<Outcome, DelegatedError> {
        if !self.client.is_pending(exchange) {
            return Ok(Outcome::Ignored);
        }
        if active != &self.binding || reply.actual_endpoint != self.binding.endpoint {
            self.suspend();
            return Ok(Outcome::ContextChanged);
        }
        let outcome = match (reply.status, self.binding.mode, reply.challenge) {
            (200, _, Challenge::None) => {
                let response = match self.client.receive(exchange, reply.xml, now_ms) {
                    Ok(Some(response)) => response,
                    Ok(None) => return Ok(Outcome::Ignored),
                    Err(error) => {
                        self.suspend();
                        return Err(error.into());
                    }
                };
                return Ok(if self.client.inspect(now_ms)?.phase == Phase::Suspended {
                    Outcome::Expired
                } else {
                    Outcome::Accepted(response)
                });
            }
            (300..=399, _, _) => Outcome::RedirectRejected,
            (401, AuthMode::DelegatedOAuth, Challenge::Claims) => Outcome::ClaimsRequired,
            (401, _, _) => Outcome::SignInRequired,
            (403, AuthMode::FederatedSession, Challenge::Forms) => Outcome::FormsRequired,
            (403, _, _) => Outcome::Forbidden,
            _ => Outcome::HttpFailure,
        };
        self.fail(exchange, active, now_ms)?;
        Ok(outcome)
    }

    pub fn fail(
        &mut self,
        exchange: &Exchange,
        active: &UserBinding,
        now_ms: u64,
    ) -> Result<bool, DelegatedError> {
        if !self.client.is_pending(exchange) {
            return Ok(false);
        }
        self.verify(active)?;
        let result = self.client.fail(exchange, now_ms);
        if result.is_err() {
            self.suspend();
        }
        Ok(result?)
    }

    pub fn suspend(&mut self) {
        self.client.suspend();
    }

    pub fn inspect(
        &mut self,
        active: &UserBinding,
        now_ms: u64,
    ) -> Result<SessionView, DelegatedError> {
        self.verify(active)?;
        Ok(self.client.inspect(now_ms)?)
    }

    pub fn confirm_head(
        &mut self,
        exchange: &Exchange,
        active: &UserBinding,
        now_ms: u64,
    ) -> Result<bool, DelegatedError> {
        if !self.client.is_reconciling(exchange) {
            return Ok(false);
        }
        if active != &self.binding {
            self.suspend();
            return Ok(false);
        }
        Ok(self.client.confirm_head(exchange, now_ms)?)
    }
}
