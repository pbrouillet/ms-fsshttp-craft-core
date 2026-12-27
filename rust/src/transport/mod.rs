//! Single-attempt HTTPS transport for the delegated Coauth profile.
//!
//! Run on a Tokio runtime. Keep identity UI and credentials in the trusted
//! host. Dropping a pending send suspends the lease, including on cancellation.

use crate::{
    client::{ClientError, Exchange},
    delegated::{
        AuthMode, Challenge, DelegatedClient, DelegatedError, HttpReply, Outcome, UserBinding,
    },
    session::{Operation, SessionError},
    soap::{Uuid, SOAP_ACTION},
};
use http::header::{HeaderName, HeaderValue, AUTHORIZATION, CONTENT_TYPE, COOKIE};
use reqwest::{Client, ClientBuilder, Response, Url};
use std::{fmt, future::Future, time::Duration};
use tokio::time::{timeout_at, Instant};

mod challenge;
mod mtom;
#[cfg(test)]
mod tests;

/// Supply a fresh credential for the approved web and independently report the
/// selected account. Return None if unavailable. Never prompt from these calls.
/// Verification hooks receive untrusted values. Validate against configured
/// authorities and policies, without following a supplied URL or replaying.
pub trait ApprovedAuthenticationProvider {
    fn current_binding(&self) -> Option<UserBinding>;

    fn acquire(
        &self,
        target: &UserBinding,
    ) -> impl Future<Output = Option<ApprovedCredential>> + Send;

    fn verify_claims(
        &self,
        _target: &UserBinding,
        _authorization_uri: &str,
        _claims: &str,
    ) -> bool {
        false
    }

    fn verify_forms(&self, _target: &UserBinding, _login_url: &str) -> bool {
        false
    }
}

/// A single-use header for one approved binding. Secrets are excluded from diagnostics.
pub struct ApprovedCredential {
    binding: UserBinding,
    name: HeaderName,
    value: HeaderValue,
}

impl ApprovedCredential {
    /// Pass just the delegated SharePoint access token, without the scheme.
    pub fn bearer(binding: UserBinding, token: &str) -> Result<Self, TransportError> {
        let data = token.trim_end_matches('=');
        if binding.mode() != AuthMode::DelegatedOAuth
            || token.len() > 8192
            || data.is_empty()
            || !data
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"-._~+/".contains(&c))
        {
            return Err(TransportError::InvalidCredential);
        }
        Self::new(binding, AUTHORIZATION, &format!("Bearer {token}"))
    }

    /// Pass only the Cookie header value from the host's isolated farm session.
    pub fn cookies(binding: UserBinding, cookies: &str) -> Result<Self, TransportError> {
        if binding.mode() != AuthMode::FederatedSession
            || cookies.len() > 8192
            || !cookies.split("; ").all(|pair| {
                pair.split_once('=').is_some_and(|(key, value)| {
                    !key.is_empty()
                        && key.bytes().all(is_token)
                        && !value.is_empty()
                        && value
                            .bytes()
                            .all(|c| c.is_ascii_graphic() && !b"\",;\\".contains(&c))
                })
            })
        {
            return Err(TransportError::InvalidCredential);
        }
        Self::new(binding, COOKIE, cookies)
    }

    fn new(binding: UserBinding, name: HeaderName, secret: &str) -> Result<Self, TransportError> {
        let mut value =
            HeaderValue::from_str(secret).map_err(|_| TransportError::InvalidCredential)?;
        value.set_sensitive(true);
        Ok(Self {
            binding,
            name,
            value,
        })
    }
}

fn is_token(c: u8) -> bool {
    c.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&c)
}

/// Sanitized local errors. HTTP statuses, including challenges, use Outcome.
#[derive(Debug, Eq, PartialEq)]
pub enum TransportError {
    Configuration,
    AuthenticationUnavailable,
    InvalidCredential,
    ContextChanged,
    Session(SessionError),
    Protocol,
    ResponseTooLarge,
    Network,
    Timeout,
}

impl fmt::Display for TransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Coauth transport: {self:?}")
    }
}
impl std::error::Error for TransportError {}

impl From<DelegatedError> for TransportError {
    fn from(error: DelegatedError) -> Self {
        match error {
            DelegatedError::ContextChanged => Self::ContextChanged,
            DelegatedError::Client(ClientError::Session(e)) => Self::Session(e),
            DelegatedError::Client(ClientError::Soap(_)) => Self::Protocol,
            _ => Self::Configuration,
        }
    }
}

impl From<reqwest::Error> for TransportError {
    fn from(error: reqwest::Error) -> Self {
        if error.is_timeout() {
            Self::Timeout
        } else {
            Self::Network
        }
    }
}

/// Keep the original exchange for confirm_head after reconciling.
pub struct TransportReply {
    pub exchange: Exchange,
    pub status: u16,
    pub outcome: Outcome,
}

/// A direct HTTPS client with native trust roots, no proxy and no cookie store.
/// Reuse the transport within one signed-in host context.
pub struct HttpTransport {
    http: Client,
    timeout: Duration,
}

fn builder() -> ClientBuilder {
    Client::builder()
        .use_rustls_tls()
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .no_proxy()
        .no_gzip()
        .no_brotli()
        .no_deflate()
        .no_zstd()
}

// An interrupted future never leaves a pending request or a usable lease.
// While the guard holds &mut DelegatedClient, no newer exchange can start.
struct Pending<'a> {
    client: &'a mut DelegatedClient,
    finished: bool,
}

impl Drop for Pending<'_> {
    fn drop(&mut self) {
        if !self.finished {
            self.client.suspend();
        }
    }
}

impl HttpTransport {
    /// One deadline covers silent acquisition, connection and the response body.
    pub fn new(timeout: Duration) -> Result<Self, TransportError> {
        if timeout.is_zero() || std::time::Instant::now().checked_add(timeout).is_none() {
            return Err(TransportError::Configuration);
        }
        builder()
            .build()
            .map(|http| Self { http, timeout })
            .map_err(|_| TransportError::Configuration)
    }

    /// Supply the same monotonic clock used for client inspection and confirmation.
    /// No implicit retry, redirect, credential store or authentication fallback.
    ///
    /// ```no_run
    /// # use craft_fsshttp::{delegated::DelegatedClient, session::Operation, soap::Uuid, transport::*};
    /// # async fn join(client: &mut DelegatedClient, provider: &impl ApprovedAuthenticationProvider,
    /// #   correlation: Uuid, now_ms: impl Fn() -> u64) -> Result<TransportReply, TransportError> {
    /// let http = HttpTransport::new(std::time::Duration::from_secs(30))?;
    /// let reply = http.send(client, provider, Operation::Join, correlation, now_ms).await?;
    /// // After acceptance, reconcile the head before confirming this exchange.
    /// # Ok(reply)
    /// # }
    /// ```
    pub async fn send(
        &self,
        client: &mut DelegatedClient,
        provider: &impl ApprovedAuthenticationProvider,
        operation: Operation,
        correlation_id: Uuid,
        now_ms: impl Fn() -> u64,
    ) -> Result<TransportReply, TransportError> {
        let deadline = Instant::now() + self.timeout;
        let binding = client.binding().clone();
        let endpoint = Url::parse(binding.endpoint()).map_err(|_| TransportError::Configuration)?;
        if endpoint.as_str() != binding.endpoint() {
            return Err(TransportError::Configuration);
        }
        if provider.current_binding().as_ref() != Some(&binding) {
            client.suspend();
            return Err(TransportError::ContextChanged);
        }

        // Authentication precedes the lease clock. Validate the credential's
        // source independently of the currently selected account after await.
        let mut pending = Pending {
            client,
            finished: false,
        };
        let credential = timeout_at(deadline, provider.acquire(&binding))
            .await
            .map_err(|_| TransportError::Timeout)?;
        let active = provider
            .current_binding()
            .filter(|b| b == &binding)
            .ok_or(TransportError::ContextChanged)?;
        let credential = credential.ok_or(TransportError::AuthenticationUnavailable)?;
        if credential.binding != binding {
            return Err(TransportError::ContextChanged);
        }
        if Instant::now() >= deadline {
            return Err(TransportError::Timeout);
        }
        let exchange = match pending
            .client
            .begin(operation, correlation_id, &active, now_ms())
        {
            Ok(exchange) => exchange,
            Err(error) => {
                // A local transition error must not cancel an earlier exchange.
                pending.finished = true;
                return Err(error.into());
            }
        };
        let received = timeout_at(
            deadline,
            self.post(endpoint, credential, exchange.xml(), correlation_id),
        )
        .await
        .unwrap_or(Err(TransportError::Timeout));
        let active = provider.current_binding();
        let (response, xml) = match received {
            Ok(reply) => reply,
            Err(error) => {
                let active = active.ok_or(TransportError::ContextChanged)?;
                pending.client.fail(&exchange, &active, now_ms())?;
                pending.finished = true;
                return Err(error);
            }
        };
        let status = response.status().as_u16();
        let Some(active) = active else {
            // Sign-out invalidates the lease. Drop suspends before returning.
            return Ok(TransportReply {
                exchange,
                status,
                outcome: Outcome::ContextChanged,
            });
        };
        let actual_endpoint = response.url().as_str();
        let challenge = if matches!(status, 401 | 403)
            && active == binding
            && actual_endpoint == binding.endpoint()
        {
            let signal = challenge::classify(provider, &active, status, response.headers());
            if provider.current_binding().as_ref() != Some(&active) {
                return Ok(TransportReply {
                    exchange,
                    status,
                    outcome: Outcome::ContextChanged,
                });
            }
            signal
        } else {
            Challenge::None
        };
        let reply = HttpReply {
            actual_endpoint,
            status,
            challenge,
            xml: &xml,
        };
        let outcome = pending
            .client
            .receive(&exchange, &active, reply, now_ms())?;
        pending.finished = true;
        Ok(TransportReply {
            exchange,
            status,
            outcome,
        })
    }

    async fn post(
        &self,
        endpoint: Url,
        credential: ApprovedCredential,
        xml: &str,
        correlation_id: Uuid,
    ) -> Result<(Response, String), TransportError> {
        let (media, body) = mtom::encode(xml, correlation_id);
        let mut response = self
            .http
            .post(endpoint)
            .header(credential.name, credential.value)
            .header("SOAPAction", format!("\"{SOAP_ACTION}\""))
            .header("MIME-Version", "1.0")
            .header(CONTENT_TYPE, media)
            .body(body)
            .send()
            .await?;
        // Never consult an error page, redirect body or challenge payload as SOAP.
        let xml = if response.status() == 200
            && response.url().as_str() == credential.binding.endpoint()
        {
            read_soap(&mut response).await?
        } else {
            String::new()
        };
        Ok((response, xml))
    }
}

async fn read_soap(response: &mut Response) -> Result<String, TransportError> {
    let media = mtom::media(response.headers())?;
    let limit = mtom::limit(&media)?;
    if response
        .content_length()
        .is_some_and(|len| len > limit as u64)
    {
        return Err(TransportError::ResponseTooLarge);
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        if chunk.len() > limit - body.len() {
            return Err(TransportError::ResponseTooLarge);
        }
        body.extend_from_slice(&chunk);
    }
    mtom::decode(&media, &body).map(str::to_owned)
}
