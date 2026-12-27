use super::*;
use crate::session::Phase;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::runtime::Builder;

mod app_auth;

const CASES: &str = include_str!("../../../fixtures/transport.tsv");
const CLAIMS: &str = "eyJhY2Nlc3NfdG9rZW4iOnsieG1zX2NjIjp7InZhbHVlcyI6WyJjcDEiXX19fQ==";

struct Mock {
    binding: UserBinding,
    reads: AtomicUsize,
    switch_at: usize,
    refused: bool,
    blocked: bool,
    wrong_credential: bool,
}

impl Mock {
    fn new(site: &str, mode: AuthMode) -> Self {
        Self {
            binding: UserBinding::new("tenant", "user", site, mode).unwrap(),
            reads: AtomicUsize::new(0),
            switch_at: usize::MAX,
            refused: false,
            blocked: false,
            wrong_credential: false,
        }
    }

    fn switched(&self) -> UserBinding {
        UserBinding::new(
            "tenant",
            "other",
            self.binding.origin(),
            self.binding.mode(),
        )
        .unwrap()
    }

    fn client(&self, site: &str) -> DelegatedClient {
        DelegatedClient::new(
            self.binding.clone(),
            &format!("{site}/Shared%20Documents/plan.docx"),
            Uuid::from_u128(1),
            Uuid::from_u128(2),
        )
        .unwrap()
    }
}

impl ApprovedAuthenticationProvider for Mock {
    fn current_binding(&self) -> Option<UserBinding> {
        let read = self.reads.fetch_add(1, Ordering::SeqCst) + 1;
        Some(if read >= self.switch_at {
            self.switched()
        } else {
            self.binding.clone()
        })
    }

    async fn acquire(&self, target: &UserBinding) -> Option<ApprovedCredential> {
        assert!(target == &self.binding);
        if self.blocked {
            return std::future::pending().await;
        }
        if self.refused {
            return None;
        }
        let source = if self.wrong_credential {
            self.switched()
        } else {
            self.binding.clone()
        };
        match source.mode() {
            AuthMode::DelegatedOAuth => ApprovedCredential::bearer(source, "mock-token").ok(),
            AuthMode::FederatedSession => {
                ApprovedCredential::cookies(source, "FedAuth=mock-session").ok()
            }
        }
    }

    fn verify_claims(&self, target: &UserBinding, uri: &str, claims: &str) -> bool {
        target == &self.binding
            && uri == "https://login.invalid/tenant/authorize"
            && claims == CLAIMS
    }

    fn verify_forms(&self, target: &UserBinding, login: &str) -> bool {
        target == &self.binding && login == "https://farm.invalid/sign-in"
    }
}

#[test]
fn credential_profile_rejects_mixed_modes_injection_and_unprintable_values() {
    let oauth = Mock::new("https://example.invalid", AuthMode::DelegatedOAuth).binding;
    let farm = Mock::new("https://example.invalid", AuthMode::FederatedSession).binding;
    assert!(ApprovedCredential::bearer(farm.clone(), "token").is_err());
    assert!(ApprovedCredential::cookies(oauth.clone(), "FedAuth=test").is_err());
    for bad in [
        "",
        "Bearer token",
        "ta\tb",
        "abc\r\nOther: injected",
        "=",
        "a=b",
        &"x".repeat(8193),
    ] {
        assert!(ApprovedCredential::bearer(oauth.clone(), bad).is_err());
    }
    for bad in [
        "",
        "FedAuth",
        "FedAuth=a\r\nOther: injected",
        "a=; b=c",
        "a=foo; Secure",
    ] {
        assert!(ApprovedCredential::cookies(farm.clone(), bad).is_err());
    }
    let cookie = ApprovedCredential::cookies(farm, "FedAuth=test; rtFa=another==").unwrap();
    assert!(cookie.value.is_sensitive());
    assert!(ApprovedCredential::bearer(oauth, "abc==")
        .unwrap()
        .value
        .is_sensitive());
}

#[test]
fn acquisition_failure_and_context_drift_precede_lease_clock() {
    const SITE: &str = "https://example.invalid";
    let runtime = Builder::new_current_thread().enable_all().build().unwrap();
    let transport = HttpTransport::new(Duration::from_millis(100)).unwrap();
    for index in 0..5 {
        let mut provider = Mock::new(SITE, AuthMode::DelegatedOAuth);
        match index {
            0 => provider.refused = true,
            1 | 2 => provider.switch_at = index,
            3 => provider.wrong_credential = true,
            _ => provider.blocked = true,
        }
        let mut client = provider.client(SITE);
        let join = client
            .begin(Operation::Join, Uuid::from_u128(3), &provider.binding, 1)
            .unwrap();
        let reply = HttpReply {
            actual_endpoint: provider.binding.endpoint(),
            status: 200,
            challenge: Challenge::None,
            xml: include_str!("../../../fixtures/soap/join.xml"),
        };
        client.receive(&join, &provider.binding, reply, 2).unwrap();
        assert!(client.confirm_head(&join, &provider.binding, 3).unwrap());
        let error = runtime
            .block_on(transport.send(
                &mut client,
                &provider,
                Operation::Refresh,
                Uuid::from_u128(4),
                || panic!("lease clock started before approval"),
            ))
            .err();
        assert_eq!(
            error,
            Some(match index {
                0 => TransportError::AuthenticationUnavailable,
                4 => TransportError::Timeout,
                _ => TransportError::ContextChanged,
            })
        );
        assert_eq!(
            client.inspect(&provider.binding, 4).unwrap().phase,
            Phase::Suspended
        );
    }
}

#[test]
fn mtom_roundtrip_and_strict_media() {
    let (ty, body) = mtom::encode("<root/>", Uuid::from_u128(1));
    let mut headers = http::HeaderMap::new();
    headers.insert(CONTENT_TYPE, ty.parse().unwrap());
    let media = mtom::media(&headers).unwrap();
    assert_eq!(mtom::decode(&media, body.as_bytes()).unwrap(), "<root/>");
    for malformed in [
        body.replace("8bit", "quoted-printable"),
        body.replace("Content-ID:", "Content-ID: <another>\r\nContent-ID:"),
        body.replace("\r\n", "\n"),
        format!("{body}junk"),
    ] {
        assert!(mtom::decode(&media, malformed.as_bytes()).is_err());
    }
    headers.insert("content-encoding", "gzip".parse().unwrap());
    assert!(mtom::media(&headers).is_err());
    headers.remove("content-encoding");
    headers.append(CONTENT_TYPE, "text/xml".parse().unwrap());
    assert!(mtom::media(&headers).is_err());
}

fn loopback_client() -> Option<(String, Client)> {
    let origin = std::env::var("CRAFT_MOCK_ORIGIN").ok()?;
    let url = Url::parse(&origin).unwrap();
    assert_eq!(url.scheme(), "https");
    assert_eq!(url.host_str(), Some("localhost"));
    assert_eq!(origin, url.origin().ascii_serialization());
    let pem = std::fs::read(std::env::var_os("CRAFT_MOCK_CA").unwrap()).unwrap();
    let http = builder()
        .tls_built_in_root_certs(false)
        .add_root_certificate(reqwest::Certificate::from_pem(&pem).unwrap())
        .build()
        .unwrap();
    Some((origin, http))
}

#[test]
fn shared_https() {
    let Some((origin, http)) = loopback_client() else {
        return;
    };
    let transport = HttpTransport {
        http,
        timeout: Duration::from_secs(10),
    };
    let runtime = Builder::new_current_thread().enable_all().build().unwrap();
    // The production transport must reject the disposable CA before sending HTTP.
    let untrusted = HttpTransport::new(Duration::from_secs(5)).unwrap();
    runtime.block_on(run_case(
        &untrusted,
        &format!("{origin}/sites/untrusted-ca"),
        AuthMode::DelegatedOAuth,
        "NetworkError",
    ));
    for row in CASES.lines().skip(1) {
        let fields: Vec<_> = row.split('\t').collect();
        let mode = match fields[1] {
            "DelegatedOAuth" => AuthMode::DelegatedOAuth,
            "FederatedSession" => AuthMode::FederatedSession,
            _ => panic!("unknown mode"),
        };
        let site = format!("{origin}/sites/{}", fields[0]);
        runtime.block_on(run_case(&transport, &site, mode, fields[2]));
    }
}

async fn run_case(transport: &HttpTransport, site: &str, mode: AuthMode, expected: &str) {
    let mut provider = Mock::new(site, mode);
    if expected == "ContextChanged" {
        // Change accounts either on receipt or after the host verifies the challenge.
        provider.switch_at = if site.ends_with("/claims-change") {
            4
        } else {
            3
        };
    }
    let mut client = provider.client(site);
    let binding = &provider.binding;
    let join = transport.send(
        &mut client,
        &provider,
        Operation::Join,
        Uuid::from_u128(3),
        || 1,
    );
    if expected == "Canceled" {
        assert!(tokio::time::timeout(Duration::from_millis(750), join)
            .await
            .is_err());
    } else {
        match join.await {
            Err(TransportError::Protocol | TransportError::ResponseTooLarge) => {
                assert_eq!(expected, "ProtocolError", "{site}")
            }
            Err(TransportError::Network) => assert_eq!(expected, "NetworkError", "{site}"),
            Err(other) => panic!("{site}: {other}"),
            Ok(reply) if matches!(reply.outcome, Outcome::Accepted(_)) => {
                assert_eq!(reply.status, 200);
                assert_eq!(
                    client.inspect(binding, 2).unwrap().phase,
                    Phase::Reconciling
                );
                if expected == "Lifecycle" {
                    assert!(client.confirm_head(&reply.exchange, binding, 3).unwrap());
                    for (operation, phase, id) in [
                        (Operation::Refresh, Phase::Active, 4),
                        (Operation::Exit, Phase::Closed, 5),
                    ] {
                        let next = transport
                            .send(&mut client, &provider, operation, Uuid::from_u128(id), || 4)
                            .await
                            .unwrap();
                        assert!(matches!(next.outcome, Outcome::Accepted(_)));
                        assert_eq!(client.inspect(binding, 4).unwrap().phase, phase);
                    }
                } else {
                    assert_eq!(expected, "Accepted", "{site}");
                }
                return;
            }
            Ok(reply) => assert_eq!(format!("{:?}", reply.outcome), expected, "{site}"),
        }
    }
    assert_eq!(
        client.inspect(binding, 5).unwrap().phase,
        Phase::Suspended,
        "{site}"
    );
}
