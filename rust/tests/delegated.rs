use craft_fsshttp::{
    client::{DocumentClient, Exchange},
    delegated::{
        AuthMode, Challenge, DelegatedClient, DelegatedError, HttpReply, Outcome, UserBinding,
    },
    session::{Operation, Phase, Presence},
    soap::Uuid,
};

const SITE: &str = "https://tenant.example/sites/team%201";
const FILE: &str = "https://tenant.example/Documents/Test%20File.docx";
const JOIN: &str = include_str!("../../fixtures/soap/join.xml");

fn id(n: u128) -> Uuid {
    Uuid::from_u128(n)
}
fn user(mode: AuthMode) -> UserBinding {
    UserBinding::new("tenant", "reader", SITE, mode).unwrap()
}
fn begin(active: &UserBinding) -> (DelegatedClient, Exchange) {
    let mut client = DelegatedClient::new(active.clone(), FILE, id(1), id(2)).unwrap();
    let exchange = client.begin(Operation::Join, id(3), active, 10).unwrap();
    (client, exchange)
}
fn success(active: &UserBinding) -> HttpReply<'_> {
    HttpReply {
        actual_endpoint: active.endpoint(),
        status: 200,
        challenge: Challenge::None,
        xml: JOIN,
    }
}

#[test]
fn shared_http_outcomes() {
    let rows = include_str!("../../fixtures/authorization.tsv");
    let mut count = 0;
    for line in rows.lines().skip(1) {
        let f: Vec<_> = line.split('\t').collect();
        let mode = match f[1] {
            "DelegatedOAuth" => AuthMode::DelegatedOAuth,
            "FederatedSession" => AuthMode::FederatedSession,
            other => panic!("Unknown mode {other}"),
        };
        let challenge = match f[2] {
            "None" => Challenge::None,
            "Forms" => Challenge::Forms,
            "Claims" => Challenge::Claims,
            other => panic!("Unknown challenge {other}"),
        };
        let active = user(mode);
        let (mut client, exchange) = begin(&active);
        // Even a valid payload cannot turn an HTTP failure into success.
        let reply = HttpReply {
            status: f[0].parse().unwrap(),
            challenge,
            ..success(&active)
        };
        let outcome = client.receive(&exchange, &active, reply, 11).unwrap();
        assert_eq!(format!("{outcome:?}"), f[3], "{line}");
        assert_eq!(client.inspect(&active, 12).unwrap().phase, Phase::Suspended);
        assert_eq!(
            client
                .receive(&exchange, &active, success(&active), 13)
                .unwrap(),
            Outcome::Ignored
        );
        count += 1;
    }
    assert!(count >= 19);
}

#[test]
fn trusted_web_and_file_urls() {
    let active = user(AuthMode::DelegatedOAuth);
    assert_eq!(active.origin(), "https://tenant.example");
    assert_eq!(
        active.endpoint(),
        "https://tenant.example/sites/team%201/_vti_bin/cellstorage.svc"
    );
    assert!(
        active == UserBinding::new("tenant", "reader", &format!("{SITE}/"), active.mode()).unwrap()
    );
    assert_eq!(
        UserBinding::new("t", "a", "https://farm:8443/", active.mode())
            .unwrap()
            .endpoint(),
        "https://farm:8443/_vti_bin/cellstorage.svc"
    );
    for id in ["", "  ", "a\rb"] {
        assert!(UserBinding::new(id, "a", SITE, active.mode()).is_err());
        assert!(UserBinding::new("t", id, SITE, active.mode()).is_err());
    }
    for bad in [
        "http://tenant.example",
        "https://a@tenant.example",
        "https://tenant.example:443",
        "https://tenant.example:0",
        "https://tenant.example:99999",
        "https://tenant.example.",
        "https://Tenant.example",
        "https://127.0.0.1",
        "https://0x7f.1",
        "https://a..b",
        "https://tenant.example\\foo",
        "https://tenant.example/?q=a",
        "https://tenant.example/a#b",
    ] {
        assert!(
            UserBinding::new("t", "a", bad, active.mode()).is_err(),
            "{bad}"
        );
    }
    for bad in [
        "./a", "../b", "a//b", "%2e%2E/a", "x%2fy", "x%5cy", "x%00", "x%7f", "x%3F", "x%23",
        "x%252F", "x%", "x%1", "x%g0", "x?y", "x#y", "a b", "a\tb",
    ] {
        let url = format!("{SITE}/{bad}");
        assert!(
            UserBinding::new("t", "a", &url, active.mode()).is_err(),
            "{url}"
        );
        assert!(
            DelegatedClient::new(active.clone(), &url, id(1), id(2)).is_err(),
            "{url}"
        );
    }
    for file in [
        "https://tenant.example.invalid/doc",
        "https://tenant.example:8080/doc",
        "https://tenant.example@else.example/doc",
        "https://tenant.example/",
    ] {
        assert!(
            DelegatedClient::new(active.clone(), file, id(1), id(2)).is_err(),
            "{file}"
        );
    }
}

#[test]
fn successful_join_and_stale_challenge() {
    let active = user(AuthMode::DelegatedOAuth);
    let (mut client, exchange) = begin(&active);
    let result = client
        .receive(&exchange, &active, success(&active), 11)
        .unwrap();
    assert!(matches!(result,Outcome::Accepted(reply) if reply.presence==Some(Presence::Alone)));
    assert!(client.confirm_head(&exchange, &active, 12).unwrap());
    let other = user(AuthMode::FederatedSession);
    let stale = HttpReply {
        status: 401,
        challenge: Challenge::Claims,
        ..success(&other)
    };
    assert_eq!(
        client.receive(&exchange, &other, stale, u64::MAX).unwrap(),
        Outcome::Ignored
    );
    assert!(!client.fail(&exchange, &other, 0).unwrap());
    assert!(client.inspect(&active, 13).unwrap().can_submit());
    assert!(matches!(
        client.begin(Operation::Refresh, id(4), &other, 14),
        Err(DelegatedError::ContextChanged)
    ));
    assert_eq!(client.inspect(&active, 15).unwrap().phase, Phase::Suspended);
}

#[test]
fn reject_identity_or_endpoint_drift() {
    let active = user(AuthMode::DelegatedOAuth);
    for other in [
        UserBinding::new("Tenant", "reader", SITE, active.mode()).unwrap(),
        UserBinding::new("tenant", "Reader", SITE, active.mode()).unwrap(),
        UserBinding::new("tenant", "reader", "https://tenant.example/", active.mode()).unwrap(),
        user(AuthMode::FederatedSession),
    ] {
        let (mut client, exchange) = begin(&active);
        assert_eq!(
            client
                .receive(&exchange, &other, success(&active), 11)
                .unwrap(),
            Outcome::ContextChanged
        );
        assert_eq!(client.inspect(&active, 12).unwrap().phase, Phase::Suspended);
    }
    let (mut client, exchange) = begin(&active);
    let moved = HttpReply {
        actual_endpoint: "https://tenant.example/_vti_bin/cellstorage.svc",
        ..success(&active)
    };
    assert_eq!(
        client.receive(&exchange, &active, moved, 11).unwrap(),
        Outcome::ContextChanged
    );
    assert_eq!(client.inspect(&active, 12).unwrap().phase, Phase::Suspended);
}

#[test]
fn invalid_soap_and_expiry_suspend() {
    let active = user(AuthMode::FederatedSession);
    let (mut client, exchange) = begin(&active);
    let html = HttpReply {
        xml: "<html/>",
        ..success(&active)
    };
    assert!(client.receive(&exchange, &active, html, 11).is_err());
    assert_eq!(client.inspect(&active, 12).unwrap().phase, Phase::Suspended);
    let join = client.begin(Operation::Join, id(4), &active, 13).unwrap();
    assert_eq!(
        client
            .receive(&join, &active, success(&active), 3_600_013)
            .unwrap(),
        Outcome::Expired
    );
    assert!(!client.inspect(&active, 3_600_014).unwrap().can_submit());
}

#[test]
fn stale_transport_failure_cannot_advance_clock() {
    let mut client = DocumentClient::new(FILE, id(1), id(2));
    let join = client.begin(Operation::Join, id(3), 10).unwrap();
    client.receive(&join, JOIN, 11).unwrap();
    assert!(!client.fail(&join, 0).unwrap());
    assert!(!client.fail(&join, 3_600_010).unwrap());
    assert!(client.confirm_head(&join, 12).unwrap());
}

#[test]
fn stale_and_mismatched_confirmations_cannot_promote_a_lease() {
    let active = user(AuthMode::DelegatedOAuth);
    let other = user(AuthMode::FederatedSession);
    let (mut client, join) = begin(&active);
    client
        .receive(&join, &active, success(&active), 11)
        .unwrap();
    let (_, stale) = begin(&other);
    assert!(!client.confirm_head(&stale, &other, u64::MAX).unwrap());
    assert_eq!(
        client.inspect(&active, 12).unwrap().phase,
        Phase::Reconciling
    );
    assert!(!client.confirm_head(&join, &other, 13).unwrap());
    assert_eq!(client.inspect(&active, 14).unwrap().phase, Phase::Suspended);
}
