use craft_fsshttp::session::{Operation, Presence, Session, SessionError};
use std::collections::HashMap;

#[test]
fn shared_lease_trace() {
    let mut session = Session::default();
    let mut requests = HashMap::new();
    for line in include_str!("../../fixtures/session.tsv").lines().skip(1) {
        let f: Vec<_> = line.split('\t').collect();
        let now = f[0].parse().unwrap();
        let key = f[2];
        match f[1] {
            "Join" | "Refresh" | "Exit" => {
                let op = match f[1] {
                    "Join" => Operation::Join,
                    "Exit" => Operation::Exit,
                    _ => Operation::Refresh,
                };
                assert!(requests
                    .insert(key, session.begin(op, now).unwrap())
                    .is_none());
            }
            "Alone" | "Coauthoring" => {
                let p = if f[1] == "Alone" {
                    Presence::Alone
                } else {
                    Presence::Coauthoring
                };
                assert!(session.complete(&requests[key], Some(p), now).unwrap());
            }
            "Stale" => assert!(!session
                .complete(&requests[key], Some(Presence::Alone), now)
                .unwrap()),
            "Fail" => assert!(session.fail(&requests[key], now).unwrap()),
            "Suspend" => session.suspend(),
            "Confirm" => assert!(session.confirm_head(&requests[key], now).unwrap()),
            "StaleHead" => assert!(!session.confirm_head(&requests[key], now).unwrap()),
            "Exited" => assert!(session.complete(&requests[key], None, now).unwrap()),
            "Inspect" => (),
            event => panic!("unknown action {event}"),
        }
        let view = session.inspect(now).unwrap();
        assert_eq!(format!("{:?}", view.phase), f[3], "{line}");
        assert_eq!(
            view.participants
                .map(|p| format!("{p:?}"))
                .as_deref()
                .unwrap_or("-"),
            f[4],
            "{line}"
        );
        assert_eq!(
            view.renew_at_ms
                .map(|v| v.to_string())
                .as_deref()
                .unwrap_or("-"),
            f[5],
            "{line}"
        );
        assert_eq!(view.can_submit(), f[3] == "Active");
    }
}

#[test]
fn isolated_sessions_and_monotonic_time() {
    let (mut a, mut b) = (Session::default(), Session::default());
    let other = a.begin(Operation::Join, 1).unwrap();
    b.begin(Operation::Join, 1).unwrap();
    assert!(!b.complete(&other, Some(Presence::Alone), 2).unwrap());
    assert_eq!(
        a.begin(Operation::Join, 2).unwrap_err(),
        SessionError::InvalidTransition
    );
    assert_eq!(a.inspect(1).unwrap_err(), SessionError::InvalidTime);
}
