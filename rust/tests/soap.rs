use craft_fsshttp::session::{Operation::*, Presence::*};
use craft_fsshttp::soap::{build_request, parse_response, SoapError, Uuid, MAX_RESPONSE_BYTES};
use roxmltree::Document;

const URL: &str = "https://example.test/Shared%20Documents/plan.docx?a=1&b=2";
const TRANSITION: &str = "600ce272-068f-4bd7-a1fb-4ac10c54386c";
const JOIN: &str = r#"<SubResponseData LockType="SchemaLock" CoauthStatus="Alone" TransitionID="600ce272-068f-4bd7-a1fb-4ac10c54386c"/>"#;

fn response(data: &str) -> String {
    format!(
        r#"<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/">
    <soap:Header/><soap:Body>
    <ResponseVersion xmlns="http://schemas.microsoft.com/sharepoint/soap/" Version="2" MinorVersion="0"/>
    <ResponseCollection xmlns="http://schemas.microsoft.com/sharepoint/soap/">
    <Response RequestToken="1"><SubResponse SubRequestToken="1" ErrorCode="Success" HResult="0">{data}</SubResponse></Response>
    </ResponseCollection></soap:Body></soap:Envelope>"#
    )
}

#[test]
fn build_all_three_operations() {
    let client = Uuid::from_u128(0xabc);
    let schema = Uuid::from_u128(0xdef);
    let correlation = Uuid::from_u128(0xfed);
    for (op, name) in [
        (Join, "JoinCoauthoring"),
        (Refresh, "RefreshCoauthoring"),
        (Exit, "ExitCoauthoring"),
    ] {
        let xml = build_request(op, URL, client, schema, correlation).unwrap();
        let doc = Document::parse(&xml).unwrap();
        assert_eq!(
            doc.root_element().tag_name().namespace(),
            Some("http://schemas.xmlsoap.org/soap/envelope/")
        );
        let find = |name| {
            doc.descendants()
                .find(|n| n.has_tag_name(("http://schemas.microsoft.com/sharepoint/soap/", name)))
                .unwrap()
        };
        assert_eq!(find("Request").attribute("Url"), Some(URL));
        assert_eq!(find("Request").attribute("RequestToken"), Some("1"));
        assert_eq!(
            find("RequestCollection").attribute("CorrelationId"),
            Some("{00000000-0000-0000-0000-000000000FED}")
        );
        assert_eq!(find("SubRequest").attribute("SubRequestToken"), Some("1"));
        assert_eq!(find("SubRequest").attribute("Type"), Some("Coauth"));
        let data = find("SubRequestData");
        assert_eq!(data.attribute("CoauthRequestType"), Some(name));
        assert_eq!(
            data.attribute("ClientID"),
            Some("{00000000-0000-0000-0000-000000000ABC}")
        );
        assert_eq!(
            data.attribute("SchemaLockID"),
            Some("00000000-0000-0000-0000-000000000DEF")
        );
        assert_eq!(data.attribute("Timeout"), (op != Exit).then_some("3600"));
        assert_eq!(
            data.attribute("AllowFallbackToExclusive"),
            (op == Join).then_some("false")
        );
    }
}

#[test]
fn reject_invalid_input() {
    let id = Uuid::from_u128(1);
    for url in [
        "http://example.test/a",
        "https://example.test/a#b",
        "https://u@example.test/a",
        "https://example.test/space here",
        "https://example.test/a\\b",
        "relative",
    ] {
        assert_eq!(
            build_request(Join, url, id, id, id),
            Err(SoapError::InvalidDocumentUrl)
        );
    }
    assert!(build_request(Join, URL, Uuid::nil(), id, id).is_err());
    assert!(build_request(Join, &format!("{URL}{}", "&".repeat(20000)), id, id, id).is_err());
}

#[test]
fn response_data_depends_on_operation() {
    let reply = parse_response(Join, &response(JOIN)).unwrap();
    assert_eq!(reply.presence, Some(Alone));
    assert_eq!(
        reply.transition_id,
        Some(Uuid::parse_str(TRANSITION).unwrap())
    );
    let refresh =
        response(r#"<SubResponseData CoauthStatus="Coauthoring" LockType="SchemaLock"/>"#);
    let reply = parse_response(Refresh, &refresh).unwrap();
    assert_eq!(reply.presence, Some(Coauthoring));
    assert_eq!(reply.transition_id, None);
    assert!(parse_response(Join, &refresh).is_err());
    assert!(parse_response(Exit, &refresh).is_err());
    for data in ["", "<SubResponseData/>"] {
        assert_eq!(
            parse_response(Exit, &response(data)).unwrap().presence,
            None
        );
        assert!(parse_response(Refresh, &response(data)).is_err());
    }
}

#[test]
fn reject_ambiguous_faulted_or_unmatched_envelopes() {
    let valid = response(JOIN);
    for bad in [
        valid.replace("SchemaLock", "ExclusiveLock"),
        valid.replace("Alone", "Unknown"),
        valid.replace(TRANSITION, "bogus"),
        valid.replace("SubRequestToken=\"1\"", "SubRequestToken=\"2\""),
        valid.replace("RequestToken=\"1\"", "RequestToken=\"2\""),
        valid.replace("Success", "FileNotLockedOnServer"),
        valid.replace("HResult=\"0\"", "HResult=\"1\""),
        valid.replace("ErrorCode=\"Success\"", ""),
        valid.replace(
            "<Response RequestToken",
            "<Response ErrorCode=\"InvalidArgument\" RequestToken",
        ),
        valid.replace("MinorVersion=\"0\"", "MinorVersion=\"1\""),
        valid.replace("sharepoint/soap/", "bogus"),
        valid.replace("</SubResponse>", "</SubResponse><SubResponse/>"),
        valid.replace("<soap:Body>", "<soap:Body><soap:Fault/>"),
        valid.replace("<soap:Header/>", "<soap:Header>unexpected</soap:Header>"),
        response(&format!("{JOIN}{JOIN}")),
        format!("<!DOCTYPE root>{valid}"),
    ] {
        assert!(parse_response(Join, &bad).is_err(), "{bad}");
    }
    assert_eq!(
        parse_response(Join, &"X".repeat(MAX_RESPONSE_BYTES + 1)),
        Err(SoapError::ResponseTooLarge)
    );
}
