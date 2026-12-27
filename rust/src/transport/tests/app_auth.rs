//! Synthetic confidential client only. Never turn an app token into a user binding.
use super::{
    loopback_client, mtom, read_soap, Builder, Client, Duration, Uuid, CONTENT_TYPE, SOAP_ACTION,
};
use roxmltree::{Document, Node};
use serde::Deserialize;

const CASES: &str = include_str!("../../../../fixtures/app-auth.tsv");
const SOAP: &str = "http://schemas.xmlsoap.org/soap/envelope/";
const SP: &str = "http://schemas.microsoft.com/sharepoint/soap/";

#[derive(Deserialize)]
struct Token {
    token_type: String,
    expires_in: u64,
    access_token: String,
}

fn access_token(json: &[u8]) -> Option<String> {
    let token: Token = serde_json::from_slice(json).ok()?;
    let value = token.access_token.trim_end_matches('=');
    (token.token_type.eq_ignore_ascii_case("Bearer")
        && token.expires_in > 0
        && token.access_token.len() <= 8192
        && !value.is_empty()
        && value
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"-._~+/".contains(&c)))
    .then_some(token.access_token)
}

#[test]
fn token_requires_a_single_safe_nonempty_bearer() {
    let json = r#"{"token_type":"Bearer","expires_in":3600,"access_token":"synthetic"}"#;
    assert!(access_token(json.as_bytes()).is_some());
    for bad in [
        "",
        "=",
        "a=b",
        "bad token",
        r#"x","access_token":"y"#,
        &"x".repeat(8193),
    ] {
        assert!(access_token(json.replace("synthetic", bad).as_bytes()).is_none());
    }
}

fn elements<'a, 'i, const N: usize>(node: Node<'a, 'i>) -> Option<[Node<'a, 'i>; N]> {
    node.children()
        .filter(Node::is_element)
        .collect::<Vec<_>>()
        .try_into()
        .ok()
}

// This fixture profile permits exactly one ServerTime reply. A successful
// Coauth reply can echo both tokens too, but does not contain a server time.
fn server_time(xml: &str) -> Option<u64> {
    if xml.len() > crate::soap::MAX_RESPONSE_BYTES {
        return None;
    }
    let doc = Document::parse(xml).ok()?;
    let root = doc.root_element();
    let [body] = elements(root)?;
    let [version, collection] = elements(body)?;
    let [response] = elements(collection)?;
    let [sub] = elements(response)?;
    let [data] = elements(sub)?;
    let [] = elements(version)?;
    let [] = elements(data)?;
    if !root.has_tag_name((SOAP, "Envelope"))
        || !body.has_tag_name((SOAP, "Body"))
        || !version.has_tag_name((SP, "ResponseVersion"))
        || version.attribute("Version")? != "2"
        || version.attribute("MinorVersion")? != "0"
        || !collection.has_tag_name((SP, "ResponseCollection"))
        || !response.has_tag_name((SP, "Response"))
        || response.attribute("RequestToken")? != "1"
        || !sub.has_tag_name((SP, "SubResponse"))
        || sub.attribute("SubRequestToken")? != "1"
        || sub.attribute("ErrorCode")? != "Success"
        || sub.attribute("HResult")? != "0"
        || !data.has_tag_name((SP, "SubResponseData"))
        || data.attributes().len() != 1
        || root.descendants().any(|n| {
            (n.is_text() && !n.text().unwrap_or("").trim().is_empty())
                || n.attribute("ErrorCode").is_some_and(|c| c != "Success")
                || n.attribute("HResult").is_some_and(|h| h != "0")
        })
    {
        return None;
    }
    let raw = data.attribute("ServerTime")?;
    let ticks = raw.parse::<u64>().ok()?;
    (raw.bytes().all(|b| b.is_ascii_digit()) && (1..=3_155_378_975_999_999_999).contains(&ticks))
        .then_some(ticks)
}

#[test]
fn server_time_requires_success_matching_tokens_and_valid_ticks() {
    let xml = include_str!("../../../../fixtures/soap/server-time.xml");
    assert_eq!(server_time(xml), Some(638712864000000000));
    for bad in [
        xml.replace("<s:Body>", "<s:Body><s:Fault/>"),
        xml.replace("Success", "SubRequestFail"),
        xml.replace("HResult=\"0\"", "HResult=\"1\""),
        xml.replace("SubRequestToken=\"1\"", "SubRequestToken=\"2\""),
        xml.replace("638712864000000000", "0"),
        xml.replace("638712864000000000", "3155378976000000000"),
        xml.replace("ServerTime", "Other"),
        xml.replace("</SubResponse>", "<SubResponseData/></SubResponse>"),
    ] {
        assert!(server_time(&bad).is_none());
    }
}

async fn probe(
    http: &Client,
    origin: &str,
    case: &str,
    tenant: Uuid,
    correlation: Uuid,
) -> &'static str {
    let token = http
        .post(format!("{origin}/{tenant}/oauth2/v2.0/token"))
        .form(&[
            ("grant_type", "client_credentials"),
            ("client_id", "22222222-2222-4222-8222-222222222222"),
            ("client_secret", "fixture+only&= %"),
            ("scope", &format!("{origin}/.default")),
        ])
        .send()
        .await
        .expect("loopback token POST");
    match token.status().as_u16() {
        400 | 401 => return "TokenRejected",
        300..=399 => return "TokenRedirect",
        200 => (),
        _ => return "UnexpectedStatus",
    }
    if token.content_length().is_none_or(|n| n > 65_536)
        || !mtom::media(token.headers()).is_ok_and(|t| t.essence_str() == "application/json")
    {
        return "InvalidToken";
    }
    let Some(bearer) = access_token(&token.bytes().await.expect("loopback token body")) else {
        return "InvalidToken";
    };

    let site = format!("{origin}/sites/{case}");
    let xml = format!(
        r#"<s:Envelope xmlns:s="{SOAP}" xmlns="{SP}"><s:Body>
<RequestVersion Version="2" MinorVersion="0"/>
<RequestCollection CorrelationId="{correlation:X}">
<Request Url="{site}/Shared%20Documents/plan.docx" RequestToken="1">
<SubRequest Type="ServerTime" SubRequestToken="1"/>
</Request></RequestCollection></s:Body></s:Envelope>"#,
        correlation = correlation.braced()
    );
    let (media, body) = mtom::encode(&xml, correlation);
    let mut reply = http
        .post(format!("{site}/_vti_bin/cellstorage.svc"))
        .bearer_auth(bearer)
        .header("SOAPAction", format!("\"{SOAP_ACTION}\""))
        .header("MIME-Version", "1.0")
        .header(CONTENT_TYPE, media)
        .body(body)
        .send()
        .await
        .expect("loopback CellStorage POST");
    match reply.status().as_u16() {
        401 | 403 => {
            let mut body = Vec::new();
            while let Some(chunk) = reply.chunk().await.expect("loopback denial") {
                if body.len() + chunk.len() >= 128 {
                    return "Denied";
                }
                body.extend_from_slice(&chunk);
            }
            if body
                .trim_ascii()
                .eq_ignore_ascii_case(b"Unsupported app only token.")
            {
                "UnsupportedAppOnly"
            } else {
                "Denied"
            }
        }
        300..=399 => "Redirect",
        200 => match read_soap(&mut reply).await {
            Ok(xml) if server_time(&xml).is_some() => "ServerTime",
            _ => "ProtocolError",
        },
        _ => "UnexpectedStatus",
    }
}

#[test]
fn client_credentials_and_server_time_over_loopback() {
    let Some((origin, http)) = loopback_client() else {
        return;
    };
    let runtime = Builder::new_current_thread().enable_all().build().unwrap();
    for (index, row) in CASES.lines().skip(1).enumerate() {
        let fields: Vec<_> = row.split('\t').collect();
        let [case, tenant, expected] = fields[..] else {
            panic!("invalid app-auth row")
        };
        assert!(case.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-'));
        let tenant = Uuid::parse_str(tenant).unwrap();
        let correlation = Uuid::from_u128(index as u128 + 1);
        let result = runtime.block_on(async {
            tokio::time::timeout(
                Duration::from_secs(10),
                probe(&http, &origin, case, tenant, correlation),
            )
            .await
        });
        assert_eq!(result.unwrap(), expected, "{case}");
    }
}
