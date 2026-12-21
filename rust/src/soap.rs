//! MS-FSSHTTP §§2.3.1.5 and 2.3.1.7. This profile carries one Coauth
//! subrequest per HTTP exchange. The caller handles authentication and MTOM.

use crate::session::{Operation, Presence, TIMEOUT_SECONDS};
use http::Uri;
use roxmltree::{Document, Node, ParsingOptions};
use std::fmt;
pub use uuid::Uuid;

pub const SOAP_ACTION: &str =
    "http://schemas.microsoft.com/sharepoint/soap/ICellStorages/ExecuteCellStorageRequest";
pub const MAX_RESPONSE_BYTES: usize = 65_536;
const SOAP: &str = "http://schemas.xmlsoap.org/soap/envelope/";
const SP: &str = "http://schemas.microsoft.com/sharepoint/soap/";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CoauthResponse {
    pub presence: Option<Presence>,
    pub transition_id: Option<Uuid>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SoapError {
    InvalidDocumentUrl,
    InvalidIdentifier,
    RequestTooLarge,
    ResponseTooLarge,
    InvalidXml,
    InvalidEnvelope,
    Fault,
    WrongToken,
    UnsupportedVersion,
    ServerError(String),
    FailedHResult,
    ExpectedSharedLock,
    InvalidPresence,
    InvalidTransitionId,
}

impl fmt::Display for SoapError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Coauth SOAP error: {self:?}")
    }
}
impl std::error::Error for SoapError {}

/// Use a new correlation ID for each exchange. Retain the client and schema IDs
/// across renewals. Supply a percent-encoded HTTPS document URI, not an endpoint.
pub fn build_request(
    operation: Operation,
    document_url: &str,
    client_id: Uuid,
    schema_lock_id: Uuid,
    correlation_id: Uuid,
) -> Result<String, SoapError> {
    if client_id.is_nil() || schema_lock_id.is_nil() || correlation_id.is_nil() {
        return Err(SoapError::InvalidIdentifier);
    }
    if document_url.len() > MAX_RESPONSE_BYTES {
        return Err(SoapError::RequestTooLarge);
    }
    let uri = document_url
        .parse::<Uri>()
        .map_err(|_| SoapError::InvalidDocumentUrl)?;
    if uri.scheme_str() != Some("https")
        || uri.host().unwrap_or("").is_empty()
        || uri.authority().is_some_and(|a| a.as_str().contains('@'))
        || document_url.contains(['#', '\\'])
        || document_url
            .chars()
            .any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(SoapError::InvalidDocumentUrl);
    }
    let url = document_url
        .replace('&', "&amp;")
        .replace('"', "&quot;")
        .replace('<', "&lt;")
        .replace('>', "&gt;");
    let name = match operation {
        Operation::Join => "JoinCoauthoring",
        Operation::Refresh => "RefreshCoauthoring",
        Operation::Exit => "ExitCoauthoring",
    };
    let mut attrs = String::new();
    if operation != Operation::Exit {
        attrs = format!(r#" Timeout="{TIMEOUT_SECONDS}""#);
    }
    if operation == Operation::Join {
        attrs.push_str(r#" AllowFallbackToExclusive="false""#);
    }
    let xml = format!(
        r#"<s:Envelope xmlns:s="{SOAP}" xmlns="{SP}"><s:Body>
<RequestVersion Version="2" MinorVersion="0"/>
<RequestCollection CorrelationId="{correlation:X}">
<Request Url="{url}" RequestToken="1">
<SubRequest Type="Coauth" SubRequestToken="1">
<SubRequestData CoauthRequestType="{name}" ClientID="{client:X}" SchemaLockID="{schema:X}"{attrs}/>
</SubRequest></Request></RequestCollection>
</s:Body></s:Envelope>"#,
        correlation = correlation_id.braced(),
        client = client_id.braced(),
        schema = schema_lock_id.hyphenated(),
    );
    if xml.len() > MAX_RESPONSE_BYTES {
        return Err(SoapError::RequestTooLarge);
    }
    Ok(xml)
}

fn children<'a, 'i>(node: Node<'a, 'i>) -> impl Iterator<Item = Node<'a, 'i>> {
    node.children().filter(Node::is_element)
}

fn only<'a, 'i>(node: Node<'a, 'i>, name: &str) -> Result<Node<'a, 'i>, SoapError> {
    let mut elements = children(node);
    let child = elements.next().ok_or(SoapError::InvalidEnvelope)?;
    if !child.has_tag_name((SP, name)) || elements.next().is_some() {
        return Err(SoapError::InvalidEnvelope);
    }
    Ok(child)
}

fn check_status(node: Node<'_, '_>) -> Result<(), SoapError> {
    match node.attribute("ErrorCode") {
        Some("Success") => (),
        Some(code) => return Err(SoapError::ServerError(code.to_owned())),
        None => (),
    }
    if node.attribute("HResult").is_some_and(|s| s != "0") {
        return Err(SoapError::FailedHResult);
    }
    Ok(())
}

fn transition_id(value: &str) -> Result<Uuid, SoapError> {
    if !matches!(value.len(), 36 | 38) {
        return Err(SoapError::InvalidTransitionId);
    }
    Uuid::parse_str(value)
        .ok()
        .filter(|id| !id.is_nil())
        .ok_or(SoapError::InvalidTransitionId)
}

/// Parse the decoded root XML part of the corresponding HTTP response. Do not
/// route by token alone across exchanges. Both SOAP tokens restart at one.
pub fn parse_response(operation: Operation, xml: &str) -> Result<CoauthResponse, SoapError> {
    if xml.len() > MAX_RESPONSE_BYTES {
        return Err(SoapError::ResponseTooLarge);
    }
    let options = ParsingOptions {
        allow_dtd: false,
        nodes_limit: 4096,
        ..ParsingOptions::default()
    };
    let doc = Document::parse_with_options(xml, options).map_err(|_| SoapError::InvalidXml)?;
    let root = doc.root_element();
    if !root.has_tag_name((SOAP, "Envelope")) {
        return Err(SoapError::InvalidEnvelope);
    }
    let mut envelope = children(root).peekable();
    if envelope
        .peek()
        .is_some_and(|n| n.has_tag_name((SOAP, "Header")))
    {
        let header = envelope.next().ok_or(SoapError::InvalidEnvelope)?;
        if children(header).next().is_some() {
            return Err(SoapError::InvalidEnvelope);
        }
    }
    let body = envelope.next().ok_or(SoapError::InvalidEnvelope)?;
    if !body.has_tag_name((SOAP, "Body")) || envelope.next().is_some() {
        return Err(SoapError::InvalidEnvelope);
    }
    let mut elements = children(body);
    let version = elements.next().ok_or(SoapError::InvalidEnvelope)?;
    if version.has_tag_name((SOAP, "Fault")) {
        return Err(SoapError::Fault);
    }
    if !version.has_tag_name((SP, "ResponseVersion"))
        || children(version).next().is_some()
        || root
            .descendants()
            .any(|n| n.is_text() && !n.text().unwrap_or("").trim().is_empty())
    {
        return Err(SoapError::InvalidEnvelope);
    }
    if version.attribute("Version") != Some("2") || version.attribute("MinorVersion") != Some("0") {
        return Err(SoapError::UnsupportedVersion);
    }
    let collection = elements.next().ok_or(SoapError::InvalidEnvelope)?;
    if !collection.has_tag_name((SP, "ResponseCollection")) || elements.next().is_some() {
        return Err(SoapError::InvalidEnvelope);
    }
    for element in root.descendants().filter(Node::is_element) {
        check_status(element)?;
    }
    let response = only(collection, "Response")?;
    if response.attribute("RequestToken") != Some("1") {
        return Err(SoapError::WrongToken);
    }
    let sub = only(response, "SubResponse")?;
    if sub.attribute("SubRequestToken") != Some("1") {
        return Err(SoapError::WrongToken);
    }
    if !sub.has_attribute("ErrorCode") {
        return Err(SoapError::InvalidEnvelope);
    }
    if operation == Operation::Exit && children(sub).next().is_none() {
        return Ok(CoauthResponse {
            presence: None,
            transition_id: None,
        });
    }
    let data = only(sub, "SubResponseData")?;
    if children(data).next().is_some() {
        return Err(SoapError::InvalidEnvelope);
    }
    let transition_id = data
        .attribute("TransitionID")
        .map(transition_id)
        .transpose()?;
    if operation == Operation::Exit {
        if data.has_attribute("LockType") || data.has_attribute("CoauthStatus") {
            return Err(SoapError::InvalidEnvelope);
        }
        return Ok(CoauthResponse {
            presence: None,
            transition_id,
        });
    }
    if data.attribute("LockType") != Some("SchemaLock") {
        return Err(SoapError::ExpectedSharedLock);
    }
    let presence = match data.attribute("CoauthStatus") {
        Some("Alone") => Presence::Alone,
        Some("Coauthoring") => Presence::Coauthoring,
        _ => return Err(SoapError::InvalidPresence),
    };
    if operation == Operation::Join && transition_id.is_none() {
        return Err(SoapError::InvalidTransitionId);
    }
    Ok(CoauthResponse {
        presence: Some(presence),
        transition_id,
    })
}
