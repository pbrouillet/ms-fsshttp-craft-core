//! Bounded SOAP 1.1 MTOM profile. Only the chosen XML root is decoded.
//! Coauth has no XOP references. Never dereference a Content-ID as a URL.

use super::TransportError;
use crate::soap::{Uuid, MAX_RESPONSE_BYTES};
use http::{
    header::{CONTENT_ENCODING, CONTENT_TYPE},
    HeaderMap,
};
use mime::Mime;
use std::collections::{BTreeMap, BTreeSet};
use TransportError::{Protocol, ResponseTooLarge};

const MAX_ENTITY: usize = 1024 * 1024;
const MAX_HEADERS: usize = 8192;
const MAX_PARTS: usize = 16;

pub(super) fn encode(xml: &str, correlation: Uuid) -> (String, String) {
    // The generated XML cannot contain a delimiter line. Document URLs are
    // canonical ASCII with no raw line breaks and the other fields are UUIDs.
    let boundary = format!("craft-{}", correlation.simple());
    let media = format!(
        "multipart/related; boundary=\"{boundary}\"; type=\"application/xop+xml\"; \
         start=\"<root@craft.invalid>\"; start-info=\"text/xml\""
    );
    let body = format!(
        "--{boundary}\r\n\
         Content-Type: application/xop+xml; charset=utf-8; type=\"text/xml\"\r\n\
         Content-Transfer-Encoding: 8bit\r\n\
         Content-ID: <root@craft.invalid>\r\n\r\n\
         {xml}\r\n--{boundary}--\r\n"
    );
    (media, body)
}

fn parse_type(value: &str) -> Result<Mime, TransportError> {
    if value.len() > MAX_HEADERS || value.contains('\\') {
        return Err(Protocol);
    }
    let ty: Mime = value.parse().map_err(|_| Protocol)?;
    let mut keys = BTreeSet::new();
    for (name, value) in ty.params() {
        if !keys.insert(name.as_str()) || value.as_str().is_empty() {
            return Err(Protocol);
        }
    }
    if ty
        .get_param("charset")
        .is_some_and(|v| !v.as_str().eq_ignore_ascii_case("utf-8"))
    {
        return Err(Protocol);
    }
    Ok(ty)
}

pub(super) fn media(headers: &HeaderMap) -> Result<Mime, TransportError> {
    let mut types = headers.get_all(CONTENT_TYPE).iter();
    let value = types
        .next()
        .ok_or(Protocol)?
        .to_str()
        .map_err(|_| Protocol)?;
    let mut encodings = headers.get_all(CONTENT_ENCODING).iter();
    if types.next().is_some()
        || encodings
            .next()
            .is_some_and(|v| !v.as_bytes().eq_ignore_ascii_case(b"identity"))
        || encodings.next().is_some()
    {
        return Err(Protocol);
    }
    parse_type(value)
}

pub(super) fn limit(media: &Mime) -> Result<usize, TransportError> {
    match media.essence_str() {
        "text/xml" => Ok(MAX_RESPONSE_BYTES),
        "multipart/related"
            if has_type(media, "application/xop+xml")
                && media
                    .get_param("start-info")
                    .is_none_or(|v| v.as_str().eq_ignore_ascii_case("text/xml")) =>
        {
            Ok(MAX_ENTITY)
        }
        _ => Err(Protocol),
    }
}

fn has_type(media: &Mime, expected: &str) -> bool {
    media
        .get_param("type")
        .is_some_and(|v| v.as_str().eq_ignore_ascii_case(expected))
}

fn xml(data: &[u8]) -> Result<&str, TransportError> {
    if data.len() > MAX_RESPONSE_BYTES {
        return Err(ResponseTooLarge);
    }
    let data = data.strip_prefix(b"\xef\xbb\xbf").unwrap_or(data);
    std::str::from_utf8(data).map_err(|_| Protocol)
}

fn headers(block: &[u8]) -> Result<BTreeMap<String, &str>, TransportError> {
    let mut headers = BTreeMap::new();
    for line in std::str::from_utf8(block)
        .map_err(|_| Protocol)?
        .split("\r\n")
    {
        let (key, value) = line.split_once(':').ok_or(Protocol)?;
        if key.is_empty()
            || !key.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
            || !value
                .bytes()
                .all(|c| c.is_ascii_graphic() || matches!(c, b' ' | b'\t'))
            || headers
                .insert(key.to_ascii_lowercase(), value.trim())
                .is_some()
        {
            return Err(Protocol);
        }
    }
    Ok(headers)
}

fn valid_id(id: &str) -> bool {
    id.strip_prefix('<')
        .and_then(|s| s.strip_suffix('>'))
        .is_some_and(|s| {
            !s.is_empty()
                && s.bytes()
                    .all(|c| c.is_ascii_graphic() && c != b'<' && c != b'>')
        })
}

// Match complete delimiter lines only, even when binary data contains CRLF
// and a delimiter prefix. Return the part bytes and tail after "--boundary".
fn split_part<'a>(
    body: &'a [u8],
    delimiter: &[u8],
) -> Result<(&'a [u8], &'a [u8]), TransportError> {
    for (pos, window) in body.windows(delimiter.len()).enumerate() {
        if window == delimiter {
            let tail = &body[pos + delimiter.len()..];
            if tail.starts_with(b"\r\n") || tail == b"--" || tail.starts_with(b"--\r\n") {
                return Ok((&body[..pos], tail));
            }
        }
    }
    Err(Protocol)
}

pub(super) fn decode<'a>(media: &Mime, data: &'a [u8]) -> Result<&'a str, TransportError> {
    if data.len() > limit(media)? {
        return Err(ResponseTooLarge);
    }
    if media.essence_str() == "text/xml" {
        return xml(data);
    }

    let boundary = media.get_param("boundary").ok_or(Protocol)?.as_str();
    if !(1..=70).contains(&boundary.len())
        || boundary.ends_with(' ')
        || !boundary
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"'()+_,-./:=? ".contains(&c))
    {
        return Err(Protocol);
    }
    let start = media.get_param("start").map(|v| v.as_str());
    let delimiter = format!("\r\n--{boundary}");
    let marker = delimiter.as_bytes();
    let mut rest = data
        .strip_prefix(b"\r\n")
        .unwrap_or(data)
        .strip_prefix(&marker[2..])
        .ok_or(Protocol)?;
    let mut ids = BTreeSet::new();
    let mut root = None;
    for index in 0..MAX_PARTS {
        rest = rest.strip_prefix(b"\r\n").ok_or(Protocol)?;
        let end = rest[..rest.len().min(MAX_HEADERS + 4)]
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .ok_or(Protocol)?;
        let fields = headers(&rest[..end])?;
        let id = *fields.get("content-id").ok_or(Protocol)?;
        if !valid_id(id) || !ids.insert(id) || fields.contains_key("content-encoding") {
            return Err(Protocol);
        }
        let ty = parse_type(fields.get("content-type").ok_or(Protocol)?)?;
        let encoding = fields.get("content-transfer-encoding").ok_or(Protocol)?;
        let (payload, tail) = split_part(&rest[end + 4..], marker)?;
        if start.map_or(index == 0, |selected| selected == id) {
            if ty.essence_str() != "application/xop+xml"
                || !has_type(&ty, "text/xml")
                || !(encoding.eq_ignore_ascii_case("8bit")
                    || encoding.eq_ignore_ascii_case("binary"))
            {
                return Err(Protocol);
            }
            root = Some(xml(payload)?);
        } else if ty.essence_str() != "application/octet-stream"
            || !encoding.eq_ignore_ascii_case("binary")
        {
            return Err(Protocol);
        }
        if matches!(tail, b"--" | b"--\r\n") {
            return root.ok_or(Protocol);
        }
        rest = tail;
    }
    Err(Protocol)
}
