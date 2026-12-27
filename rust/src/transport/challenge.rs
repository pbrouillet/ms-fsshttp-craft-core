//! A conservative subset. Ambiguity falls back to generic 401 / 403 handling.

use super::ApprovedAuthenticationProvider;
use crate::delegated::{AuthMode, Challenge, UserBinding};
use http::HeaderMap;
use reqwest::Url;
use std::collections::BTreeMap;

pub(super) fn classify(
    provider: &impl ApprovedAuthenticationProvider,
    target: &UserBinding,
    status: u16,
    headers: &HeaderMap,
) -> Challenge {
    match (status, target.mode()) {
        (401, AuthMode::DelegatedOAuth)
            if unique(headers, "www-authenticate")
                .and_then(bearer)
                .is_some_and(|(uri, claims)| provider.verify_claims(target, uri, claims)) =>
        {
            Challenge::Claims
        }
        (403, AuthMode::FederatedSession)
            if unique(headers, "x-forms_based_auth_required")
                .is_some_and(|url| https(url) && provider.verify_forms(target, url)) =>
        {
            Challenge::Forms
        }
        _ => Challenge::None,
    }
}

fn unique<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    let mut values = headers.get_all(name).iter();
    let value = values.next()?.to_str().ok()?;
    (value.len() <= 8192 && values.next().is_none()).then_some(value)
}

fn https(value: &str) -> bool {
    value.starts_with("https://")
        && !value.contains(['\\', '#', '@', ','])
        && value.bytes().all(|c| c.is_ascii_graphic())
        && Url::parse(value).is_ok_and(|url| url.has_host() && url.as_str() == value)
}

// One Bearer challenge with unique quoted auth-params. Do not split on commas
// inside quotes, join header lines or infer anything from substrings.
fn bearer(value: &str) -> Option<(&str, &str)> {
    let (scheme, mut rest) = value.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("Bearer") {
        return None;
    }
    let mut params = BTreeMap::new();
    loop {
        let (key, tail) = rest.trim_start().split_once('=')?;
        let key = key.trim_end();
        let (value, tail) = tail.trim_start().strip_prefix('"')?.split_once('"')?;
        if key.is_empty()
            || !key
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-'))
            || value.contains(['\\', '\t'])
            || params.insert(key.to_ascii_lowercase(), value).is_some()
        {
            return None;
        }
        rest = tail.trim_start();
        if rest.is_empty() {
            break;
        }
        rest = rest.strip_prefix(',')?;
    }
    let uri = *params.get("authorization_uri")?;
    let claims = *params.get("claims")?;
    (*params.get("error")? == "insufficient_claims"
        && https(uri)
        && !claims.is_empty()
        && claims.bytes().all(|c| c.is_ascii_graphic()))
    .then_some((uri, claims))
}
