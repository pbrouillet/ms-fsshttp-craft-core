# Desktop sign-in for WordCraft, GridCraft and DeckCraft

**Deployment goal** — An end user with an account in the target tenant can open a document without creating an app registration. Each desktop host supplies an existing, approved delegated authentication context. Neither library creates an Entra application, asks for a password, or persists credentials.

**Current scope** — The proposed transports send authenticated HTTPS requests, extract bounded MTOM replies and consult the host about challenges. The host owns authentication, approved resource selection, user interaction and all durable state. A local pass leaves token acceptance, delegated grants and farm compatibility unverified.

## Select the provider

| Deployment | Desktop host responsibility |
| --- | --- |
| SharePoint Online with a supported existing native client | Select the target tenant and user. Use the approved client identity, configured redirect URI and consented delegated SharePoint scopes. Try silent acquisition first. Use WAM on supported Windows devices or the Linux broker where configured. |
| Interactive sign-in allowed | Use the configured broker or the system browser with authorization code and PKCE. Prompt from a foreground user action. A browser is not a substitute for required device compliance. Do not silently downgrade an enforced broker policy. |
| SharePoint Server with a supported federated web session | Use the farm's supported sign-in flow in a host-managed context. A SAML identity provider may be involved upstream. The host scopes the resulting authenticated requests to the approved farm. No SAML assertion is inserted into the CellStorage SOAP envelope. |
| No approved client or compatible existing session | Return an actionable sign-in unavailable state. Keep local work available and suspend collaboration. Never cycle through unrelated client IDs or use another application's cache. |

The Entra application ID identifies the calling application. A well-known ID and a public client that requires no secret do not establish that the identity is available for this product. A single existing multitenant integration authorized for the suite can avoid per-customer registrations. Enterprise-app provisioning, consent, assignment and Conditional Access may still apply. The effective delegated authorization combines client permissions with the signed-in user's access. SharePoint enforces the final site and file permissions.

**Keep three identifiers separate.** A host's OAuth client ID belongs to identity configuration. The GUID passed to the document client is the protocol's per-session ClientID. SchemaLockID describes editing compatibility. Neither protocol GUID is a sign-in credential.

## Connect a host

1. Obtain the approved web URL from trusted tenant or farm configuration. Resolve the file to its canonical HTTPS URL. Do not derive the trusted origin or the identity authority from an arbitrary sharing link, a server redirect or a document.
2. Select an approved account in the target tenant. Use opaque, stable tenant and account identifiers from the trusted provider. Avoid email addresses as identity keys. For a farm use the configured realm and stable user identity. Isolate the provider's cache by this context.
3. Create one `DelegatedClient` per open file and user. Serialize operations. The transport checks the selected binding before acquisition, checks the acquired credential and current binding before starting the lease clock, then checks the identity again on the response. A provider must read the actual signed-in account independently. Never copy the requested target into a credential without verifying its source.
4. Supply a silent provider for the existing sign-in. For OAuth, return `ApprovedCredential.Bearer` / `::bearer` with the verified binding and opaque delegated **SharePoint access token**. Graph and ID tokens are unsuitable. For federation, use `Cookies` / `::cookies` with only the Cookie header value for this exact endpoint, selected from an isolated farm session. The provider enforces lifetime, audience, tenant, account, cookie domain and path rules. The transport checks mode and header syntax only.
5. Return null or None if the approved credential is unavailable. The transport stops before dispatch. Keep work local and offer an approved sign-in from a foreground action. Keep tokens, claims, cookies, URLs, request XML and identity details out of diagnostics, including host HTTP tracing.
6. Reconcile the saved baseline with the remote revision before confirming the exact exchange. `CanSubmit` indicates local lease state only. On sign-out cancel pending work, suspend the client and discard the account context. Isolate drafts and checkpoints by tenant, account, file and partition.

The current binding accepts a canonical lowercase DNS name over HTTPS, an optional nondefault port, and an optional web path. Use ASCII unreserved characters or percent-encoded path data such as `%20`. Queries, fragments, dot segments, encoded separators and ambiguous escaping are rejected. The document must have the same origin. The host must additionally authorize the specific site and file. This restricted profile is intentionally narrower than all possible SharePoint URLs.

### C# host wiring

Implement [IApprovedAuthenticationProvider](../dotnet/Craft.Fsshttp/ApprovedAuthentication.cs) in the trusted desktop integration. Reuse the transport for this account. Its default 30-second deadline includes cooperative credential acquisition and reading the response body. Honor the supplied cancellation token in the provider.

```csharp
using Craft.Fsshttp;

var binding = new UserBinding(tenantId, accountKey, approvedWeb, AuthMode.DelegatedOAuth);
var client = new DelegatedClient(binding, fileUrl, Guid.NewGuid(), schemaLockId);
using var transport = new CoauthTransport(provider);
var join = await transport.SendAsync(client, Operation.Join, Guid.NewGuid(), cancellationToken);
if (join.Outcome == Outcome.Accepted && await ReconcileAsync(cancellationToken)
    && provider.CurrentBinding is { } current)
{
    bool confirmed = client.ConfirmHead(join.Exchange, current, transport.NowMs);
    // If confirmation fails, keep submission disabled.
}
```

Use `transport.NowMs` for all direct calls on this client. Handle `TransportException.Error` for local provider, network, timeout and protocol failures, and `OperationCanceledException` for caller cancellation.

### Rust host wiring

Implement [ApprovedAuthenticationProvider](../rust/src/transport/mod.rs). Run with the default `transport` feature on a Tokio runtime with I/O and timers enabled. Use one monotonic clock for the document's lifetime. One deadline covers silent credential acquisition, connection and streamed HTTP reads. Local failures return a `TransportError` without peer-supplied error text. Dropping an in-flight send suspends the session.

```rust
use craft_fsshttp::{
    delegated::{AuthMode, DelegatedClient, Outcome, UserBinding},
    session::Operation,
    transport::{ApprovedAuthenticationProvider, HttpTransport},
};
use std::time::{Duration, Instant};

let binding = UserBinding::new(tenant, account, approved_web, AuthMode::DelegatedOAuth)?;
let mut client = DelegatedClient::new(binding, file_url, session_id, schema_lock_id)?;
let clock = Instant::now();
let now_ms = || clock.elapsed().as_millis() as u64;
let transport = HttpTransport::new(Duration::from_secs(30))?;
let join = transport.send(&mut client, &provider, Operation::Join, correlation_id, now_ms).await?;
if matches!(join.outcome, Outcome::Accepted(_)) && reconcile().await? {
    if let Some(active) = provider.current_binding() {
        let confirmed = client.confirm_head(&join.exchange, &active, now_ms())?;
        // If confirmation fails, keep submission disabled.
    }
}
```

Both snippets assume a host-supplied provider, canonical file and site, identifiers and an editor-specific reconciliation function. Handle any failure or lost identity before continuing. Use the same client and a fresh correlation UUID for each Refresh and Exit. The [C#](../dotnet/Craft.Fsshttp.Tests/TransportTests.cs) and [Rust](../rust/src/transport/tests.rs) test integrations show a complete synthetic lifecycle.

### HTTP and MTOM profile

- Each send issues a POST only to the bound web's `/_vti_bin/cellstorage.svc` with the quoted `ExecuteCellStorageRequest` SOAPAction. The adapters own their HTTP stacks, use platform trust roots, disable redirects, proxies and automatic cookie storage, and check the response endpoint. They never use `Location` or `Set-Cookie` to change the destination or principal.
- Requests contain one UTF-8 SOAP 1.1 root in `multipart/related` with `type="application/xop+xml"` and `start-info="text/xml"`. Only a 200 response is eligible for decoding. A UTF-8 `text/xml` response is accepted for compatibility. HTML, unsupported encodings, invalid XML, SOAP faults and ambiguous roots fail closed.
- The MTOM reader limits the entity to 1 MiB, the XML to 64 KiB, the number of parts to 16 and each part's headers to 8 KiB. It selects a unique Content-ID via `start` or defaults to the first part. Unreferenced binary `application/octet-stream` parts are skipped. The Coauth profile rejects XOP references in the SOAP structure. It never dereferences a Content-ID or reconstructs binary file content.
- Custom HTTP adapters may still call `Begin`, `Receive` and `Fail` directly. They must enforce the same identity, destination, decoding and cancellation rules. The built-in adapters already perform these calls. Never deliver their results a second time.

## When a request fails

| Signal from the bound endpoint | Disposition | Desktop behavior |
| --- | --- | --- |
| Stale callback | Ignored | Leave the newer exchange untouched, including its clock. |
| Identity or endpoint change | ContextChanged | Suspend. Verify configuration and rebind before continuing. |
| 3xx | RedirectRejected | Never follow with credentials. Verify the canonical destination independently. |
| 401 with verified Bearer insufficient_claims in OAuth mode | ClaimsRequired | Use the host identity library to process the challenge for the approved resource and authority. |
| Other 401 | SignInRequired | Resolve the existing account silently if possible. Offer foreground sign-in if required. |
| 403 with verified MS-OFBA forms challenge in federated mode | FormsRequired | Offer the configured farm flow. Never automatically navigate a header-provided address. |
| Other 403 | Forbidden | Report access denied. Avoid repeated sign-in and permission escalation. |
| 200 and valid shared-session SOAP | Accepted or Expired | Inspect the lease. A late reply cannot revive expired state. |
| HTML login page, invalid SOAP or SOAP fault | Protocol error | Keep the session suspended. Never accept HTML as authentication success. |
| Other HTTP failure | HttpFailure | Inspect the returned status. No automatic replay. |

### Challenge verification

Both verification hooks default to denial. For a 401 in OAuth mode the adapter recognizes a single Bearer challenge with unique quoted fields, `error="insufficient_claims"`, an HTTPS `authorization_uri` and a claims value. In `VerifyClaims` / `verify_claims`, check the authority and tenant against trusted configuration and validate the encoded claims request with the approved identity integration. For a federated 403, `VerifyForms` / `verify_forms` must check the single HTTPS `X-FORMS_BASED_AUTH_REQUIRED` value against the configured farm flow. Malformed, ambiguous or unapproved challenges fall back to ordinary 401 or 403 handling.

Keep verified challenge data inside the host, scoped to this identity and resource. Do not start UI, follow supplied URLs or retry inside a verifier. Handle any interaction separately and rejoin with a fresh correlation ID after resolution. A failed or canceled HTTP call can have an unknown server outcome.

## First tenant validation

Use a disposable document, an authorized test account and a second account without file access. Use a separate, approved read-only probe before issuing any lock request. Join can change shared lock state and must never serve as a sign-in probe. Check that the selected client, audience, delegated grants and Conditional Access policy permit CellStorage. Exercise sign-out during a delayed callback, a compliant device, required interaction and a denied document. With permission, test Join, reconciliation, Refresh and Exit from two real clients and verify expiry and recovery independently. Record only sanitized outcome codes and timings. Keep live payloads and tenant configurations out of this repository.

## Microsoft references

- [Delegated permissions and SharePoint Online](https://learn.microsoft.com/en-us/sharepoint/dev/sp-add-ins-modernize/understanding-aad-and-oauth-for-spo-modern) and [tenant service principals](https://learn.microsoft.com/en-us/entra/identity-platform/app-objects-and-service-principals)
- [MSAL client configuration](https://learn.microsoft.com/en-us/entra/identity-platform/msal-client-application-configuration), [Windows broker](https://learn.microsoft.com/en-us/entra/msal/dotnet/acquiring-tokens/desktop-mobile/wam), [Linux broker](https://learn.microsoft.com/en-us/entra/msal/dotnet/acquiring-tokens/desktop-mobile/linux-dotnet-sdk) and [authorization code flow](https://learn.microsoft.com/en-us/entra/identity-platform/v2-oauth2-auth-code-flow)
- [Claims challenges](https://learn.microsoft.com/en-us/entra/identity-platform/claims-challenge) and [MS-OFBA forms-required response](https://learn.microsoft.com/en-us/openspecs/sharepoint_protocols/ms-ofba/f1043b38-c197-4f01-8b05-5ed834bbc0a1)
