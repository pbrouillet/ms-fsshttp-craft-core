# Desktop sign-in for WordCraft, GridCraft and DeckCraft

**Deployment goal** — An end user with an account in the target tenant can open a document without creating an app registration. Each desktop host supplies an existing, approved delegated authentication context. Neither library creates an Entra application, asks for a password, or stores credentials.

**Current scope** — The libraries implement the binding of an exchange to a signed-in context and the response policy. They do not perform sign-in, send HTTP, parse authentication headers, or determine whether a tenant accepts the protocol. The editor must connect a trusted identity provider and HTTP adapter. None of the offline tests establishes that a given SharePoint deployment accepts a particular OAuth token for CellStorage.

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
2. Select an approved account in the target tenant. Use opaque, stable tenant and account identifiers from the trusted provider. Avoid email addresses as identity keys. For a farm use the configured realm and stable user identity. Bind the host's HTTP handler and token cache to the same context.
3. Build a UserBinding and one DelegatedClient per document and user. Check the current binding independently at dispatch and on the corresponding callback. Never echo the expected binding blindly. Acquire credentials before starting the lease clock.
4. Send only to the binding's exact Endpoint via the host transport. Disable automatic redirects before attaching credentials. For OAuth request the approved SharePoint resource, not a Graph token or ID token. Keep tokens opaque. For federation use an isolated, approved session. A post-response URI check cannot prevent credentials from leaking on a previously followed redirect.
5. The host handles MTOM, extraction and size limits. Pass the original exchange, actual endpoint, HTTP status, trusted challenge classification and decoded SOAP XML to Receive. Keep raw claims, login URLs, authorization headers and cookies in the host. Call Fail on cancellation or transport loss and Suspend before disposing the account context.
6. After a successful join, reconcile the local baseline with the remote revision before confirming the head. CanSubmit is a local lease signal only. Never infer server authorization from it. On user change discard the binding and instantiate a fresh client. Isolate offline drafts and checkpoints by tenant, account, file and partition.

The current binding accepts a canonical lowercase DNS name over HTTPS, an optional nondefault port, and an optional web path. Use ASCII unreserved characters or percent-encoded path data such as `%20`. Queries, fragments, dot segments, encoded separators and ambiguous escaping are rejected. The document must have the same origin. The host must additionally authorize the specific site and file. This restricted profile is intentionally narrower than all possible SharePoint URLs.

### C# host wiring

```csharp
using Craft.Fsshttp;

var binding = new UserBinding(tenantId, accountKey, approvedWeb, AuthMode.DelegatedOAuth);
var client = new DelegatedClient(binding, fileUrl, Guid.NewGuid(), schemaLockId);
var join = client.Begin(Operation.Join, Guid.NewGuid(), activeAtSend, sentAtMs);
// Host sends join.Xml only to binding.Endpoint with CoauthSoap.SoapAction.
// On the serialized callback, pass the current user and actual response metadata.
var result = client.Receive(join, activeAtReply, actualEndpoint, status, challenge, soapXml, nowMs);
```

### Rust host wiring

```rust
use craft_fsshttp::{
    delegated::{AuthMode, DelegatedClient, HttpReply, UserBinding},
    session::Operation,
};

let binding = UserBinding::new(tenant, account, approved_web, AuthMode::DelegatedOAuth)?;
let mut client = DelegatedClient::new(binding, file_url, session_id, schema_lock_id)?;
let join = client.begin(Operation::Join, correlation_id, &active_at_send, sent_at_ms)?;
// Host sends join.xml() to client.binding().endpoint() using soap::SOAP_ACTION.
let reply = HttpReply { actual_endpoint, status, challenge, xml: soap_xml };
let outcome = client.receive(&join, &active_at_reply, reply, now_ms)?;
```

See the executable [C# tests](../dotnet/Craft.Fsshttp.Tests/DelegatedTests.cs), [Rust tests](../rust/tests/delegated.rs) and [shared HTTP cases](../fixtures/authorization.tsv).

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
| Other HTTP failure | HttpFailure | The host retains status and retry metadata. No automatic replay. |

The host classifies challenges with a trusted parser in the correct mode. After resolving a challenge, start a new join with a fresh correlation ID and reconcile again. Background refresh never opens a popup or automatically repeats a mutation.

## First tenant validation

Use a disposable document, an authorized test account and a second account without file access. Verify a read-only probe before issuing any lock request. Check that the selected client, audience, delegated grants and Conditional Access policy permit CellStorage. Exercise sign-out during a delayed callback, a compliant device, required interaction and a denied document. Record only sanitized outcome codes and timings. Keep live payloads and tenant configurations out of this repository.

## Microsoft references

- [Delegated permissions and SharePoint Online](https://learn.microsoft.com/en-us/sharepoint/dev/sp-add-ins-modernize/understanding-aad-and-oauth-for-spo-modern) and [tenant service principals](https://learn.microsoft.com/en-us/entra/identity-platform/app-objects-and-service-principals)
- [MSAL client configuration](https://learn.microsoft.com/en-us/entra/identity-platform/msal-client-application-configuration), [Windows broker](https://learn.microsoft.com/en-us/entra/msal/dotnet/acquiring-tokens/desktop-mobile/wam), [Linux broker](https://learn.microsoft.com/en-us/entra/msal/dotnet/acquiring-tokens/desktop-mobile/linux-dotnet-sdk) and [authorization code flow](https://learn.microsoft.com/en-us/entra/identity-platform/v2-oauth2-auth-code-flow)
- [Claims challenges](https://learn.microsoft.com/en-us/entra/identity-platform/claims-challenge) and [MS-OFBA forms-required response](https://learn.microsoft.com/en-us/openspecs/sharepoint_protocols/ms-ofba/f1043b38-c197-4f01-8b05-5ed834bbc0a1)
