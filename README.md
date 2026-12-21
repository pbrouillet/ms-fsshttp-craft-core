# MS-FSSHTTP Craft Core

Shared client primitives for collaborative editing in ArtCraft WordCraft, GridCraft and DeckCraft. Both native libraries expose a document session API and use the same test data.

| Client | Library | Usage and tests |
| --- | --- | --- |
| C# / .NET 8 | [Craft.Fsshttp](dotnet/Craft.Fsshttp) | [Document session](dotnet/Craft.Fsshttp.Tests/ClientTests.cs) |
| Rust | [craft-fsshttp](rust) | [Document session](rust/tests/client.rs) |

**Alpha · offline protocol support.** The client builds and validates SOAP XML for joining, refreshing and leaving a shared session. It tracks participation, rejects stale callbacks and requires the host to reconcile the document after a join or interrupted lease. A separate binary codec handles MS-FSSHTTPB framing. Neither client opens a network connection or modifies files on SharePoint.

## Run the checks

Install the .NET 8 SDK, stable Rust with rustfmt and Clippy, and Python 3.10 or later. From the repository root run

```sh
python3 scripts/check.py
```

This runs both native suites, builds a local NuGet package in `artifacts/` and passes both valid binary messages from one encoder to the other decoder in both directions. The [fixture set](fixtures) covers 344 binary inputs, 19 HTTP authorization outcomes, a shared lease timeline and synthetic XML replies. No account or test tenant is needed.

For a single language, run either command from the root.

```sh
dotnet run --project dotnet/Craft.Fsshttp.Tests -c Release
cargo test --locked --manifest-path rust/Cargo.toml
```

## Integrate an editor

Start with the [desktop authentication guide](docs/desktop-auth.md). Use **DelegatedClient** with the host's existing approved user session. It binds the document to a tenant, account, authentication mode and HTTPS endpoint. It distinguishes claims challenges, forms sign-in and access denial without automatically retrying requests. The core requires no app registration step and contains no OAuth application ID. The host still needs an authorized client or a compatible federated session.

### Low-level session API

Create one `DocumentClient` per open file and signed-in identity. Route its callbacks through one serialized event loop. The editor supplies the canonical HTTPS file URL, a fresh client UUID, an agreed schema lock UUID and a unique correlation UUID per exchange. Keep the schema lock ID consistent among clients with compatible editing semantics. A generic schema ID for all formats has not been validated.

#### C#

Add a project reference to `dotnet/Craft.Fsshttp/Craft.Fsshttp.csproj`. In the application's document controller, build a join request and retain the exchange until its transport callback returns.

```csharp
using Craft.Fsshttp;

var client = new DocumentClient(documentUrl, Guid.NewGuid(), schemaLockId);
var join = client.Begin(Operation.Join, Guid.NewGuid(), sentAtMs);
// Send join.Xml with CoauthSoap.SoapAction via the host transport.
// In the corresponding successful HTTP callback, pass the decoded XML part.
var reply = client.Receive(join, responseXml, receivedAtMs);
var view = client.Inspect(receivedAtMs);
```

#### Rust

Add `craft-fsshttp = { path = "../ms-fsshttp-craft-core/rust" }` under Cargo dependencies for a sibling checkout. The host supplies UUIDs using the type re-exported by `craft_fsshttp::soap`.

```rust
use craft_fsshttp::{client::DocumentClient, session::Operation};

let mut client = DocumentClient::new(document_url, client_id, schema_lock_id);
let join = client.begin(Operation::Join, correlation_id, sent_at_ms)?;
// Send join.xml() with craft_fsshttp::soap::SOAP_ACTION.
// In the corresponding successful HTTP callback, pass the decoded XML part.
let reply = client.receive(&join, response_xml, received_at_ms)?;
let view = client.inspect(received_at_ms)?;
```

### Session rules

1. Use elapsed monotonic milliseconds. Forward only a successful HTTP response's decoded SOAP root part. Handle transport failure, timeout and cancellation with `Fail` / `fail`. A stale response returns null or None. A malformed matching reply suspends the session.
2. On `Reconciling`, compare the remote head with the editor's saved baseline. Resolve any conflict before calling `ConfirmHead` / `confirm_head` with that exchange. The library does not fetch or compare revisions for you.
3. Reinspect before submission. `CanSubmit` only indicates that the local lease and reconciliation checks passed. Server permissions, conditional writes and conflict checks remain necessary. Presence is a point-in-time status, never a list of authors.
4. Schedule a refresh at the reported renewal time, halfway through the requested 3,600-second lease. On sleep or network loss suspend the session. Rejoin using the same client identity and reconcile again. A refresh crossing the prior deadline also requires reconciliation.
5. Exit on close. Every operation uses its own HTTP exchange with tokens local to that envelope. Never route a reply by the token alone.

## Boundaries and next milestones

| Layer | Current scope | Next verification |
| --- | --- | --- |
| Session | Single Coauth subrequest, SOAP 1.1, request/response 2.0, shared lock only, 64 KiB XML cap | Authenticated SharePoint and MTOM transport, canonical URLs, two real clients and lease expiry |
| Binary | Compact unsigned integers, versions 12–14, 16 MiB per message, 100,000 frames, depth 64 | Query Changes, knowledge tracking, partial results and exact reconstruction against an independent download |
| Storage | No server writes | Expected-index checks, ambiguous outcome recovery and conflict preservation before enabling Put Changes |
| Editors | Synthetic DOCX, XLSX and PPTX URL scenarios | WordCraft paragraph operations, GridCraft cell and range edits, DeckCraft slide and shape edits through separate adapters |

The MS-FSSHTTPD generic byte-stream model can report whole-file conflicts even when it transfers only changed objects. Keep document-specific merge rules in the editor adapters. The test URLs exercise the shared session API only. No desktop app, live SharePoint deployment or native Office session has been tested. Server implementation follows client interoperability.

## Protocol references

- [MS-FSSHTTP Coauth request](https://learn.microsoft.com/en-us/openspecs/sharepoint_protocols/ms-fsshttp/49764dab-6d2f-4e5d-bfd7-ae9b3c8cd3dd) and [response](https://learn.microsoft.com/en-us/openspecs/sharepoint_protocols/ms-fsshttp/dea66e87-8cc1-465b-b46b-2b4d446c6e45)
- [MS-FSSHTTPB binary syntax](https://learn.microsoft.com/en-us/openspecs/sharepoint_protocols/ms-fsshttpb/)
- [MS-FSSHTTPD byte-stream model](https://learn.microsoft.com/en-us/openspecs/sharepoint_protocols/ms-fsshttpd/)
- [MS-WORDLFF Word lock persistence](https://learn.microsoft.com/en-us/openspecs/office_file_formats/ms-wordlff/4a49cf15-f4ca-4eb3-8642-7c859846cc42)
