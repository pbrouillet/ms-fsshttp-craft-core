# Craft.Fsshttp

.NET 8 client primitives for ArtCraft's WordCraft, GridCraft and DeckCraft. The wire API reads one decoded MS-FSSHTTPB Cell message per call.

```csharp
using Craft.Fsshttp.Wire;

var message = WireCodec.Decode(cellBytes);
foreach (var frame in message.Frames)
    Console.WriteLine($"{frame.Offset} {frame.Action} 0x{frame.Type:x3} {frame.Payload.Length}");
byte[] encoded = WireCodec.Encode(message);
```

Frames borrow the input buffer. Keep its contents unchanged until finished. Payloads are opaque. Successful decoding only verifies framing. A malformed message throws WireException with a code and byte offset. This profile caps a message at 16 MiB, 100,000 frames and 64 levels.

## Authenticated Coauth preview

Use an existing, approved delegated SharePoint integration or isolated farm session.
The host implements `IApprovedAuthenticationProvider` and verifies the selected account,
web and file. No customer app registration, client ID or sign-in UI is built into this package.

```csharp
using Craft.Fsshttp;

var binding = new UserBinding(tenant, account, approvedWeb, AuthMode.DelegatedOAuth);
var client = new DelegatedClient(binding, documentUrl, Guid.NewGuid(), schemaLockId);
using var transport = new CoauthTransport(provider);
var join = await transport.SendAsync(client, Operation.Join, Guid.NewGuid(), cancellationToken);
```

Serialize operations per document. Use `transport.NowMs` for inspection and confirmation.
After an accepted join, reconcile the document and call `ConfirmHead` with `join.Exchange`
and a fresh active binding. A failed operation never triggers an automatic sign-in or replay.
The mock HTTPS suite tests the SOAP 1.1 MTOM profile. Live SharePoint interoperability
and tenant permissions remain unverified. See the repository's desktop authentication guide.
