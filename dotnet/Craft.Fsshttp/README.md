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
