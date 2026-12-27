using System.Security.Cryptography;
using Craft.Fsshttp.Wire;

if (args is ["--live-server-time"]) return await AppProbe.LiveAsync();

if (args is ["roundtrip", var input, var output])
{
    try
    {
        using var stream = File.OpenRead(input);
        if (stream.Length > WireCodec.MaxBytes) throw new WireException(WireError.LimitExceeded, 0);
        var bytes = new byte[(int)stream.Length];
        stream.ReadExactly(bytes);
        File.WriteAllBytes(output, WireCodec.Encode(WireCodec.Decode(bytes)));
        return 0;
    }
    catch (WireException error)
    {
        Console.Error.WriteLine(error.Message);
        return 1;
    }
}
if (args.Length > 1)
{
    Console.Error.WriteLine("Usage: Craft.Fsshttp.Tests [fixtures-directory] | roundtrip INPUT OUTPUT | --live-server-time");
    return 2;
}

var fixturesDirectory = args.Length == 1 ? args[0] :
    Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "../../../../../fixtures"));
CheckFixtures(fixturesDirectory);
CheckCompactIntegers();
CheckFraming();
SessionTests.Run(fixturesDirectory);
SoapTests.Run();
ClientTests.Run(fixturesDirectory);
DelegatedTests.Run(fixturesDirectory);
await TransportTests.RunAsync(fixturesDirectory);
await AppProbe.TestAsync(fixturesDirectory);
Console.WriteLine("C# compact integers, framing, limits and round trips passed.");
return 0;

static void Require(bool condition, string message)
{
    if (!condition) throw new Exception(message);
}

static void Reject(Action operation, WireError? code = null, int? offset = null)
{
    try { operation(); }
    catch (WireException error)
    {
        Require(code is null || code == error.Code, $"Expected {code}, got {error.Message}");
        Require(offset is null || offset == error.Offset, $"Expected offset {offset}, got {error.Message}");
        return;
    }
    throw new Exception("Invalid input accepted.");
}

static void CheckFixtures(string root)
{
    int accepted = 0, rejected = 0;
    foreach (var row in File.ReadLines(Path.Combine(root, "manifest.tsv")).Skip(1))
    {
        var fields = row.Split('\t');
        string name = fields[0];
        var bytes = Convert.FromHexString(fields[4]);
        Require(bytes.Length == int.Parse(fields[2]), $"Length mismatch in {name}");
        string hash = Convert.ToHexString(SHA256.HashData(bytes));
        Require(hash.Equals(fields[3], StringComparison.OrdinalIgnoreCase), $"Digest mismatch in {name}");

        if (fields[1] == "reject")
        {
            Reject(() => WireCodec.Decode(bytes));
            rejected++;
            continue;
        }
        Require(fields[1] == "accept", $"Unexpected outcome for {name}");
        var message = WireCodec.Decode(bytes);
        var expected = File.ReadLines(Path.Combine(root, fields[5])).Skip(1);
        var actual = message.Frames.Select(f =>
            $"{f.Offset}\t{f.Depth}\t{f.Action.ToString().ToLowerInvariant()}\t{f.Type:x3}\t{f.Payload.Length}");
        Require(expected.SequenceEqual(actual), $"Trace mismatch in {name}");
        Require(WireCodec.Encode(message).SequenceEqual(bytes), $"Round trip mismatch in {name}");
        accepted++;
    }
    Require(accepted >= 2 && rejected >= 342, "Fixture set incomplete.");
    Console.WriteLine($"C# fixtures passed: {accepted} valid, {rejected} malformed.");
}

static void CheckCompactIntegers()
{
    var samples = new List<ulong> { 0, 1, ulong.MaxValue };
    for (int width = 1; width <= 7; width++)
    {
        ulong boundary = 1UL << (7 * width);
        samples.Add(boundary - 1);
        samples.Add(boundary);
    }
    foreach (ulong value in samples)
    {
        var bytes = new byte[CompactUInt.MaxBytes];
        int size = CompactUInt.Write(bytes, value);
        Require(CompactUInt.Read(bytes, out var used) == value && used == size, $"Bad uint {value}");
        for (int i = 0; i < size; i++)
            Reject(() => CompactUInt.Read(bytes.AsSpan(0, i), out _), WireError.Truncated);
    }
    foreach (var (hex, value) in new (string, ulong)[]
    {
        ("00", 0), ("03", 1), ("FF", 127), ("0202", 128), ("FEFF", 16383),
        ("040002", 16384), ("800000000000000200", 1UL << 49), ("80FFFFFFFFFFFFFFFF", ulong.MaxValue)
    })
    {
        var bytes = new byte[hex.Length / 2];
        Require(CompactUInt.Write(bytes, value) == bytes.Length && Convert.ToHexString(bytes) == hex, hex);
    }
    foreach (string invalid in new[] { "01", "0600", "800100000000000000" })
        Reject(() => CompactUInt.Read(Convert.FromHexString(invalid), out _), WireError.NonCanonical);
}

static void CheckFraming()
{
    // Independent synthetic response with one opaque status byte and no operations.
    byte[] response = Convert.FromHexString("0E000B009DCF29F33994069B16030200008B01");
    Require(WireCodec.Encode(WireCodec.Decode(response)).SequenceEqual(response), "Response round trip");
    var open = new WireFrame(FrameAction.Open, 0x40, true);
    var end = new WireFrame(FrameAction.End, 0x40, true);
    WireMessage Request(params WireFrame[] frames) => new(13, MessageKind.Request, frames);

    foreach (int length in new[] { 0, 1, 127, 128, 32766, 32767, 32768, 65536 })
    {
        var payload = new byte[length];
        Array.Fill(payload, (byte)0xA5);
        var frames = Request(open, new(FrameAction.Item, 0x10, length > 127, payload), end);
        var bytes = WireCodec.Encode(frames);
        var decoded = WireCodec.Decode(bytes);
        Require(decoded.Frames[1].Payload.Span.SequenceEqual(payload), $"Payload of length {length}");
        Require(WireCodec.Encode(decoded).SequenceEqual(bytes), $"Frame of length {length}");
        Reject(() => WireCodec.Decode(bytes.AsMemory(0, bytes.Length - 1)), WireError.Truncated);
    }

    var prefix = WireCodec.Encode(Request(open, end))[..16];
    Reject(() => WireCodec.Decode((byte[])[.. prefix, 0x82, 0, 0xFE, 0xFF, 3]), WireError.NonCanonical, 20);
    Reject(() => WireCodec.Decode((byte[])[.. prefix, 0x82, 0, 0xFE, 0xFF, 0x80,
        255, 255, 255, 255, 255, 255, 255, 255]), WireError.LimitExceeded, 20);
    Reject(() => WireCodec.Decode((byte[])[.. response, 2]), WireError.TrailingData, response.Length);
    Reject(() => WireCodec.Decode(new byte[WireCodec.MaxBytes + 1]), WireError.LimitExceeded);
    Reject(() => WireCodec.Encode(Request(open, new(FrameAction.Item, 64, false), end)), WireError.InvalidFrame);
    Reject(() => WireCodec.Encode(Request(open, new(FrameAction.Item, 4, false, new byte[128]), end)), WireError.InvalidFrame);
    Reject(() => WireCodec.Encode(Request(open, end with { Type = 0x41 })), WireError.MismatchedEnd, 16);
    Reject(() => WireCodec.Encode(Request(open, end, open, end)), WireError.TrailingData);
    Reject(() => WireCodec.Encode(Request(open with { Type = 0x62 }, end)), WireError.InvalidRoot);
    Reject(() => WireCodec.Encode(Request(Enumerable.Repeat(open, WireCodec.MaxDepth + 1).ToArray())), WireError.LimitExceeded);
    var oversized = new WireFrame[WireCodec.MaxFrames + 1];
    Array.Fill(oversized, new WireFrame(FrameAction.Item, 1, false));
    oversized[0] = open;
    oversized[^1] = end;
    Reject(() => WireCodec.Encode(Request(oversized)), WireError.LimitExceeded);
}
