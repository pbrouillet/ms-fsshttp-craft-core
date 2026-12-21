namespace Craft.Fsshttp.Wire;

public enum WireError
{
    Truncated, InvalidVersion, InvalidSignature, InvalidRoot, InvalidFrame,
    NonCanonical, MismatchedEnd, TrailingData, LimitExceeded
}

public sealed class WireException(WireError code, int offset)
    : FormatException($"{code} at byte {offset}.")
{
    public WireError Code { get; } = code;
    public int Offset { get; } = offset;
}

public enum MessageKind { Request, Response }
public enum FrameAction { Open, Item, End }

/// <summary>
/// One stream object header plus its immediate payload. A wide header uses a 14-bit type.
/// Offset and depth are decoder diagnostics and are recalculated when writing.
/// </summary>
public readonly record struct WireFrame(
    FrameAction Action,
    ushort Type,
    bool Wide,
    ReadOnlyMemory<byte> Payload = default,
    int Offset = -1,
    int Depth = -1);

/// <summary>Complete MS-FSSHTTPB message in stream order, with opaque operation bodies.</summary>
public sealed record WireMessage(ushort Version, MessageKind Kind, IReadOnlyList<WireFrame> Frames);
