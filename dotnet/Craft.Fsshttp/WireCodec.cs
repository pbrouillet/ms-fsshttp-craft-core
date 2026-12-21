using System.Buffers.Binary;

namespace Craft.Fsshttp.Wire;

/// <summary>
/// MS-FSSHTTPB §§2.2.1.5, 2.2.2 and 2.2.3 framing. Operation-specific payloads are opaque.
/// The resource limits below are library policy, independent of server capabilities.
/// </summary>
public static class WireCodec
{
    public const int MaxBytes = 16 * 1024 * 1024;
    public const int MaxFrames = 100_000;
    public const int MaxDepth = 64;
    private const int LargeLength = 32767;
    private const ulong RequestSignature = 0x9B069439F329CF9CUL;
    private const ulong ResponseSignature = 0x9B069439F329CF9DUL;

    /// <summary>
    /// Validate one entire message. Payload slices reference the supplied memory.
    /// Keep that memory immutable and alive while using the decoded frames.
    /// </summary>
    public static WireMessage Decode(ReadOnlyMemory<byte> data)
    {
        if (data.Length > MaxBytes) throw new WireException(WireError.LimitExceeded, 0);
        int pos = 0;
        var version = BinaryPrimitives.ReadUInt16LittleEndian(Take(data, ref pos, 2).Span);
        if (version is < 12 or > 14) throw new WireException(WireError.InvalidVersion, 0);
        var minimum = BinaryPrimitives.ReadUInt16LittleEndian(Take(data, ref pos, 2).Span);
        if (minimum != 11) throw new WireException(WireError.InvalidVersion, 2);
        var kind = BinaryPrimitives.ReadUInt64LittleEndian(Take(data, ref pos, 8).Span) switch
        {
            RequestSignature => MessageKind.Request,
            ResponseSignature => MessageKind.Response,
            _ => throw new WireException(WireError.InvalidSignature, 4)
        };

        var structure = new Structure(kind);
        var frames = new List<WireFrame>();
        while (pos < data.Length)
        {
            if (structure.Closed) throw new WireException(WireError.TrailingData, pos);
            if (frames.Count >= MaxFrames) throw new WireException(WireError.LimitExceeded, pos);
            int offset = pos;
            int format = data.Span[pos] & 3;
            bool wide = (format & 2) != 0;
            uint word = format switch
            {
                1 => Take(data, ref pos, 1).Span[0],
                2 => BinaryPrimitives.ReadUInt32LittleEndian(Take(data, ref pos, 4).Span),
                _ => BinaryPrimitives.ReadUInt16LittleEndian(Take(data, ref pos, 2).Span)
            };

            if ((format & 1) != 0)
            {
                ushort tag = (ushort)(word >> 2);
                int depth = structure.Accept(FrameAction.End, tag, wide, offset);
                frames.Add(new(FrameAction.End, tag, wide, default, offset, depth));
                continue;
            }

            var action = (word & 4) == 0 ? FrameAction.Item : FrameAction.Open;
            ushort type = (ushort)((word >> 3) & (wide ? 0x3FFFu : 0x3Fu));
            ulong length = word >> (wide ? 17 : 9);
            if (wide && length == LargeLength)
            {
                length = CompactUInt.Read(data.Span[pos..], pos, out int used);
                if (length < LargeLength) throw new WireException(WireError.NonCanonical, pos);
                if (length > MaxBytes) throw new WireException(WireError.LimitExceeded, pos);
                pos += used;
            }
            var payload = Take(data, ref pos, (int)length);
            int level = structure.Accept(action, type, wide, offset);
            frames.Add(new(action, type, wide, payload, offset, level));
        }
        structure.Complete(pos);
        return new(version, kind, frames.AsReadOnly());
    }

    /// <summary>Rebuild headers, length fields and payloads from a validated frame sequence.</summary>
    public static byte[] Encode(WireMessage message)
    {
        ArgumentNullException.ThrowIfNull(message);
        ArgumentNullException.ThrowIfNull(message.Frames);
        if (message.Version is < 12 or > 14) throw new WireException(WireError.InvalidVersion, 0);
        if (message.Frames.Count > MaxFrames) throw new WireException(WireError.LimitExceeded, 0);
        var signature = message.Kind switch
        {
            MessageKind.Request => RequestSignature,
            MessageKind.Response => ResponseSignature,
            _ => throw new WireException(WireError.InvalidSignature, 4)
        };

        using var output = new MemoryStream();
        Span<byte> header = stackalloc byte[4 + CompactUInt.MaxBytes];
        BinaryPrimitives.WriteUInt16LittleEndian(header, message.Version);
        BinaryPrimitives.WriteUInt16LittleEndian(header[2..], 11);
        BinaryPrimitives.WriteUInt64LittleEndian(header[4..], signature);
        output.Write(header[..12]);

        var structure = new Structure(message.Kind);
        foreach (var frame in message.Frames)
        {
            int pos = (int)output.Length;
            structure.Accept(frame.Action, frame.Type, frame.Wide, pos);
            int size = frame.Payload.Length;
            if (frame.Type > (frame.Wide ? 0x3FFF : 0x3F) ||
                (!frame.Wide && size > 127) || (frame.Action == FrameAction.End && size != 0))
                throw new WireException(WireError.InvalidFrame, pos);

            int headerLength = WriteHeader(header, frame);
            if (size > MaxBytes - pos - headerLength)
                throw new WireException(WireError.LimitExceeded, pos);
            output.Write(header[..headerLength]);
            output.Write(frame.Payload.Span);
        }
        structure.Complete((int)output.Length);
        return output.ToArray();
    }

    private static int WriteHeader(Span<byte> buffer, WireFrame frame)
    {
        uint word = (uint)frame.Type;
        if (frame.Action == FrameAction.End)
        {
            word = (word << 2) | (frame.Wide ? 3u : 1u);
            BinaryPrimitives.WriteUInt16LittleEndian(buffer, (ushort)word);
            return frame.Wide ? 2 : 1;
        }

        word = (word << 3) | (frame.Action == FrameAction.Open ? 4u : 0u);
        int length = frame.Payload.Length;
        if (!frame.Wide)
        {
            BinaryPrimitives.WriteUInt16LittleEndian(buffer, (ushort)(word | ((uint)length << 9)));
            return 2;
        }
        word |= 2u | ((uint)Math.Min(LargeLength, length) << 17);
        BinaryPrimitives.WriteUInt32LittleEndian(buffer, word);
        return length < LargeLength ? 4 : 4 + CompactUInt.Write(buffer[4..], (ulong)length);
    }

    private static ReadOnlyMemory<byte> Take(ReadOnlyMemory<byte> data, ref int pos, int count)
    {
        if (count > data.Length - pos) throw new WireException(WireError.Truncated, pos);
        var slice = data.Slice(pos, count);
        pos += count;
        return slice;
    }

    // Shared by the reader and writer so both enforce identical nesting and root rules.
    private sealed class Structure(MessageKind kind)
    {
        private readonly ushort[] _open = new ushort[MaxDepth];
        private int _depth;
        private int _count;

        public bool Closed => _depth == 0 && _count > 0;

        public int Accept(FrameAction action, ushort type, bool wide, int offset)
        {
            if (_count++ >= MaxFrames) throw new WireException(WireError.LimitExceeded, offset);
            if (_depth == 0)
            {
                if (_count > 1) throw new WireException(WireError.TrailingData, offset);
                if (!wide || action != FrameAction.Open || type != (kind == MessageKind.Request ? 0x40 : 0x62))
                    throw new WireException(WireError.InvalidRoot, offset);
            }
            if (action == FrameAction.End)
            {
                if (_open[--_depth] != type) throw new WireException(WireError.MismatchedEnd, offset);
                return _depth;
            }
            if (_depth == MaxDepth) throw new WireException(WireError.LimitExceeded, offset);
            int level = _depth;
            if (action == FrameAction.Open) _open[_depth++] = type;
            else if (action != FrameAction.Item) throw new WireException(WireError.InvalidFrame, offset);
            return level;
        }

        public void Complete(int offset)
        {
            if (_depth != 0 || _count == 0) throw new WireException(WireError.Truncated, offset);
        }
    }
}
