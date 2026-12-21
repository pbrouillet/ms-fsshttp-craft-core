using System.Buffers.Binary;
using System.Numerics;

namespace Craft.Fsshttp.Wire;

/// <summary>MS-FSSHTTPB §2.2.1.1 variable-width unsigned integer.</summary>
public static class CompactUInt
{
    public const int MaxBytes = 9;

    public static int EncodedLength(ulong value)
    {
        if (value == 0) return 1;
        int bits = BitOperations.Log2(value) + 1;
        return bits > 49 ? MaxBytes : (bits + 6) / 7;
    }

    /// <summary>Write a canonical value and return the number of bytes written.</summary>
    public static int Write(Span<byte> destination, ulong value)
    {
        int length = EncodedLength(value);
        if (destination.Length < length)
            throw new ArgumentException("Insufficient space for compact integer.", nameof(destination));

        if (value == 0)
        {
            destination[0] = 0;
        }
        else if (length == MaxBytes)
        {
            destination[0] = 0x80;
            BinaryPrimitives.WriteUInt64LittleEndian(destination[1..], value);
        }
        else
        {
            // The first set bit terminates the width tag. The remaining bits hold the value.
            ulong word = (value << length) | (1UL << (length - 1));
            for (int i = 0; i < length; i++, word >>= 8)
                destination[i] = (byte)(word & 0xFF);
        }
        return length;
    }

    /// <summary>Read one integer from the beginning of a buffer. Reject overlong forms.</summary>
    public static ulong Read(ReadOnlySpan<byte> source, out int consumed) => Read(source, 0, out consumed);

    internal static ulong Read(ReadOnlySpan<byte> source, int offset, out int consumed)
    {
        if (source.IsEmpty) throw new WireException(WireError.Truncated, offset);
        if (source[0] == 0)
        {
            consumed = 1;
            return 0;
        }

        consumed = source[0] == 0x80 ? MaxBytes : BitOperations.TrailingZeroCount((uint)source[0]) + 1;
        if (source.Length < consumed) throw new WireException(WireError.Truncated, offset);

        ulong value = 0;
        if (consumed == MaxBytes)
            value = BinaryPrimitives.ReadUInt64LittleEndian(source[1..]);
        else
        {
            for (int i = consumed - 1; i >= 0; i--)
                value = (value << 8) | source[i];
            value >>= consumed;
        }

        if (value == 0 || EncodedLength(value) != consumed)
            throw new WireException(WireError.NonCanonical, offset);
        return value;
    }
}
