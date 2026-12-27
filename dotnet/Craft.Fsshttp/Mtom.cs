using System.Net.Http.Headers;
using System.Text;

namespace Craft.Fsshttp;

/// <summary>Bounded SOAP 1.1 subset. Only the selected root is decoded as text.</summary>
internal static class Mtom
{
    private const int MaxBody = 1024 * 1024;
    private const int MaxHeaders = 8192;
    private const int MaxParts = 16;
    private static readonly UTF8Encoding Utf8 = new(false, true);

    internal static HttpContent Encode(string xml)
    {
        if (Utf8.GetByteCount(xml) > CoauthSoap.MaxXmlBytes) throw Invalid();
        string boundary = $"uuid:{Guid.NewGuid():D}";
        const string id = "<root@craft.invalid>";
        var content = new ByteArrayContent(Utf8.GetBytes(
            $"--{boundary}\r\n" +
            "Content-Type: application/xop+xml; charset=utf-8; type=\"text/xml\"\r\n" +
            "Content-Transfer-Encoding: 8bit\r\n" +
            $"Content-ID: {id}\r\n\r\n{xml}\r\n--{boundary}--\r\n"));
        content.Headers.ContentType = MediaTypeHeaderValue.Parse(
            $"multipart/related; boundary=\"{boundary}\"; type=\"application/xop+xml\"; " +
            $"start=\"{id}\"; start-info=\"text/xml\"");
        return content;
    }

    internal static async Task<string> ReadAsync(HttpContent content, CancellationToken token)
    {
        var headers = content.Headers.NonValidated;
        if (!headers.TryGetValues("Content-Type", out var types) || types.Count != 1 ||
            headers.TryGetValues("Content-Encoding", out var enc) &&
                (enc.Count != 1 || !Matches(enc.Single(), "identity"))) throw Invalid();
        var type = ParseType(types.Single());
        bool plain = Matches(type.MediaType, "text/xml");
        if (!plain && !Matches(type.MediaType, "multipart/related")) throw Invalid();
        int cap = plain ? CoauthSoap.MaxXmlBytes : MaxBody;
        long length = content.Headers.ContentLength ?? cap;
        if (length < 0 || length > cap) throw Invalid();

        // Read one byte past the budget to detect overflow even with chunked transfer.
        var bytes = new byte[length + 1];
        using var stream = await content.ReadAsStreamAsync(token);
        int size = 0;
        while (true)
        {
            int read = await stream.ReadAsync(bytes.AsMemory(size), token);
            if (read == 0) break;
            size += read;
            if (size > length) throw Invalid();
        }
        return plain ? Xml(bytes.AsSpan(0, size)) : Decode(type, bytes.AsSpan(0, size));
    }

    private static string Decode(MediaTypeHeaderValue type, ReadOnlySpan<byte> body)
    {
        var boundary = Parameter(type, "boundary");
        var start = Parameter(type, "start");
        if (!Matches(Parameter(type, "type"), "application/xop+xml") ||
            !Matches(Parameter(type, "start-info") ?? "text/xml", "text/xml") ||
            boundary is not { Length: > 0 and <= 70 } || boundary.EndsWith(' ') ||
            !boundary.All(c => char.IsAsciiLetterOrDigit(c) || "'()+_,-./:=? ".Contains(c)))
            throw Invalid();

        var delimiter = Encoding.ASCII.GetBytes("\r\n--" + boundary);
        if (body.StartsWith("\r\n"u8)) body = body[2..];
        if (!body.StartsWith(delimiter.AsSpan(2))) throw Invalid();
        body = body[(delimiter.Length - 2)..];

        var ids = new HashSet<string>(StringComparer.Ordinal);
        string? xml = null;
        int parts = 0;
        while (body.StartsWith("\r\n"u8))
        {
            if (++parts > MaxParts) throw Invalid();
            body = body[2..];
            int end = body[..Math.Min(body.Length, MaxHeaders + 4)].IndexOf("\r\n\r\n"u8);
            if (end < 0) throw Invalid();
            var headers = ParseHeaders(body[..end]);
            body = body[(end + 4)..];
            int length = FindDelimiter(body, delimiter);
            var part = body[..length];
            body = body[(length + delimiter.Length)..];

            if (!headers.TryGetValue("Content-ID", out var id) || id.Length < 3 ||
                id[0] != '<' || id[^1] != '>' ||
                id[1..^1].Any(c => c is < '!' or > '~' or '<' or '>') || !ids.Add(id) ||
                !headers.TryGetValue("Content-Type", out var media) ||
                !headers.TryGetValue("Content-Transfer-Encoding", out var transfer) ||
                headers.ContainsKey("Content-Encoding")) throw Invalid();
            var partType = ParseType(media);
            if (start is null ? parts == 1 : start == id)
            {
                if (!Matches(partType.MediaType, "application/xop+xml") ||
                    !Matches(Parameter(partType, "type"), "text/xml") ||
                    !(Matches(transfer, "8bit") || Matches(transfer, "binary"))) throw Invalid();
                xml = Xml(part);
            }
            else if (!Matches(partType.MediaType, "application/octet-stream") ||
                     !Matches(transfer, "binary")) throw Invalid();
        }

        if (!(body.SequenceEqual("--"u8) || body.SequenceEqual("--\r\n"u8))) throw Invalid();
        return xml ?? throw Invalid();
    }

    // Only whole boundary lines delimit parts. A near match may occur inside binary data.
    private static int FindDelimiter(ReadOnlySpan<byte> data, ReadOnlySpan<byte> delimiter)
    {
        int position = 0;
        while (position < data.Length)
        {
            int offset = data[position..].IndexOf(delimiter);
            if (offset < 0) break;
            position += offset;
            var suffix = data[(position + delimiter.Length)..];
            if (suffix.StartsWith("\r\n"u8) || suffix.SequenceEqual("--"u8) ||
                suffix.StartsWith("--\r\n"u8)) return position;
            position += delimiter.Length;
        }
        throw Invalid();
    }

    private static Dictionary<string, string> ParseHeaders(ReadOnlySpan<byte> data)
    {
        foreach (byte value in data)
            if (value > 126) throw Invalid();
        var result = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var line in Encoding.ASCII.GetString(data).Split("\r\n"))
        {
            int colon = line.IndexOf(':');
            if (colon < 1 || line.Any(c => c < ' ' && c != '\t') ||
                !line[..colon].All(HttpSyntax.IsToken) ||
                !result.TryAdd(line[..colon], line[(colon + 1)..].Trim(' ', '\t'))) throw Invalid();
        }
        return result;
    }

    private static MediaTypeHeaderValue ParseType(string value)
    {
        if (value.Length > MaxHeaders || value.Any(c => c is < ' ' and not '\t' or > '~' or '\\') ||
            !MediaTypeHeaderValue.TryParse(value, out var type)) throw Invalid();
        var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var field in type.Parameters)
            if (string.IsNullOrEmpty(field.Value) || field.Value == "\"\"" || !names.Add(field.Name))
                throw Invalid();
        if (!Matches(Parameter(type, "charset") ?? "utf-8", "utf-8")) throw Invalid();
        return type;
    }

    private static string? Parameter(MediaTypeHeaderValue type, string key)
    {
        var value = type.Parameters.FirstOrDefault(p => Matches(p.Name, key))?.Value;
        return value is ['"', .., '"'] ? value[1..^1] : value;
    }

    private static bool Matches(string? left, string right) =>
        string.Equals(left, right, StringComparison.OrdinalIgnoreCase);

    private static string Xml(ReadOnlySpan<byte> data)
    {
        if (data.Length > CoauthSoap.MaxXmlBytes) throw Invalid();
        if (data.StartsWith(Encoding.UTF8.Preamble)) data = data[Encoding.UTF8.Preamble.Length..];
        try { return Utf8.GetString(data); }
        catch (DecoderFallbackException) { throw Invalid(); }
    }

    private static InvalidDataException Invalid() => new("Invalid or unsupported SOAP/MTOM response.");
}
