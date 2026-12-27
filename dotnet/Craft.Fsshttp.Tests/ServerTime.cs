using Craft.Fsshttp;
using System.Globalization;
using System.Text;
using System.Xml;
using System.Xml.Linq;

// MS-FSSHTTP §§2.3.1.17–19 and 3.1.4.7. This probe cannot request a lock or edit a file.
internal static class ServerTime
{
    private static readonly XNamespace Soap = "http://schemas.xmlsoap.org/soap/envelope/";
    private static readonly XNamespace Sp = "http://schemas.microsoft.com/sharepoint/soap/";

    internal static string Request(string documentUrl)
    {
        if (!Uri.TryCreate(documentUrl, UriKind.Absolute, out var uri) ||
            uri.Scheme != "https" || uri.UserInfo.Length != 0 || documentUrl.Length > 8192)
            throw new ArgumentException("Expected a canonical HTTPS file URL.");
        string prefix = uri.GetLeftPart(UriPartial.Authority) + "/";
        if (!documentUrl.StartsWith(prefix, StringComparison.Ordinal) ||
            documentUrl[prefix.Length..].Split('/').Any(UserBinding.InvalidSegment))
            throw new ArgumentException("Invalid file path.");

        var request = new XElement(Sp + "Request", new XAttribute("Url", documentUrl),
            new XAttribute("RequestToken", 1), new XElement(Sp + "SubRequest",
                new XAttribute("Type", "ServerTime"), new XAttribute("SubRequestToken", 1)));
        return new XElement(Soap + "Envelope", new XAttribute(XNamespace.Xmlns + "s", Soap),
            new XElement(Soap + "Body",
                new XElement(Sp + "RequestVersion", new XAttribute("Version", 2), new XAttribute("MinorVersion", 0)),
                new XElement(Sp + "RequestCollection",
                    new XAttribute("CorrelationId", Guid.NewGuid().ToString("B").ToUpperInvariant()), request)))
            .ToString(SaveOptions.DisableFormatting);
    }

    internal static void Validate(string xml)
    {
        Require(xml.Length <= CoauthSoap.MaxXmlBytes && Encoding.UTF8.GetByteCount(xml) <= CoauthSoap.MaxXmlBytes);
        XElement envelope;
        try
        {
            using var reader = XmlReader.Create(new StringReader(xml), new XmlReaderSettings
            {
                DtdProcessing = DtdProcessing.Prohibit,
                XmlResolver = null,
                MaxCharactersInDocument = CoauthSoap.MaxXmlBytes
            });
            envelope = XElement.Load(reader);
        }
        catch (XmlException) { throw new InvalidDataException("Malformed ServerTime XML."); }

        Require(envelope.Name == Soap + "Envelope");
        if (envelope.Element(Soap + "Header") is { } header)
        {
            Children(envelope, Soap + "Header", Soap + "Body");
            Children(header);
        }
        else Children(envelope, Soap + "Body");
        var body = envelope.Element(Soap + "Body")!;
        Children(body, Sp + "ResponseVersion", Sp + "ResponseCollection");
        var version = body.Element(Sp + "ResponseVersion")!;
        Children(version);
        Require((string?)version.Attribute("Version") == "2" && (string?)version.Attribute("MinorVersion") == "0");
        var collection = body.Element(Sp + "ResponseCollection")!;
        Children(collection, Sp + "Response");
        var response = collection.Element(Sp + "Response")!;
        Children(response, Sp + "SubResponse");
        Require((string?)response.Attribute("RequestToken") == "1");
        var sub = response.Element(Sp + "SubResponse")!;
        Children(sub, Sp + "SubResponseData");
        Require((string?)sub.Attribute("SubRequestToken") == "1" &&
            (string?)sub.Attribute("ErrorCode") == "Success" && (string?)sub.Attribute("HResult") == "0");
        var data = sub.Element(Sp + "SubResponseData")!;
        Children(data);
        Require(data.Attributes().All(a => a.IsNamespaceDeclaration || a.Name == "ServerTime") &&
            long.TryParse((string?)data.Attribute("ServerTime"), NumberStyles.None, CultureInfo.InvariantCulture,
                out long ticks) && ticks > 0 && ticks <= DateTime.MaxValue.Ticks);
    }

    private static void Children(XElement element, params XName[] expected) =>
        Require(element.Elements().Select(e => e.Name).SequenceEqual(expected) &&
            element.Nodes().OfType<XText>().All(t => string.IsNullOrWhiteSpace(t.Value)) &&
            (string?)element.Attribute("ErrorCode") is null or "Success" &&
            (string?)element.Attribute("HResult") is null or "0");

    private static void Require(bool condition)
    {
        if (!condition) throw new InvalidDataException("Invalid ServerTime response.");
    }

    internal static void Test(string fixturesDirectory)
    {
        const string url = "https://example.invalid/Shared%20Documents/plan.docx";
        var body = XElement.Parse(Request(url)).Element(Soap + "Body")!;
        Children(body, Sp + "RequestVersion", Sp + "RequestCollection");
        var version = body.Element(Sp + "RequestVersion")!;
        Require((string?)version.Attribute("Version") == "2" && (string?)version.Attribute("MinorVersion") == "0");
        var request = body.Element(Sp + "RequestCollection")!.Elements().Single();
        var sub = request.Elements().Single();
        Require(request.Name == Sp + "Request" && (string?)request.Attribute("Url") == url &&
            (string?)request.Attribute("RequestToken") == "1" &&
            sub.Name == Sp + "SubRequest" && (string?)sub.Attribute("Type") == "ServerTime" &&
            (string?)sub.Attribute("SubRequestToken") == "1" && !sub.Nodes().Any());
        foreach (var bad in new[] { "http://example.invalid/a", "https://a@example.invalid/a",
            url + "?query", url + "/../a", url + "%2f", url + "#fragment" })
        {
            try { Request(bad); }
            catch (ArgumentException) { continue; }
            throw new Exception("Invalid ServerTime URL accepted.");
        }

        string xml = File.ReadAllText(Path.Combine(fixturesDirectory, "soap", "server-time.xml"));
        Validate(xml);
        const string ticks = "638712864000000000";
        foreach (var invalid in new[]
        {
            "<!DOCTYPE envelope>" + xml, xml[..^8], xml + new string(' ', CoauthSoap.MaxXmlBytes),
            xml.Replace(Sp.NamespaceName, "urn:wrong"), xml.Replace("<s:Body>", "<s:Body><s:Fault/>"),
            xml.Replace("MinorVersion=\"0\"", "MinorVersion=\"1\""),
            xml.Replace(" RequestToken=\"1\"", " RequestToken=\"2\""),
            xml.Replace("SubRequestToken", "Missing"), xml.Replace("Success", "SubRequestFail"),
            xml.Replace("HResult=\"0\"", "HResult=\"1\""), xml.Replace("<Response ", "<Response ErrorCode=\"Failed\" "),
            xml.Replace("ServerTime=", "Other="), xml.Replace(ticks, "0"), xml.Replace(ticks, "-1"),
            xml.Replace(ticks, "3155378976000000000"), xml.Replace(ticks, "12x"),
            xml.Replace("</SubResponse>", "<SubResponseData ServerTime=\"1\"/></SubResponse>")
        })
        {
            try { Validate(invalid); }
            catch (InvalidDataException) { continue; }
            throw new Exception("Invalid ServerTime reply accepted.");
        }
    }
}
