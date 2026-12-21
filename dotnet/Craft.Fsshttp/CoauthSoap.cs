using System.Text;
using System.Xml;
using System.Xml.Linq;

namespace Craft.Fsshttp;

/// <summary>A validated response to one Coauth subrequest. Exit can omit the data element.</summary>
public readonly record struct CoauthReply(Presence? Presence, Guid? TransitionId);

/// <summary>
/// MS-FSSHTTP §§2.3.1.5 and 2.3.1.7. Single-operation SOAP 1.1 envelopes, version 2.0.
/// The host binds a response to its original HTTP request and extracts XML from MTOM.
/// Tokens 1 and 1 are local to the envelope, so they cannot correlate separate exchanges.
/// </summary>
public static class CoauthSoap
{
    public const string SoapAction = "http://schemas.microsoft.com/sharepoint/soap/ICellStorages/ExecuteCellStorageRequest";
    public const int MaxXmlBytes = 65_536;
    private static readonly XNamespace Soap = "http://schemas.xmlsoap.org/soap/envelope/";
    private static readonly XNamespace Sp = "http://schemas.microsoft.com/sharepoint/soap/";

    /// <summary>Reuse the client ID for the session, and use a new correlation ID for each exchange.</summary>
    public static string BuildRequest(Operation operation, string documentUrl, Guid clientId,
        Guid schemaLockId, Guid correlationId)
    {
        ArgumentNullException.ThrowIfNull(documentUrl);
        if (documentUrl.Length > MaxXmlBytes ||
            !Uri.TryCreate(documentUrl, UriKind.Absolute, out var url) ||
            url.Scheme != Uri.UriSchemeHttps || url.Host.Length == 0 ||
            url.GetLeftPart(UriPartial.Authority).Contains('@') || documentUrl.Contains('#') || documentUrl.Contains('\\') ||
            documentUrl.Any(c => char.IsWhiteSpace(c) || char.IsControl(c)))
            throw new ArgumentException("Expected an absolute HTTPS document URL without user info or fragment.", nameof(documentUrl));

        if (clientId == Guid.Empty) throw new ArgumentException("Empty client ID.", nameof(clientId));
        if (schemaLockId == Guid.Empty) throw new ArgumentException("Empty schema lock ID.", nameof(schemaLockId));
        if (correlationId == Guid.Empty) throw new ArgumentException("Empty correlation ID.", nameof(correlationId));

        string name = operation switch
        {
            Operation.Join => "JoinCoauthoring",
            Operation.Refresh => "RefreshCoauthoring",
            Operation.Exit => "ExitCoauthoring",
            _ => throw new ArgumentOutOfRangeException(nameof(operation))
        };
        var data = new XElement(Sp + "SubRequestData",
            new XAttribute("CoauthRequestType", name),
            new XAttribute("SchemaLockID", schemaLockId.ToString("D").ToUpperInvariant()),
            new XAttribute("ClientID", clientId.ToString("B").ToUpperInvariant()));
        if (operation != Operation.Exit) data.Add(new XAttribute("Timeout", Session.TimeoutSeconds));
        if (operation == Operation.Join) data.Add(new XAttribute("AllowFallbackToExclusive", false));

        var request = new XElement(Sp + "Request",
            new XAttribute("Url", XmlConvert.VerifyXmlChars(documentUrl)),
            new XAttribute("RequestToken", 1),
            new XElement(Sp + "SubRequest",
                new XAttribute("Type", "Coauth"), new XAttribute("SubRequestToken", 1), data));
        var envelope = new XElement(Soap + "Envelope", new XAttribute(XNamespace.Xmlns + "s", Soap),
            new XElement(Soap + "Body",
                new XElement(Sp + "RequestVersion", new XAttribute("Version", 2), new XAttribute("MinorVersion", 0)),
                new XElement(Sp + "RequestCollection",
                    new XAttribute("CorrelationId", correlationId.ToString("B").ToUpperInvariant()), request)));
        string xml = envelope.ToString(SaveOptions.DisableFormatting);
        if (Encoding.UTF8.GetByteCount(xml) > MaxXmlBytes)
            throw new ArgumentException("SOAP request too large.", nameof(documentUrl));
        return xml;
    }

    /// <exception cref="InvalidDataException">Malformed XML, unsupported response, fault or rejection.</exception>
    public static CoauthReply ParseResponse(Operation operation, string xml)
    {
        ArgumentNullException.ThrowIfNull(xml);
        if (!Enum.IsDefined(operation)) throw new ArgumentOutOfRangeException(nameof(operation));
        Require(xml.Length <= MaxXmlBytes && Encoding.UTF8.GetByteCount(xml) <= MaxXmlBytes, "SOAP response too large.");

        XElement envelope;
        try
        {
            using var reader = XmlReader.Create(new StringReader(xml), new XmlReaderSettings
            {
                DtdProcessing = DtdProcessing.Prohibit,
                XmlResolver = null,
                MaxCharactersInDocument = MaxXmlBytes
            });
            envelope = XElement.Load(reader);
        }
        catch (XmlException ex)
        {
            throw new InvalidDataException("Malformed SOAP XML.", ex);
        }

        Require(envelope.Name == Soap + "Envelope", "Expected SOAP 1.1.");
        if (envelope.Element(Soap + "Header") is { } header)
        {
            Children(envelope, Soap + "Header", Soap + "Body");
            Children(header);
        }
        else Children(envelope, Soap + "Body");

        var body = envelope.Element(Soap + "Body")!;
        Require(body.Element(Soap + "Fault") is null, "SOAP fault.");
        Children(body, Sp + "ResponseVersion", Sp + "ResponseCollection");
        var version = body.Element(Sp + "ResponseVersion")!;
        Children(version);
        Expect(version, "Version", "2");
        Expect(version, "MinorVersion", "0");

        var collection = body.Element(Sp + "ResponseCollection")!;
        Children(collection, Sp + "Response");
        var response = collection.Element(Sp + "Response")!;
        Expect(response, "RequestToken", "1");
        Children(response, Sp + "SubResponse");
        var sub = response.Element(Sp + "SubResponse")!;
        Expect(sub, "SubRequestToken", "1");
        Expect(sub, "ErrorCode", "Success");

        if (operation == Operation.Exit && sub.Element(Sp + "SubResponseData") is null)
        {
            Children(sub);
            return new(null, null);
        }
        Children(sub, Sp + "SubResponseData");
        var data = sub.Element(Sp + "SubResponseData")!;
        Children(data);
        Guid? transitionId = null;
        if (data.Attribute("TransitionID") is { } transition)
        {
            Require(transition.Value.Length is 36 or 38, "Invalid TransitionID length.");
            Require((Guid.TryParseExact(transition.Value, "D", out var id) ||
                     Guid.TryParseExact(transition.Value, "B", out id)) && id != Guid.Empty,
                     "Invalid TransitionID.");
            transitionId = id;
        }
        Require(operation != Operation.Join || transitionId.HasValue, "Missing TransitionID.");
        if (operation == Operation.Exit)
        {
            Require(data.Attribute("LockType") is null && data.Attribute("CoauthStatus") is null,
                "Unexpected lease on exit.");
            return new(null, transitionId);
        }

        Expect(data, "LockType", "SchemaLock");
        Presence presence = (string?)data.Attribute("CoauthStatus") switch
        {
            "Alone" => Presence.Alone,
            "Coauthoring" => Presence.Coauthoring,
            _ => throw new InvalidDataException("Missing or unsupported CoauthStatus.")
        };
        return new(presence, transitionId);
    }

    // Reject duplicate token matches, injected sibling results and data hidden in mixed content.
    private static void Children(XElement element, params XName[] expected)
    {
        Require(element.Elements().Select(e => e.Name).SequenceEqual(expected) &&
            element.Nodes().OfType<XText>().All(t => string.IsNullOrWhiteSpace(t.Value)),
            $"Unexpected structure in {element.Name.LocalName}.");
        if (element.Attribute("ErrorCode") is { } code)
            Require(code.Value == "Success", $"Server rejected {element.Name.LocalName}.");
        if (element.Attribute("HResult") is { } hr)
            Require(hr.Value == "0", $"Failed HRESULT in {element.Name.LocalName}.");
    }

    private static void Expect(XElement element, string attribute, string value) =>
        Require((string?)element.Attribute(attribute) == value, $"Missing or invalid {attribute}.");

    private static void Require(bool condition, string message)
    {
        if (!condition) throw new InvalidDataException(message);
    }
}
