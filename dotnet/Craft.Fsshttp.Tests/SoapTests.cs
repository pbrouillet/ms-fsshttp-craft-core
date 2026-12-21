using Craft.Fsshttp;
using System.Xml.Linq;

internal static class SoapTests
{
    private static readonly XNamespace Soap = "http://schemas.xmlsoap.org/soap/envelope/";
    private static readonly XNamespace Sp = "http://schemas.microsoft.com/sharepoint/soap/";
    private const string Url = "https://example.invalid/docs/file%20A.docx?one=1&two=2";
    private static readonly Guid Client = Guid.Parse("73e50318-9002-4c9f-bd34-d03fb70f7bcf");
    private static readonly Guid Schema = Guid.Parse("15e365d6-79e6-4402-8798-e6b1729d43bf");
    private static readonly Guid Correlation = Guid.Parse("eeb29b93-dad4-4401-b2c5-ec578cd24451");
    private static readonly Guid Transition = Guid.Parse("600ce272-068f-4bd7-a1fb-4ac10c54386c");
    private const string Shared = "LockType=\"SchemaLock\" CoauthStatus=\"Alone\"";

    public static void Run()
    {
        foreach (var op in Enum.GetValues<Operation>())
        {
            var xml = CoauthSoap.BuildRequest(op, Url, Client, Schema, Correlation);
            var envelope = XElement.Parse(xml);
            Check(envelope.Name == Soap + "Envelope");
            var body = envelope.Elements().Single(e => e.Name == Soap + "Body");
            var version = body.Element(Sp + "RequestVersion")!;
            Check((string?)version.Attribute("Version") == "2" && (string?)version.Attribute("MinorVersion") == "0");
            var collection = body.Element(Sp + "RequestCollection")!;
            Check((Guid?)collection.Attribute("CorrelationId") == Correlation);
            var request = collection.Elements().Single();
            Check(request.Name == Sp + "Request" && (string?)request.Attribute("Url") == Url);
            Check((string?)request.Attribute("RequestToken") == "1");
            var sub = request.Elements().Single();
            Check(sub.Name == Sp + "SubRequest" && (string?)sub.Attribute("Type") == "Coauth");
            Check((string?)sub.Attribute("SubRequestToken") == "1");
            var data = sub.Elements().Single();
            Check(data.Name == Sp + "SubRequestData");
            Check((string?)data.Attribute("CoauthRequestType") == op + "Coauthoring");
            Check((Guid?)data.Attribute("ClientID") == Client && (Guid?)data.Attribute("SchemaLockID") == Schema);
            Check((int?)data.Attribute("Timeout") == (op == Operation.Exit ? null : 3600));
            Check((bool?)data.Attribute("AllowFallbackToExclusive") == (op == Operation.Join ? false : null));
            Check(data.Attribute("ExclusiveLockID") is null);
        }

        foreach (string bad in new[] { "http://example.invalid/file", "file.docx", Url + "#id", Url + " x",
            Url + "\n", Url + "\\bad", "https://id@example.invalid/", "https://@example.invalid/", Url + new string('x', 65_536) })
            Reject<ArgumentException>(() => CoauthSoap.BuildRequest(Operation.Join, bad, Client, Schema, Correlation));
        Reject<ArgumentException>(() => CoauthSoap.BuildRequest(Operation.Join, Url, Guid.Empty, Schema, Correlation));
        Reject<ArgumentException>(() => CoauthSoap.BuildRequest(Operation.Join, Url, Client, Guid.Empty, Correlation));
        Reject<ArgumentException>(() => CoauthSoap.BuildRequest(Operation.Join, Url, Client, Schema, Guid.Empty));

        string dataXml = $"<SubResponseData {Shared} TransitionID=\"{Transition:D}\"/>";
        string join = Reply(dataXml);
        Check(CoauthSoap.ParseResponse(Operation.Join, join) == new CoauthReply(Presence.Alone, Transition));
        string refresh = Reply($"<SubResponseData {Shared}/>").Replace("Alone", "Coauthoring");
        Check(CoauthSoap.ParseResponse(Operation.Refresh, refresh) == new CoauthReply(Presence.Coauthoring, null));
        Check(CoauthSoap.ParseResponse(Operation.Exit, Reply("")) == new CoauthReply(null, null));
        Check(CoauthSoap.ParseResponse(Operation.Exit, Reply("<SubResponseData/>")) == new CoauthReply(null, null));
        Reject<InvalidDataException>(() => CoauthSoap.ParseResponse(Operation.Exit, join));

        foreach (string invalid in new[]
        {
            "", join[..^8], join + "<other/>", join + new string(' ', CoauthSoap.MaxXmlBytes),
            "<!DOCTYPE envelope>" + join, join.Replace("MinorVersion=\"0\"", "MinorVersion=\"2\""),
            join.Replace("RequestToken=\"1\"", "RequestToken=\"2\""), join.Replace("SubRequestToken", "Token"),
            join.Replace("HResult=\"0\"", "HResult=\"1\""), join.Replace("Success", "InvalidArgument"),
            join.Replace(" ErrorCode=\"Success\"", ""), join.Replace("<Response ", "<Response ErrorCode=\"Failed\" "),
            join.Replace("Alone", "Unknown"), join.Replace("SchemaLock", "ExclusiveLock"), refresh, Reply(""),
            join.Replace(Transition.ToString(), Guid.Empty.ToString()), join.Replace(Transition.ToString(), "abc"),
            Reply(dataXml + dataXml), Reply(dataXml + "oops"), Reply(dataXml + "<Extra/>"),
            join.Replace("</SubResponse>", "</SubResponse><SubResponse SubRequestToken=\"1\" ErrorCode=\"Success\"/>"),
            join.Replace("<s:Body>", "<s:Body><s:Fault/>"), join.Replace("s:Header/", "s:Header><x/></s:Header"),
            join.Replace(Sp.NamespaceName, "urn:wrong")
        })
            Reject<InvalidDataException>(() => CoauthSoap.ParseResponse(Operation.Join, invalid));
        Console.WriteLine("C# Coauth SOAP requests, responses and rejection paths passed.");
    }

    private static string Reply(string data) => $"""
        <s:Envelope xmlns:s="{Soap}" xmlns="{Sp}">
          <s:Header/>
          <s:Body>
            <ResponseVersion Version="2" MinorVersion="0"/>
            <ResponseCollection WebUrl="https://example.invalid">
              <Response RequestToken="1">
                <SubResponse SubRequestToken="1" ErrorCode="Success" HResult="0">{data}</SubResponse>
              </Response>
            </ResponseCollection>
          </s:Body>
        </s:Envelope>
        """;

    private static void Check(bool success)
    {
        if (!success) throw new Exception("Unexpected SOAP result.");
    }

    private static void Reject<T>(Action action) where T : Exception
    {
        try { action(); }
        catch (T) { return; }
        throw new Exception($"Expected {typeof(T).Name}.");
    }
}
