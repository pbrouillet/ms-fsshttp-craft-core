using Craft.Fsshttp;
using System.Net.Http.Headers;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

// Test harness only. An application token has no signed-in user and never enters DelegatedClient.
internal static class AppProbe
{
    private enum Result
    {
        TokenRejected, TokenRedirect, InvalidToken, Denied, UnsupportedAppOnly, Redirect, ProtocolError,
        ServerTime, HttpFailure
    }

    private static HttpClient Client(X509Certificate2? mockRoot = null)
    {
        var handler = new SocketsHttpHandler
        {
            // Loopback stays direct. Only the opt-in lab probe honors the system proxy.
            AllowAutoRedirect = false, UseCookies = false, UseProxy = mockRoot is null, MaxResponseHeadersLength = 64
        };
        if (mockRoot is not null)
        {
            handler.SslOptions.CertificateChainPolicy = new X509ChainPolicy
            {
                TrustMode = X509ChainTrustMode.CustomRootTrust,
                CustomTrustStore = { mockRoot },
                DisableCertificateDownloads = true,
                RevocationMode = X509RevocationMode.NoCheck
            };
        }
        // Only the issuer response is buffered. The MTOM reader limits the SOAP body separately.
        return new HttpClient(handler) { MaxResponseContentBufferSize = 65536 };
    }

    private static string? ReadToken(byte[] json)
    {
        try
        {
            using var doc = JsonDocument.Parse(json);
            var obj = doc.RootElement;
            if (obj.ValueKind != JsonValueKind.Object ||
                obj.EnumerateObject().GroupBy(p => p.Name).Any(group => group.Count() > 1) ||
                !obj.TryGetProperty("token_type", out var type) || type.ValueKind != JsonValueKind.String ||
                !string.Equals(type.GetString(), "Bearer", StringComparison.OrdinalIgnoreCase) ||
                !obj.TryGetProperty("expires_in", out var lifetime) || lifetime.ValueKind != JsonValueKind.Number ||
                !lifetime.TryGetInt64(out long seconds) || seconds <= 0 ||
                !obj.TryGetProperty("access_token", out var value) || value.ValueKind != JsonValueKind.String)
                return null;
            var token = value.GetString()!;
            var data = token.TrimEnd('=');
            return token.Length <= 8192 && data.Length != 0 &&
                data.All(c => char.IsAsciiLetterOrDigit(c) || "-._~+/".Contains(c)) ? token : null;
        }
        catch (JsonException) { return null; }
    }

    private static void TestToken()
    {
        const string json = """{"token_type":"Bearer","expires_in":3600,"access_token":"synthetic"}""";
        if (ReadToken(Encoding.UTF8.GetBytes(json)) != "synthetic")
            throw new Exception("Valid synthetic bearer rejected.");
        foreach (string value in new[] { "", "=", "a=b", "bad token", "x\",\"access_token\":\"y", new string('x', 8193) })
            if (ReadToken(Encoding.UTF8.GetBytes(json.Replace("synthetic", value))) != null)
                throw new Exception("Invalid token accepted.");
    }

    private static async Task<(Result Outcome, int Status)> RunAsync(HttpClient client, string issuer,
        Guid tenant, Guid clientId, string secret, string site, string document, CancellationToken token)
    {
        var origin = new Uri(site).GetLeftPart(UriPartial.Authority);
        var xml = ServerTime.Request(document);
        using var form = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "client_credentials", ["client_id"] = clientId.ToString("D"),
            ["client_secret"] = secret, ["scope"] = origin + "/.default"
        });
        using var issued = await client.PostAsync($"{issuer}/{tenant:D}/oauth2/v2.0/token", form, token);
        int status = (int)issued.StatusCode;
        if (status is >= 300 and < 400) return (Result.TokenRedirect, status);
        if (status != 200) return (Result.TokenRejected, status);
        if (!string.Equals(issued.Content.Headers.ContentType?.MediaType, "application/json",
            StringComparison.OrdinalIgnoreCase)) return (Result.InvalidToken, status);
        var bearer = ReadToken(await issued.Content.ReadAsByteArrayAsync(token));
        if (bearer is null) return (Result.InvalidToken, status);

        using var post = new HttpRequestMessage(HttpMethod.Post, site + "/_vti_bin/cellstorage.svc")
        {
            Content = Mtom.Encode(xml)
        };
        post.Headers.Authorization = new AuthenticationHeaderValue("Bearer", bearer);
        post.Headers.Add("SOAPAction", $"\"{CoauthSoap.SoapAction}\"");
        post.Headers.Add("MIME-Version", "1.0");
        using var reply = await client.SendAsync(post, HttpCompletionOption.ResponseHeadersRead, token);
        status = (int)reply.StatusCode;
        if (status is >= 300 and < 400) return (Result.Redirect, status);
        if (status is 401 or 403)
        {
            // Report only a recognized, complete diagnostic. Never print an arbitrary response body.
            var bytes = new byte[128];
            using var stream = await reply.Content.ReadAsStreamAsync(token);
            int count = await stream.ReadAtLeastAsync(bytes, bytes.Length, false, token);
            if (count < bytes.Length && Encoding.UTF8.GetString(bytes, 0, count).Trim()
                .Equals("Unsupported app only token.", StringComparison.OrdinalIgnoreCase))
                return (Result.UnsupportedAppOnly, status);
            return (Result.Denied, status);
        }
        if (status != 200) return (Result.HttpFailure, status);
        try { ServerTime.Validate(await Mtom.ReadAsync(reply.Content, token)); }
        catch (InvalidDataException) { return (Result.ProtocolError, status); }
        return (Result.ServerTime, status);
    }

    internal static async Task TestAsync(string fixtures)
    {
        TestToken();
        ServerTime.Test(fixtures);
        if (Environment.GetEnvironmentVariable("CRAFT_MOCK_ORIGIN") is not { } origin) return;
        if (!Uri.TryCreate(origin, UriKind.Absolute, out var uri) || origin != $"https://localhost:{uri.Port}")
            throw new InvalidOperationException("Expected a loopback mock.");
        using var root = X509Certificate2.CreateFromPem(
            File.ReadAllText(Environment.GetEnvironmentVariable("CRAFT_MOCK_CA")!));
        using var http = Client(root);
        var id = Guid.Parse("22222222-2222-4222-8222-222222222222");
        int count = 0;
        foreach (var row in File.ReadLines(Path.Combine(fixtures, "app-auth.tsv")).Skip(1))
        {
            var fields = row.Split('\t');
            var site = $"{origin}/sites/{fields[0]}";
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(10));
            var (outcome, _) = await RunAsync(http, origin, Guid.Parse(fields[1]), id, "fixture+only&= %",
                site, site + "/Shared%20Documents/plan.docx", deadline.Token);
            if (outcome.ToString() != fields[2])
                throw new Exception($"App probe {fields[0]} expected {fields[2]}, got {outcome}.");
            count++;
        }
        Console.WriteLine($"C# passed {count} local client credential cases.");
    }

    // Only the explicit CLI switch can reach this path. Use public cloud authority and system TLS trust.
    internal static async Task<int> LiveAsync()
    {
        static string Config(string key) => Environment.GetEnvironmentVariable("CRAFT_LAB_" + key) ?? "";
        var site = Config("SITE");
        var document = Config("FILE");
        if (!Console.IsInputRedirected || Environment.GetEnvironmentVariable("CRAFT_MOCK_ORIGIN") != null ||
            Environment.GetEnvironmentVariable("CRAFT_MOCK_CA") != null ||
            !Guid.TryParseExact(Config("TENANT_ID"), "D", out var tenant) || tenant == Guid.Empty ||
            !Guid.TryParseExact(Config("CLIENT_ID"), "D", out var client) || client == Guid.Empty ||
            !Regex.IsMatch(site, @"\Ahttps://[a-z0-9][a-z0-9-]{0,62}\.sharepoint\.com/sites/[a-zA-Z0-9_-]+\z") ||
            !document.StartsWith(site + "/", StringComparison.Ordinal))
        {
            Console.Error.WriteLine("Missing or invalid lab configuration. See docs/app-auth-tests.md.");
            return 2;
        }
        try
        {
            _ = ServerTime.Request(document);
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(30));
            string? secret = await Console.In.ReadLineAsync(deadline.Token);
            if (string.IsNullOrWhiteSpace(secret) || secret.Length > 4096) return 2;
            using var http = Client();
            var (outcome, status) = await RunAsync(http, "https://login.microsoftonline.com", tenant,
                client, secret, site, document, deadline.Token);
            Console.WriteLine($"App probe {outcome} (HTTP {status}).");
            return outcome == Result.ServerTime ? 0 : 1;
        }
        catch (Exception)
        {
            Console.Error.WriteLine("App probe failed. Check configuration, network and timeout.");
            return 2;
        }
    }
}
