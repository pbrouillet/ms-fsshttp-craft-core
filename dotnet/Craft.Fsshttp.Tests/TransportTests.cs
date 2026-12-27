using Craft.Fsshttp;
using System.Security.Cryptography.X509Certificates;

static class TransportTests
{
    private sealed class Provider(UserBinding binding) : IApprovedAuthenticationProvider
    {
        private int _reads;
        public int SwitchAt { get; init; }
        public string? Failure { get; init; }
        public int Acquisitions { get; private set; }

        private UserBinding Other => new("tenant", "other", binding.Origin, binding.Mode);
        public UserBinding CurrentBinding => SwitchAt > 0 && ++_reads >= SwitchAt ? Other : binding;

        public async ValueTask<ApprovedCredential?> AcquireAsync(UserBinding target, CancellationToken token)
        {
            Acquisitions++;
            Check(target == binding, "unexpected target");
            if (Failure == "timeout") await Task.Delay(Timeout.Infinite, token);
            return Failure switch
            {
                "refuse" => null,
                "throw" => throw new Exception("mock-secret"),
                "mismatch" => ApprovedCredential.Bearer(Other, "mock-token"),
                _ => binding.Mode == AuthMode.DelegatedOAuth
                    ? ApprovedCredential.Bearer(binding, "mock-token")
                    : ApprovedCredential.Cookies(binding, "FedAuth=mock-session")
            };
        }

        public bool VerifyClaims(UserBinding target, string authorizationUri, string claims) =>
            target == binding && authorizationUri == "https://login.invalid/tenant/authorize" &&
            claims == "eyJhY2Nlc3NfdG9rZW4iOnsieG1zX2NjIjp7InZhbHVlcyI6WyJjcDEiXX19fQ==";

        public bool VerifyForms(UserBinding target, string loginUrl) =>
            target == binding && loginUrl == "https://farm.invalid/sign-in";
    }

    private static void Check(bool success, string detail)
    {
        if (!success) throw new Exception($"Transport assertion failed: {detail}");
    }

    private static DelegatedClient Create(UserBinding binding, string site) =>
        new(binding, site + "/Shared%20Documents/plan.docx", Guid.NewGuid(), Guid.NewGuid());

    public static async Task RunAsync(string root)
    {
        await CheckProviderAsync(root);
        if (Environment.GetEnvironmentVariable("CRAFT_MOCK_ORIGIN") is not { } origin) return;
        Check(Uri.TryCreate(origin, UriKind.Absolute, out var uri) && origin == $"https://localhost:{uri.Port}",
            "test server must be local");
        await CheckUntrustedServerAsync(origin + "/sites/untrusted-ca");
        using var ca = X509Certificate2.CreateFromPem(
            File.ReadAllText(Environment.GetEnvironmentVariable("CRAFT_MOCK_CA")!));
        int count = 0;
        foreach (var row in File.ReadLines(Path.Combine(root, "transport.tsv")).Skip(1))
        {
            string[] fields = row.Split('\t');
            string name = fields[0], expected = fields[2], site = origin + "/sites/" + name;
            var binding = new UserBinding("tenant", "account", site, Enum.Parse<AuthMode>(fields[1]));
            var client = Create(binding, site);
            // Switch when the response arrives or after the provider verifies its challenge.
            var provider = new Provider(binding)
            {
                SwitchAt = name switch { "account-change" => 3, "claims-change" => 4, _ => 0 }
            };
            using var transport = new CoauthTransport(provider, TimeSpan.FromSeconds(10), ca);
            using var cancel = new CancellationTokenSource();
            if (expected == "Canceled") cancel.CancelAfter(750);
            string actual;
            try
            {
                var response = await transport.SendAsync(client, Operation.Join, Guid.NewGuid(), cancel.Token);
                actual = response.Outcome.ToString();
                if (response.Outcome == Outcome.Accepted)
                {
                    Check(response.Status == 200 && response.Reply?.Presence == Presence.Alone, name);
                    Check(client.Inspect(binding, transport.NowMs).Phase == Phase.Reconciling, name);
                    if (expected == "Lifecycle")
                    {
                        Check(client.ConfirmHead(response.Exchange, binding, transport.NowMs), name);
                        var refresh = await transport.SendAsync(client, Operation.Refresh, Guid.NewGuid());
                        Check(refresh.Outcome == Outcome.Accepted &&
                            client.Inspect(binding, transport.NowMs).CanSubmit, name);
                        var exit = await transport.SendAsync(client, Operation.Exit, Guid.NewGuid());
                        Check(exit.Outcome == Outcome.Accepted &&
                            client.Inspect(binding, transport.NowMs).Phase == Phase.Closed, name);
                        actual = "Lifecycle";
                    }
                }
            }
            catch (OperationCanceledException) when (cancel.IsCancellationRequested) { actual = "Canceled"; }
            catch (TransportException ex) { actual = ex.Error.ToString(); }

            Check(actual == expected, $"{name} expected {expected}, got {actual}");
            Check(provider.Acquisitions == (expected == "Lifecycle" ? 3 : 1), name);
            if (actual is not ("Accepted" or "Lifecycle"))
                Check(client.Inspect(binding, transport.NowMs).Phase == Phase.Suspended, name);
            count++;
        }
        Console.WriteLine($"C# passed {count} local HTTPS transport cases.");
    }

    private static async Task CheckUntrustedServerAsync(string site)
    {
        var binding = new UserBinding("tenant", "account", site, AuthMode.DelegatedOAuth);
        var client = Create(binding, site);
        using var transport = new CoauthTransport(new Provider(binding));
        try
        {
            await transport.SendAsync(client, Operation.Join, Guid.NewGuid());
            throw new Exception("Untrusted server certificate accepted");
        }
        catch (TransportException error) when (error.Error == TransportError.NetworkError)
        {
            Check(client.Inspect(binding, transport.NowMs).Phase == Phase.Suspended, "untrusted CA");
        }
    }

    private static async Task CheckProviderAsync(string root)
    {
        const string site = "https://example.invalid";
        var user = new UserBinding("tenant", "account", site, AuthMode.DelegatedOAuth);
        var farm = new UserBinding("realm", "account", site, AuthMode.FederatedSession);
        static void Reject(Action action)
        {
            try { action(); }
            catch (ArgumentException) { return; }
            throw new Exception("Invalid credential accepted");
        }

        Reject(() => ApprovedCredential.Bearer(farm, "mock-token"));
        Reject(() => ApprovedCredential.Cookies(user, "FedAuth=mock-session"));
        foreach (var value in new[] { "", "bad value", "x\r\nCookie: abc", "bad=token", new string('a', 8193) })
            Reject(() => ApprovedCredential.Bearer(user, value));
        foreach (var value in new[] { "", "bad", "FedAuth=", "FedAuth=x\nHost: evil", "FedAuth=x; bad" })
            Reject(() => ApprovedCredential.Cookies(farm, value));
        Check(!ApprovedCredential.Bearer(user, "mock-token").ToString().Contains("mock-token") &&
            !ApprovedCredential.Cookies(farm, "FedAuth=x; rtFa=y").ToString().Contains("FedAuth"), "redaction");

        string xml = File.ReadAllText(Path.Combine(root, "soap", "join.xml"));
        foreach (var failure in new[] { "refuse", "throw", "mismatch", "before", "after", "cancel", "timeout" })
        {
            var provider = new Provider(user)
            {
                SwitchAt = failure switch { "before" => 1, "after" => 2, _ => 0 },
                Failure = failure
            };
            using var transport = new CoauthTransport(provider, TimeSpan.FromMilliseconds(250));
            var client = Create(user, site);
            var join = client.Begin(Operation.Join, Guid.NewGuid(), user, transport.NowMs);
            client.Receive(join, user, user.Endpoint, 200, Challenge.None, xml, transport.NowMs);
            Check(client.ConfirmHead(join, user, transport.NowMs), "prepare lease");
            try
            {
                await transport.SendAsync(client, Operation.Refresh, Guid.NewGuid(),
                    new CancellationToken(failure == "cancel"));
                throw new Exception("Credential failure ignored");
            }
            catch (OperationCanceledException) when (failure == "cancel") { }
            catch (TransportException error)
            {
                var expected = failure switch
                {
                    "refuse" or "throw" => TransportError.SignInUnavailable,
                    "timeout" => TransportError.Timeout,
                    _ => TransportError.ContextChanged
                };
                Check(error.Error == expected && !error.ToString().Contains("mock-secret"), failure);
            }
            Check(provider.Acquisitions == (failure is "before" or "cancel" ? 0 : 1), failure);
            Check(client.Inspect(user, transport.NowMs).Phase == Phase.Suspended, failure);
        }
        Console.WriteLine("C# passed credential binding, refusal, cancellation, timeout and redaction checks.");
    }
}
