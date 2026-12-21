using Craft.Fsshttp;

static class DelegatedTests
{
    const string Site = "https://example.invalid/sites/Design%20Studio";
    const string FileUrl = Site + "/Shared%20Documents/plan.docx";

    static UserBinding Profile(AuthMode mode = AuthMode.DelegatedOAuth) =>
        new("tenant", "user", Site, mode);

    static DelegatedClient Create(UserBinding binding, string url = FileUrl) =>
        new(binding, url, Guid.NewGuid(), Guid.NewGuid());

    static void Check(bool condition)
    {
        if (!condition) throw new Exception("Delegated client assertion failed");
    }

    static void Reject(Action action)
    {
        try { action(); }
        catch (ArgumentException) { return; }
        throw new Exception("Unsafe configuration accepted");
    }

    public static void Run(string root)
    {
        var user = Profile();
        var endpoint = user.Endpoint;
        Check(endpoint == Site + "/_vti_bin/cellstorage.svc");
        Check(new UserBinding("tenant", "user", Site + "/", user.Mode) == user);
        Check(!user.ToString().Contains("tenant") && !user.ToString().Contains("user"));
        Check(new UserBinding("tenant", "user", "https://farm:8443/", user.Mode).Origin == "https://farm:8443");
        Reject(() => new UserBinding("", "user", Site, user.Mode));
        Reject(() => new UserBinding("tenant", " ", Site, user.Mode));
        foreach (var invalid in new[] {
            "http://example.invalid", "https://user@example.invalid", "https://example.invalid:443",
            "https://Example.invalid", "https://example.invalid.", "https://127.0.0.1",
            Site + "?t=1", Site + "#part", Site + "/%2e%2E", Site + "/../folder",
            Site + "/%252f", Site + "/a%2fb", Site + "/a%5Cb", Site + "/%00",
            Site + "/a\\b", Site + "/%zz", Site + "//a", Site + "/%3F", Site + "/a b"
        })
        {
            Reject(() => new UserBinding("tenant", "user", invalid, user.Mode));
            Reject(() => Create(user, invalid + "/plan.docx"));
        }
        Reject(() => Create(user, "https://example.invalid.evil.invalid/plan.docx"));
        Reject(() => Create(user, "https://example.invalid:8443/plan.docx"));

        string xml = File.ReadAllText(Path.Combine(root, "soap", "join.xml"));
        int cases = 0;
        foreach (var row in File.ReadLines(Path.Combine(root, "authorization.tsv")).Skip(1))
        {
            var fields = row.Split('\t');
            var active = Profile(Enum.Parse<AuthMode>(fields[1]));
            var client = Create(active);
            var join = client.Begin(Operation.Join, Guid.NewGuid(), active, 0);
            var result = client.Receive(join, active, endpoint, int.Parse(fields[0]),
                Enum.Parse<Challenge>(fields[2]), xml, 1);
            Check(result.Outcome.ToString() == fields[3] && result.Reply is null);
            Check(client.Inspect(active, 1).Phase == Phase.Suspended);
            cases++;
        }
        Check(cases == 19);
        foreach (var changed in new[] {
            new UserBinding("tenant2", "user", Site, user.Mode),
            new UserBinding("tenant", "user2", Site, user.Mode),
            new UserBinding("tenant", "user", Site + "/other", user.Mode),
            Profile(AuthMode.FederatedSession)
        })
        {
            var client = Create(user);
            var first = client.Begin(Operation.Join, Guid.NewGuid(), user, 0);
            Check(client.Receive(first, changed, endpoint, 200, Challenge.None, xml, 1).Outcome == Outcome.ContextChanged);
            var next = client.Begin(Operation.Join, Guid.NewGuid(), user, 2);
            Check(!client.Fail(first, changed, long.MaxValue));
            Check(client.Receive(first, changed, endpoint, 401, Challenge.None, "", 0).Outcome == Outcome.Ignored);
            Check(client.Receive(next, user, endpoint, 200, Challenge.None, xml, 3).Outcome == Outcome.Accepted);
            Check(!client.ConfirmHead(first, changed, long.MaxValue));
            Check(client.ConfirmHead(next, user, 4));
            Check(client.Inspect(user, 4).CanSubmit);
            try { client.Inspect(changed, 5); throw new Exception("Stale lease visible to new account"); }
            catch (InvalidOperationException) { }
            Check(client.Inspect(user, 5).Phase == Phase.Suspended);
            try { client.Begin(Operation.Join, Guid.NewGuid(), changed, 6); throw new Exception("Sign-in changed"); }
            catch (InvalidOperationException) { }
        }
        var doc = Create(user);
        var request = doc.Begin(Operation.Join, Guid.NewGuid(), user, 0);
        Check(doc.Receive(request, user, endpoint + "?x", 200, Challenge.None, xml, 1).Outcome == Outcome.ContextChanged);
        request = doc.Begin(Operation.Join, Guid.NewGuid(), user, 2);
        Check(doc.Receive(request, user, endpoint, 200, Challenge.None, xml, 3600002).Outcome == Outcome.Expired);
        request = doc.Begin(Operation.Join, Guid.NewGuid(), user, 3600003);
        try { doc.Receive(request, user, endpoint, 200, Challenge.None, "<html/>", 3600004); throw new Exception("HTML accepted"); }
        catch (InvalidDataException) { }
        Check(doc.Inspect(user, 3600005).Phase == Phase.Suspended);
        Console.WriteLine($"C# passed {cases} HTTP outcomes and binding, expiry and stale callback tests.");
    }
}
