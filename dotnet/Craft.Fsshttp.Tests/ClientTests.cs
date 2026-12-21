using Craft.Fsshttp;

static class ClientTests
{
    public static void Run(string root)
    {
        string Reply(string name) => File.ReadAllText(Path.Combine(root, "soap", name + ".xml"));
        foreach (var extension in new[] { "docx", "xlsx", "pptx" })
        {
            var client = new DocumentClient($"https://example.invalid/demo.{extension}", Guid.NewGuid(), Guid.NewGuid());
            var join = client.Begin(Operation.Join, Guid.NewGuid(), 0);
            if (!join.Xml.Contains($"demo.{extension}") ||
                client.Receive(join, Reply("join"), 1)?.Presence != Presence.Alone ||
                client.Inspect(1).CanSubmit || !client.ConfirmHead(join, 2))
                throw new Exception("Failed initial join or head confirmation");
            var refresh = client.Begin(Operation.Refresh, Guid.NewGuid(), 1800000);
            if (client.Receive(join, "ignored", 1800001) != null ||
                client.Receive(refresh, Reply("refresh"), 1800002)?.Presence != Presence.Coauthoring ||
                !client.Inspect(1800002).CanSubmit)
                throw new Exception("Failed refresh");
            var bad = client.Begin(Operation.Refresh, Guid.NewGuid(), 1800010);
            try { client.Receive(bad, "<broken/>", 1800011); throw new Exception("Bad reply accepted"); }
            catch (InvalidDataException) { }
            if (client.Inspect(1800012).Phase != Phase.Suspended)
                throw new Exception("Expected suspension");
            var exit = client.Begin(Operation.Exit, Guid.NewGuid(), 1800013);
            client.Receive(exit, Reply("exit"), 1800014);
            if (client.Inspect(1800014).Phase != Phase.Closed) throw new Exception("Failed exit");
        }
        Console.WriteLine("C# document session scenarios passed for DOCX, XLSX and PPTX URLs.");
    }
}
