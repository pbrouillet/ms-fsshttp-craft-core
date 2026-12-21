using Craft.Fsshttp;

static class SessionTests
{
    public static void Run(string root)
    {
        var requests = new Dictionary<string, Session.Request>();
        var session = new Session();
        foreach (var line in File.ReadLines(Path.Combine(root, "session.tsv")).Skip(1))
        {
            var fields = line.Split('\t');
            long now = long.Parse(fields[0]);
            string action = fields[1], key = fields[2];
            bool valid = true;
            switch (action)
            {
                case "Join": case "Refresh": case "Exit":
                    requests.Add(key, session.Begin(Enum.Parse<Operation>(action), now));
                    break;
                case "Alone": case "Coauthoring":
                    valid = session.Complete(requests[key], Enum.Parse<Presence>(action), now);
                    break;
                case "Stale": valid = !session.Complete(requests[key], Presence.Alone, now); break;
                case "Fail": valid = session.Fail(requests[key], now); break;
                case "Suspend": session.Suspend(); break;
                case "Confirm": valid = session.ConfirmHead(requests[key], now); break;
                case "StaleHead": valid = !session.ConfirmHead(requests[key], now); break;
                case "Exited": valid = session.Complete(requests[key], null, now); break;
                case "Inspect": break;
                default: throw new Exception(action);
            }
            var view = session.Inspect(now);
            if (!valid || view.Phase.ToString() != fields[3] ||
                (view.Participants?.ToString() ?? "-") != fields[4] ||
                (view.RenewAtMs?.ToString() ?? "-") != fields[5] ||
                view.CanSubmit != (fields[3] == "Active"))
                throw new Exception($"Session mismatch: {line}, got {view}");
        }

        var first = new Session();
        var second = new Session();
        var other = first.Begin(Operation.Join, 1);
        second.Begin(Operation.Join, 1);
        if (second.Complete(other, Presence.Alone, 2)) throw new Exception("Cross-session reply accepted");
        try { first.Begin(Operation.Join, 2); throw new Exception("Duplicate join"); }
        catch (InvalidOperationException) { }
        try { first.Inspect(1); throw new Exception("Clock moved backwards"); }
        catch (ArgumentOutOfRangeException) { }
        Console.WriteLine("C# session replay and isolation checks passed.");
    }
}
