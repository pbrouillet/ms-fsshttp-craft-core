namespace Craft.Fsshttp;

/// <summary>
/// Per-document API for the editor's serialized event loop. The caller owns transport,
/// request deadlines, and reconciliation. Use monotonic milliseconds throughout.
/// </summary>
public sealed class DocumentClient(string documentUrl, Guid clientId, Guid schemaLockId)
{
    private readonly Session _session = new();
    internal bool IsReconciling(Exchange exchange) => _session.IsReconciling(exchange.Handle);
    internal bool IsPending(Exchange exchange) => _session.IsPending(exchange.Handle);

    public sealed class Exchange
    {
        internal Exchange(Session.Request handle, string xml) => (Handle, Xml) = (handle, xml);
        internal Session.Request Handle { get; }
        public string Xml { get; }
        public Operation Operation => Handle.Operation;
    }

    /// <summary>Send the returned XML via the host transport and retain the handle for its callback.</summary>
    public Exchange Begin(Operation operation, Guid correlationId, long nowMs)
    {
        var xml = CoauthSoap.BuildRequest(operation, documentUrl, clientId, schemaLockId, correlationId);
        return new Exchange(_session.Begin(operation, nowMs), xml);
    }

    /// <summary>Null denotes a stale exchange. Invalid responses suspend the session before throwing.</summary>
    public CoauthReply? Receive(Exchange exchange, string xml, long nowMs)
    {
        if (!_session.IsPending(exchange.Handle)) return null;
        CoauthReply reply;
        try { reply = CoauthSoap.ParseResponse(exchange.Operation, xml); }
        catch
        {
            Fail(exchange, nowMs);
            throw;
        }
        _session.Complete(exchange.Handle, reply.Presence, nowMs);
        return reply;
    }

    public bool Fail(Exchange exchange, long nowMs)
    {
        if (!_session.IsPending(exchange.Handle)) return false;
        _session.Fail(exchange.Handle, nowMs);
        return true;
    }

    public void Suspend()
    {
        _session.Suspend();
    }

    public SessionView Inspect(long nowMs) => _session.Inspect(nowMs);

    /// <summary>Only after external verification of the remote head for this exchange.</summary>
    public bool ConfirmHead(Exchange exchange, long nowMs) => _session.ConfirmHead(exchange.Handle, nowMs);
}
