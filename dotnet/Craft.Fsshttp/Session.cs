namespace Craft.Fsshttp;

public enum Operation { Join, Refresh, Exit }
public enum Presence { Alone, Coauthoring }

public enum Phase { Idle, Joining, Reconciling, Active, Refreshing, Suspended, Leaving, Closed }

/// <summary>Local evidence of a shared session. Never a storage write authorization.</summary>
public readonly record struct SessionView(Phase Phase, Presence? Participants, long? RenewAtMs)
{
    public bool CanSubmit => Phase == Phase.Active;
}

/// <summary>
/// Serialize calls per open document. All time inputs are monotonic milliseconds.
/// Use a fresh instance for each document, identity or schema change.
/// </summary>
public sealed class Session
{
    // One fixed timeout in this profile. See MS-FSSHTTP §2.3.1.5.
    public const int TimeoutSeconds = 3600;
    private const long DurationMs = TimeoutSeconds * 1000L;
    private long _last, _started, _sent;
    private Phase _phase = Phase.Idle;
    private Presence? _presence;
    private Request? _pending, _lease;
    private bool _continuous;

    internal bool IsReconciling(Request request) => _phase == Phase.Reconciling && _lease == request;

    internal bool IsPending(Request request) => _pending is not null && _pending == request;

    public sealed class Request
    {
        internal Request(Operation operation) => Operation = operation;
        public Operation Operation { get; }
    }

    private void Advance(long nowMs)
    {
        if (nowMs < _last) throw new ArgumentOutOfRangeException(nameof(nowMs));
        _last = nowMs;
        if (_phase == Phase.Refreshing && nowMs - _started >= DurationMs)
            _continuous = false;
        if ((_phase is Phase.Active or Phase.Reconciling) && nowMs - _started >= DurationMs)
            Suspend();
    }

    public SessionView Inspect(long nowMs)
    {
        Advance(nowMs);
        return new(_phase, _presence, _phase is Phase.Active or Phase.Reconciling
            ? _started + DurationMs / 2 : null);
    }

    /// <summary>Dispatch exactly one operation. Capture this request in its transport callback.</summary>
    public Request Begin(Operation operation, long nowMs)
    {
        Advance(nowMs);
        var next = operation switch
        {
            Operation.Join when _phase is Phase.Idle or Phase.Suspended => Phase.Joining,
            Operation.Refresh when _phase is Phase.Active or Phase.Reconciling => Phase.Refreshing,
            Operation.Exit when _phase is Phase.Active or Phase.Reconciling or Phase.Suspended => Phase.Leaving,
            _ => throw new InvalidOperationException($"Cannot {operation} while {_phase}.")
        };
        if (nowMs > long.MaxValue - DurationMs)
            throw new ArgumentOutOfRangeException(nameof(nowMs));
        _continuous = _phase == Phase.Active;
        _phase = next;
        _presence = null;
        _pending = new Request(operation);
        _sent = nowMs;
        return _pending;
    }

    /// <summary>Accept only a validated response from the matching exchange. False means stale.</summary>
    public bool Complete(Request request, Presence? participants, long nowMs)
    {
        Advance(nowMs);
        if (_pending is null || request != _pending) return false;
        _pending = null;
        if (request.Operation == Operation.Exit && participants is null)
        {
            _phase = Phase.Closed;
            return true;
        }

        if (request.Operation == Operation.Exit || participants is not (Presence.Alone or Presence.Coauthoring)
            || nowMs - _sent >= DurationMs)
        {
            Suspend();
            return true;
        }

        // Bound validity by send time. A refresh arriving after the prior lease
        // could be a rejoin, so it must also pass through reconciliation.
        _started = _sent;
        _lease = request;
        _presence = participants;
        _phase = request.Operation == Operation.Refresh && _continuous
            ? Phase.Active : Phase.Reconciling;
        return true;
    }

    /// <summary>Call on transport, parsing or service failure. Never retry a write here.</summary>
    public bool Fail(Request request, long nowMs)
    {
        Advance(nowMs);
        if (_pending is null || request != _pending) return false;
        Suspend();
        return true;
    }

    /// <summary>Invalidate outstanding callbacks on sleep, connectivity loss or uncertain state.</summary>
    public void Suspend()
    {
        if (_phase is Phase.Idle or Phase.Closed) return;
        _phase = Phase.Suspended;
        _pending = null;
        _presence = null;
        _continuous = false;
    }

    /// <summary>Call after validating the current remote head against the local snapshot.</summary>
    public bool ConfirmHead(Request request, long nowMs)
    {
        if (!IsReconciling(request)) return false;
        Advance(nowMs);
        if (_phase != Phase.Reconciling) return false;
        _phase = Phase.Active;
        return true;
    }
}
