namespace Craft.Fsshttp;

/// <summary>Authentication belongs to the desktop host. No app-only mode.</summary>
public enum AuthMode { DelegatedOAuth, FederatedSession }

/// <summary>Classification from the host's trusted authentication adapter. Never pass raw challenge data.</summary>
public enum Challenge { None, Claims, Forms }

public enum Outcome
{
    Ignored, ContextChanged, RedirectRejected, ClaimsRequired, SignInRequired,
    FormsRequired, Forbidden, HttpFailure, Accepted, Expired
}

public readonly record struct DelegatedResult(Outcome Outcome, CoauthReply? Reply = null);

/// <summary>Host-verified account and trusted SharePoint web. The IDs are opaque and case-sensitive.</summary>
public sealed record UserBinding
{
    public string Tenant { get; }
    public string Account { get; }
    public AuthMode Mode { get; }
    public string Origin { get; }
    public string Endpoint { get; }

    public UserBinding(string tenant, string account, string site, AuthMode mode)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(tenant);
        ArgumentException.ThrowIfNullOrWhiteSpace(account);
        if (tenant.Any(char.IsControl) || account.Any(char.IsControl))
            throw new ArgumentException("Control characters in identity identifiers.");
        ArgumentNullException.ThrowIfNull(site);
        if (!Enum.IsDefined(mode)) throw new ArgumentOutOfRangeException(nameof(mode));
        Tenant = tenant;
        Account = account;
        Mode = mode;

        // Validate the input before System.Uri can normalize dot segments or escaped separators.
        if (!site.StartsWith("https://", StringComparison.Ordinal) || site.Length > 8192 ||
            site.Any(c => c is < '!' or > '~' or '?' or '#' or '\\') ||
            !Uri.TryCreate(site, UriKind.Absolute, out var uri) ||
            uri.UserInfo.Length != 0 || uri.HostNameType != UriHostNameType.Dns ||
            uri.Port == 0 || uri.Host.Length > 253 ||
            uri.Host.Split('.').Any(label => label.Length is 0 or > 63 ||
                label[0] == '-' || label[^1] == '-' ||
                label.Any(c => !char.IsAsciiLetterOrDigit(c) && c != '-')))
            throw new ArgumentException("Expected a canonical HTTPS SharePoint web.", nameof(site));

        int slash = site.IndexOf('/', "https://".Length);
        var authority = slash < 0 ? site : site[..slash];
        Origin = uri.GetLeftPart(UriPartial.Authority);
        if (authority != Origin)
            throw new ArgumentException("Use lowercase DNS and omit the default port.", nameof(site));

        var path = slash < 0 ? "" : site[slash..];
        if (path.EndsWith('/')) path = path[..^1];
        if (path.Length > 0 && path[1..].Split('/').Any(InvalidSegment))
            throw new ArgumentException("Invalid SharePoint web path.", nameof(site));
        Endpoint = Origin + path + "/_vti_bin/cellstorage.svc";
    }

    internal static bool InvalidSegment(string segment)
    {
        if (segment is "" or "." or "..") return true;
        for (int i = 0; i < segment.Length; i++)
        {
            char c = segment[i];
            if (char.IsAsciiLetterOrDigit(c) || c is '-' or '_' or '.' or '~') continue;
            if (c != '%' || i + 2 >= segment.Length || !Uri.IsHexDigit(segment[i + 1]) ||
                !Uri.IsHexDigit(segment[i + 2])) return true;
            int value = Uri.FromHex(segment[i + 1]) * 16 + Uri.FromHex(segment[i + 2]);
            if (value is < 32 or 127 or '.' or '/' or '\\' or '%' or '?' or '#') return true;
            i += 2;
        }
        return false;
    }

    public override string ToString() => $"UserBinding({Mode}, redacted)";
}

/// <summary>
/// Dispatch boundary for one signed-in document. The host must authenticate first,
/// send only to Binding.Endpoint with redirects disabled, and match the HTTP callback.
/// This class does not authenticate callers or grant access to SharePoint.
/// </summary>
public sealed class DelegatedClient
{
    private readonly DocumentClient _client;
    public UserBinding Binding { get; }
    internal bool IsPending(DocumentClient.Exchange exchange) => _client.IsPending(exchange);

    public DelegatedClient(UserBinding binding, string documentUrl, Guid clientId, Guid schemaLockId)
    {
        ArgumentNullException.ThrowIfNull(binding);
        if (!Uri.TryCreate(documentUrl, UriKind.Absolute, out var uri) ||
            !documentUrl.StartsWith(binding.Origin + "/", StringComparison.Ordinal) ||
            uri.GetLeftPart(UriPartial.Authority) != binding.Origin ||
            documentUrl.Length > 8192 ||
            documentUrl[(binding.Origin.Length + 1)..].Split('/').Any(UserBinding.InvalidSegment))
            throw new ArgumentException("File must be on the approved origin.", nameof(documentUrl));
        Binding = binding;
        _client = new DocumentClient(documentUrl, clientId, schemaLockId);
    }

    public DocumentClient.Exchange Begin(Operation operation, Guid correlationId, UserBinding active, long nowMs)
    {
        Verify(active);
        return _client.Begin(operation, correlationId, nowMs);
    }

    /// <summary>Inspect the actual URI and HTTP status before accepting any SOAP result.</summary>
    public DelegatedResult Receive(DocumentClient.Exchange exchange, UserBinding active,
        string actualEndpoint, int status, Challenge challenge, string xml, long nowMs)
    {
        if (!_client.IsPending(exchange)) return new(Outcome.Ignored);
        var outcome = (status, challenge, Binding.Mode) switch
        {
            _ when active != Binding || actualEndpoint != Binding.Endpoint => Outcome.ContextChanged,
            (>= 300 and < 400, _, _) => Outcome.RedirectRejected,
            (401, Challenge.Claims, AuthMode.DelegatedOAuth) => Outcome.ClaimsRequired,
            (401, _, _) => Outcome.SignInRequired,
            (403, Challenge.Forms, AuthMode.FederatedSession) => Outcome.FormsRequired,
            (403, _, _) => Outcome.Forbidden,
            (200, Challenge.None, _) => Outcome.Accepted,
            _ => Outcome.HttpFailure
        };
        if (outcome == Outcome.ContextChanged)
        {
            Suspend();
            return new(outcome);
        }
        if (outcome != Outcome.Accepted)
        {
            Fail(exchange, active, nowMs);
            return new(outcome);
        }
        try
        {
            var reply = _client.Receive(exchange, xml, nowMs);
            return _client.Inspect(nowMs).Phase == Phase.Suspended
                ? new(Outcome.Expired) : new(Outcome.Accepted, reply);
        }
        catch
        {
            Suspend();
            throw;
        }
    }

    public SessionView Inspect(UserBinding active, long nowMs)
    {
        Verify(active);
        return _client.Inspect(nowMs);
    }

    public bool Fail(DocumentClient.Exchange exchange, UserBinding active, long nowMs)
    {
        if (!_client.IsPending(exchange)) return false;
        Verify(active);
        try { return _client.Fail(exchange, nowMs); }
        catch
        {
            Suspend();
            throw;
        }
    }

    private void Verify(UserBinding active)
    {
        if (active == Binding) return;
        Suspend();
        throw new InvalidOperationException("The selected sign-in context changed.");
    }

    public void Suspend() => _client.Suspend();

    public bool ConfirmHead(DocumentClient.Exchange exchange, UserBinding active, long nowMs)
    {
        if (!_client.IsReconciling(exchange)) return false;
        if (active == Binding) return _client.ConfirmHead(exchange, nowMs);
        Suspend();
        return false;
    }
}
