using System.Net.Http.Headers;

namespace Craft.Fsshttp;

/// <summary>
/// An existing trusted host integration. Read current identity independently of the
/// requested target. Acquire silently for that exact SharePoint web, or return null.
/// Verification callbacks must validate untrusted fields against host configuration,
/// never navigate or retry. Keep any challenge needed for later sign-in in the host.
/// </summary>
public interface IApprovedAuthenticationProvider
{
    UserBinding? CurrentBinding { get; }
    ValueTask<ApprovedCredential?> AcquireAsync(UserBinding target, CancellationToken cancellationToken);
    bool VerifyClaims(UserBinding target, string authorizationUri, string claims) => false;
    bool VerifyForms(UserBinding target, string loginUrl) => false;
}

/// <summary>One request only. No caller-supplied header names, URLs or alternate auth schemes.</summary>
public sealed class ApprovedCredential
{
    private readonly string _secret;
    internal UserBinding Binding { get; }

    private ApprovedCredential(UserBinding binding, AuthMode mode, string secret)
    {
        ArgumentNullException.ThrowIfNull(binding);
        if (binding.Mode != mode || secret is not { Length: > 0 and <= 8192 } ||
            (mode == AuthMode.DelegatedOAuth ? !ValidBearer(secret) : !ValidCookies(secret)))
            throw new ArgumentException("Invalid credential for this authentication mode.");
        (Binding, _secret) = (binding, secret);
    }

    public static ApprovedCredential Bearer(UserBinding binding, string token) =>
        new(binding, AuthMode.DelegatedOAuth, token);

    public static ApprovedCredential Cookies(UserBinding binding, string cookieHeader) =>
        new(binding, AuthMode.FederatedSession, cookieHeader);

    // Check wire syntax only. The provider owns validation and resource selection.
    private static bool ValidBearer(string value)
    {
        var token = value.TrimEnd('=');
        return token.Length != 0 && token.All(c => char.IsAsciiLetterOrDigit(c) || "-._~+/".Contains(c));
    }

    private static bool ValidCookies(string value)
    {
        foreach (var pair in value.Split("; ", StringSplitOptions.None))
        {
            int split = pair.IndexOf('=');
            if (split <= 0 || split == pair.Length - 1 || !pair[..split].All(HttpSyntax.IsToken)) return false;
            if (pair[(split + 1)..].Any(c => c is < '!' or > '~' or '"' or ',' or ';' or '\\')) return false;
        }
        return true;
    }

    internal void Attach(HttpRequestMessage request)
    {
        if (Binding.Mode == AuthMode.DelegatedOAuth)
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", _secret);
        else
            request.Headers.Add("Cookie", _secret);
    }

    public override string ToString() => "ApprovedCredential(redacted)";
}

internal static class HttpSyntax
{
    internal static bool IsToken(char c) => char.IsAsciiLetterOrDigit(c) || "!#$%&'*+-.^_`|~".Contains(c);
}

internal static class AuthenticationChallenge
{
    internal static Challenge Classify(IApprovedAuthenticationProvider provider,
        UserBinding target, int status, HttpResponseHeaders headers)
    {
        if (target.Mode == AuthMode.FederatedSession && status == 403 &&
            Single(headers, "X-FORMS_BASED_AUTH_REQUIRED") is { } login && IsHttps(login) &&
            provider.VerifyForms(target, login))
            return Challenge.Forms;

        if (target.Mode == AuthMode.DelegatedOAuth && status == 401 &&
            Single(headers, "WWW-Authenticate") is { } challenge &&
            BearerParameters(challenge) is { } fields &&
            fields.GetValueOrDefault("error") == "insufficient_claims" &&
            fields.TryGetValue("authorization_uri", out var uri) && IsHttps(uri) &&
            fields.TryGetValue("claims", out var claims) && claims.Length > 0 && !claims.Contains(' ') &&
            provider.VerifyClaims(target, uri, claims))
            return Challenge.Claims;

        return Challenge.None;
    }

    private static string? Single(HttpResponseHeaders headers, string key)
    {
        if (!headers.NonValidated.TryGetValues(key, out var values) || values.Count != 1) return null;
        var value = values.Single();
        return value.Length <= 8192 ? value : null;
    }

    private static bool IsHttps(string url) =>
        url.StartsWith("https://", StringComparison.Ordinal) &&
        url.All(c => c is >= '!' and <= '~' and not ('\\' or '#' or ',' or '@')) &&
        Uri.TryCreate(url, UriKind.Absolute, out var uri) && uri.Host.Length > 0 && uri.AbsoluteUri == url;

    // Conservative subset: one Bearer challenge with unique, quoted fields.
    // Commas inside quoted strings belong to that value. Reject escaped/ambiguous input.
    private static Dictionary<string, string>? BearerParameters(string value)
    {
        if (!value.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase)) return null;
        var rest = value.AsSpan(7);
        var fields = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        while (true)
        {
            int equals = rest.IndexOf('=');
            if (equals <= 0) return null;
            var name = rest[..equals].Trim(" \t").ToString();
            if (name.Length == 0 || !name.All(HttpSyntax.IsToken))
                return null;
            rest = rest[(equals + 1)..].TrimStart(" \t");
            if (rest.IsEmpty || rest[0] != '"') return null;
            rest = rest[1..];
            int quote = rest.IndexOf('"');
            if (quote < 0) return null;
            string field = rest[..quote].ToString();
            if (field.Any(c => c is < ' ' or > '~' or '\\') || !fields.TryAdd(name, field)) return null;
            rest = rest[(quote + 1)..].TrimStart(" \t");
            if (rest.IsEmpty) return fields;
            if (rest[0] != ',') return null;
            rest = rest[1..];
        }
    }
}
