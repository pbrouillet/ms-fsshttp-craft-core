using System.Security.Cryptography.X509Certificates;

namespace Craft.Fsshttp;

public enum TransportError { SignInUnavailable, ContextChanged, NetworkError, Timeout, ProtocolError }

/// <summary>Never include identity, headers, peer-provided data or nested provider errors.</summary>
public sealed class TransportException(TransportError error) : Exception(error.ToString())
{
    public TransportError Error { get; } = error;
}

public readonly record struct TransportResult(DocumentClient.Exchange Exchange, int Status,
    Outcome Outcome, CoauthReply? Reply = null);

/// <summary>
/// Authenticated, single-attempt SOAP 1.1 POST. Serialize calls on each DelegatedClient.
/// Keep the returned exchange for ConfirmHead. Resolve challenges outside this transport.
/// </summary>
public sealed class CoauthTransport : IDisposable
{
    private readonly IApprovedAuthenticationProvider _provider;
    private readonly HttpClient _http;
    private readonly TimeSpan _timeout;
    public long NowMs => Environment.TickCount64;

    public CoauthTransport(IApprovedAuthenticationProvider provider, TimeSpan? timeout = null)
        : this(provider, timeout ?? TimeSpan.FromSeconds(30), null) { }

    internal CoauthTransport(IApprovedAuthenticationProvider provider, TimeSpan timeout,
        X509Certificate2? testRoot)
    {
        ArgumentNullException.ThrowIfNull(provider);
        if (timeout <= TimeSpan.Zero || timeout.TotalMilliseconds > int.MaxValue)
            throw new ArgumentOutOfRangeException(nameof(timeout));
        (_provider, _timeout) = (provider, timeout);

        // Own the handler. A final-URI check alone cannot protect either header on a redirect.
        var handler = new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            UseCookies = false,
            UseProxy = false,
            MaxResponseHeadersLength = 64
        };
        if (testRoot is not null)
        {
            // Local mock only. Require a valid chain to the temporary CA and normal name checks.
            handler.SslOptions.CertificateChainPolicy = new X509ChainPolicy
            {
                TrustMode = X509ChainTrustMode.CustomRootTrust,
                CustomTrustStore = { testRoot },
                DisableCertificateDownloads = true,
                RevocationMode = X509RevocationMode.NoCheck
            };
        }
        // One deadline also covers provider acquisition and streamed body reads.
        _http = new HttpClient(handler) { Timeout = Timeout.InfiniteTimeSpan };
    }

    public void Dispose() => _http.Dispose();

    private UserBinding? Current()
    {
        try { return _provider.CurrentBinding; }
        catch (Exception) { return null; }
    }

    public async Task<TransportResult> SendAsync(DelegatedClient client, Operation operation,
        Guid correlationId, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(client);
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        deadline.CancelAfter(_timeout);
        var token = deadline.Token;
        var target = client.Binding;
        var endpoint = new Uri(target.Endpoint);
        ApprovedCredential? credential;
        UserBinding? active;
        try
        {
            token.ThrowIfCancellationRequested();
            if (endpoint.AbsoluteUri != target.Endpoint || Current() != target)
                throw new TransportException(TransportError.ContextChanged);
            credential = await _provider.AcquireAsync(target, token).AsTask().WaitAsync(token);
            token.ThrowIfCancellationRequested();
            active = Current();
            if (active != target || (credential is not null && credential.Binding != target))
                throw new TransportException(TransportError.ContextChanged);
            if (credential is null) throw new TransportException(TransportError.SignInUnavailable);
        }
        catch (Exception ex)
        {
            client.Suspend();
            if (cancellationToken.IsCancellationRequested) throw new OperationCanceledException(cancellationToken);
            throw new TransportException(token.IsCancellationRequested ? TransportError.Timeout :
                ex is TransportException t ? t.Error : TransportError.SignInUnavailable);
        }

        // Authentication can be slow. Only start the lease clock after a fresh binding check.
        var exchange = client.Begin(operation, correlationId, active, NowMs);
        try
        {
            using var request = new HttpRequestMessage(HttpMethod.Post, endpoint)
            {
                Content = Mtom.Encode(exchange.Xml)
            };
            request.Headers.Add("SOAPAction", $"\"{CoauthSoap.SoapAction}\"");
            request.Headers.Add("MIME-Version", "1.0");
            credential.Attach(request);
            using var response = await _http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, token);
            int status = (int)response.StatusCode;
            string actual = response.RequestMessage?.RequestUri?.AbsoluteUri ?? "";
            string xml = status == 200 && actual == target.Endpoint
                ? await Mtom.ReadAsync(response.Content, token) : "";
            token.ThrowIfCancellationRequested();

            // Never hand the provider a challenge from a stale or unrelated request.
            if (!client.IsPending(exchange)) return new(exchange, status, Outcome.Ignored);
            active = Current();
            var challenge = Challenge.None;
            if (active == target && actual == target.Endpoint && status is 401 or 403)
            {
                try { challenge = AuthenticationChallenge.Classify(_provider, target, status, response.Headers); }
                catch (Exception) { throw new TransportException(TransportError.SignInUnavailable); }
                active = Current();
                token.ThrowIfCancellationRequested();
            }
            if (active is null)
            {
                if (!client.IsPending(exchange)) return new(exchange, status, Outcome.Ignored);
                client.Suspend();
                return new(exchange, status, Outcome.ContextChanged);
            }
            var result = client.Receive(exchange, active, actual, status, challenge, xml, NowMs);
            return new(exchange, status, result.Outcome, result.Reply);
        }
        catch (Exception ex)
        {
            if (client.IsPending(exchange))
            {
                active = Current();
                if (active == target) client.Fail(exchange, active, NowMs);
                else
                {
                    client.Suspend();
                    if (!cancellationToken.IsCancellationRequested)
                        throw new TransportException(TransportError.ContextChanged);
                }
            }
            if (cancellationToken.IsCancellationRequested) throw new OperationCanceledException(cancellationToken);
            throw new TransportException(ex switch
            {
                _ when token.IsCancellationRequested => TransportError.Timeout,
                TransportException t => t.Error,
                InvalidDataException => TransportError.ProtocolError,
                _ => TransportError.NetworkError
            });
        }
    }
}
