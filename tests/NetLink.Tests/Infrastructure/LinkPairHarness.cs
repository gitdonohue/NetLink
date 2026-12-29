namespace NetLink.Tests.Infrastructure;

/// <summary>
/// Starts a server and one connected client over a real transport and exposes both ends.
/// Disposing the harness tears the connection down in a deterministic order.
/// </summary>
public sealed class LinkPairHarness : IAsyncDisposable
{
    public TransportEndpoint Endpoint { get; }
    public TransportServer ServerHost { get; }
    public TransportClient ClientHost { get; }
    public INetLink Client => ClientHost.Link;
    public INetLink ServerLink { get; }

    private LinkPairHarness(
        TransportEndpoint endpoint,
        TransportServer serverHost,
        TransportClient clientHost,
        INetLink serverLink)
    {
        Endpoint = endpoint;
        ServerHost = serverHost;
        ClientHost = clientHost;
        ServerLink = serverLink;
    }

    public static async Task<LinkPairHarness> StartAsync(
        TransportKind kind,
        LinkOptions? options = null,
        TimeSpan? timeout = null)
    {
        options ??= new LinkOptions();
        var effectiveTimeout = timeout ?? AsyncWait.DefaultTimeout;
        var endpoint = TransportEndpoint.Allocate(kind);
        var server = TransportServer.Start(endpoint, options);
        TransportClient? client = null;

        try
        {
            client = TransportClient.Connect(endpoint, options);
            var serverLinkTask = server.WaitForLinkAsync(effectiveTimeout);
            await client.WaitConnectedAsync(effectiveTimeout).ConfigureAwait(false);
            var serverLink = await serverLinkTask.ConfigureAwait(false);
            return new LinkPairHarness(endpoint, server, client, serverLink);
        }
        catch
        {
            if (client is not null)
            {
                await client.DisposeAsync().ConfigureAwait(false);
            }
            await server.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    /// <summary>
    /// Waits for the encryption handshake to finish on both ends (both links have an AES key).
    /// Only meaningful when the server was started with <see cref="LinkOptions.AllowEncryption"/>
    /// and a server certificate.
    /// </summary>
    public Task WaitForEncryptionAsync(TimeSpan? timeout = null)
    {
        var effectiveTimeout = timeout ?? AsyncWait.DefaultTimeout;
        return AsyncWait.WaitUntilAsync(
            () => Client is NetLinkSharedBase clientBase && clientBase.AesKey is not null &&
                  ServerLink is NetLinkSharedBase serverBase && serverBase.AesKey is not null,
            effectiveTimeout,
            "the encryption handshake to complete on both ends");
    }

    public Task WaitForAuthenticationAsync(TimeSpan? timeout = null)
    {
        var effectiveTimeout = timeout ?? AsyncWait.DefaultTimeout;
        return AsyncWait.WaitUntilAsync(
            () => Client is NetLinkSharedBase clientBase && clientBase.IsAuthenticated &&
                  ServerLink is NetLinkSharedBase serverBase && serverBase.IsAuthenticated,
            effectiveTimeout,
            "V2 authentication to complete on both ends");
    }

    public async ValueTask DisposeAsync()
    {
        await ClientHost.DisposeAsync().ConfigureAwait(false);
        await ServerHost.DisposeAsync().ConfigureAwait(false);
    }
}
