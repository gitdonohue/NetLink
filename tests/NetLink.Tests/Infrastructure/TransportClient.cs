namespace NetLink.Tests.Infrastructure;

/// <summary>
/// Hosts a real <see cref="INetLink"/> client for a single transport, tracking its
/// connected/disconnected events and running its receive loop until disposed.
/// </summary>
public sealed class TransportClient : IAsyncDisposable
{
    private readonly CancellationTokenSource shutdown = new();
    private readonly TaskCompletionSource connected = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly TaskCompletionSource disconnected = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly Task runTask;
    private int disposed;

    public TransportKind Kind { get; }
    public INetLink Link { get; }
    public Task RunTask => runTask;
    public Task Connected => connected.Task;
    public Task Disconnected => disconnected.Task;

    private TransportClient(TransportKind kind, INetLink link)
    {
        Kind = kind;
        Link = link;
        link.OnConnected += (_, _) => connected.TrySetResult();
        link.OnDisconnected += (_, _) => disconnected.TrySetResult();
        runTask = Task.Run(() => link.ConnectAndProcess(shutdown.Token));
        _ = ObserveRunTaskAsync(runTask);
    }

    public static TransportClient Connect(TransportEndpoint endpoint, LinkOptions options)
    {
        var link = CreateClient(endpoint, options);
        link.CommandHandler = options.ClientCommandHandler;
        link.QueryHandler = options.ClientQueryHandler;
        return new TransportClient(endpoint.Kind, link);
    }

    private static INetLink CreateClient(TransportEndpoint endpoint, LinkOptions options)
    {
        INetLink link = endpoint.Kind switch
        {
            TransportKind.Socket => new NetLinkSocket(endpoint.Host, endpoint.Port, options.ClientCertificate),
            TransportKind.NamedPipe => new NetLinkNamedPipe(endpoint.Host, endpoint.PipeName, options.ClientCertificate),
            TransportKind.WebSocketBinary => new NetLinkWebsocket(
                endpoint.Host, endpoint.Port, NetLinkWebsocket.EncodingType.Binary, options.ClientCertificate),
            TransportKind.WebSocketText => new NetLinkWebsocket(
                endpoint.Host, endpoint.Port, NetLinkWebsocket.EncodingType.Text, options.ClientCertificate),
            _ => throw new ArgumentOutOfRangeException(nameof(endpoint), endpoint.Kind, null)
        };

        var shared = (NetLinkSharedBase)link;
        shared.SecurityMode = options.ClientSecurityMode ?? options.SecurityMode;
        shared.WaitForEncryptionHandshake = options.WaitForEncryptionHandshake;
        shared.AcceptAnyServerCertificate = options.AcceptAnyServerCertificate;
        shared.TrustedServerCertificate = options.TrustedServerCertificate;
        shared.ServerCertificateValidator = options.ServerCertificateValidator;
        shared.HandshakeTimeout = options.HandshakeTimeout ?? TimeSpan.FromSeconds(10);
        return link;
    }

    private static async Task ObserveRunTaskAsync(Task task)
    {
        try
        {
            await task.ConfigureAwait(false);
        }
        catch
        {
            // Faults are surfaced to tests through WaitConnectedAsync or RunTask.
        }
    }

    public async Task WaitConnectedAsync(TimeSpan? timeout = null)
    {
        var effectiveTimeout = timeout ?? AsyncWait.DefaultTimeout;
        var delayTask = Task.Delay(effectiveTimeout);
        var completed = await Task.WhenAny(connected.Task, runTask, delayTask).ConfigureAwait(false);

        if (completed == connected.Task)
        {
            return;
        }

        if (completed == runTask)
        {
            try
            {
                await runTask.ConfigureAwait(false);
            }
            catch (Exception ex)
            {
                throw new InvalidOperationException(
                    $"Client for {Kind} exited before connecting: {ex.Message}", ex);
            }

            throw new InvalidOperationException(
                $"Client for {Kind} exited before connecting (status: {runTask.Status}).");
        }

        throw new TimeoutException(
            $"Timed out after {effectiveTimeout.TotalSeconds:0.##}s waiting for {Kind} client to connect.");
    }

    public async Task DisconnectAsync(TimeSpan? timeout = null)
    {
        var effectiveTimeout = timeout ?? TimeSpan.FromSeconds(5);
        shutdown.Cancel();

        try
        {
            await runTask.WaitAsync(effectiveTimeout).ConfigureAwait(false);
        }
        catch (TimeoutException)
        {
            // Closing the link unblocks a receive that did not observe cancellation.
            Link.Dispose();
        }
        catch
        {
            // The run task may complete with a cancellation/transport exception during shutdown.
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref disposed, 1) != 0)
        {
            return;
        }

        await DisconnectAsync().ConfigureAwait(false);
        Link.Dispose();
        shutdown.Dispose();
    }
}
