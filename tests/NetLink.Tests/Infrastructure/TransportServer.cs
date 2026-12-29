using System.Threading.Channels;

namespace NetLink.Tests.Infrastructure;

/// <summary>
/// Hosts a real <see cref="INetLinkServer"/> for a single transport and exposes the
/// links it establishes so tests can drive both ends of the connection.
/// </summary>
public sealed class TransportServer : IAsyncDisposable
{
    private readonly CancellationTokenSource shutdown = new();
    private readonly Channel<INetLink> established = Channel.CreateUnbounded<INetLink>();
    private readonly Channel<INetLink> terminated = Channel.CreateUnbounded<INetLink>();
    private readonly object gate = new();
    private readonly List<INetLink> allEstablished = new();
    private readonly List<INetLink> allTerminated = new();
    private readonly Dictionary<INetLink, TaskCompletionSource> terminationWaiters = new();
    private readonly Task runTask;
    private int disposed;

    public TransportEndpoint Endpoint { get; }
    public INetLinkServer Server { get; }
    public Task RunTask => runTask;

    private TransportServer(TransportEndpoint endpoint, INetLinkServer server)
    {
        Endpoint = endpoint;
        Server = server;
        server.LinkEstablished += OnLinkEstablished;
        server.LinkTerminated += OnLinkTerminated;
        runTask = server.Run(shutdown.Token);
        _ = ObserveRunTaskAsync(runTask);
    }

    public static TransportServer Start(TransportEndpoint endpoint, LinkOptions options)
    {
        var server = CreateServer(endpoint, options);
        server.CommandHandler = options.ServerCommandHandler;
        server.QueryHandler = options.ServerQueryHandler;
        return new TransportServer(endpoint, server);
    }

    internal static INetLinkServer CreateServer(TransportEndpoint endpoint, LinkOptions options) => endpoint.Kind switch
    {
        TransportKind.Socket => new NetLinkSocketServer(endpoint.Port, endpoint.Host)
        {
            AllowEncryption = options.AllowEncryption,
            AllowOutgoingCompression = options.AllowOutgoingCompression,
            Certificate = options.ServerCertificate,
            SecurityMode = options.ServerSecurityMode ?? options.SecurityMode,
            WaitForEncryptionHandshake = options.WaitForEncryptionHandshake,
            UseEphemeralSelfSignedCertificate = options.UseEphemeralSelfSignedCertificate,
            RequireClientCertificate = options.RequireClientCertificate,
            TrustedClientCertificate = options.TrustedClientCertificate,
            ClientCertificateValidator = options.ClientCertificateValidator,
            HandshakeTimeout = options.HandshakeTimeout ?? TimeSpan.FromSeconds(10)
        },
        TransportKind.NamedPipe => new NetLinkNamedPipeServer(endpoint.PipeName)
        {
            AllowEncryption = options.AllowEncryption,
            AllowOutgoingCompression = options.AllowOutgoingCompression,
            Certificate = options.ServerCertificate,
            SecurityMode = options.ServerSecurityMode ?? options.SecurityMode,
            WaitForEncryptionHandshake = options.WaitForEncryptionHandshake,
            UseEphemeralSelfSignedCertificate = options.UseEphemeralSelfSignedCertificate,
            RequireClientCertificate = options.RequireClientCertificate,
            TrustedClientCertificate = options.TrustedClientCertificate,
            ClientCertificateValidator = options.ClientCertificateValidator,
            HandshakeTimeout = options.HandshakeTimeout ?? TimeSpan.FromSeconds(10)
        },
        TransportKind.WebSocketBinary or TransportKind.WebSocketText => new NetLinkWebsocketServer(endpoint.Port, endpoint.Host)
        {
            AllowEncryption = options.AllowEncryption,
            AllowOutgoingCompression = options.AllowOutgoingCompression,
            Certificate = options.ServerCertificate,
            SecurityMode = options.ServerSecurityMode ?? options.SecurityMode,
            WaitForEncryptionHandshake = options.WaitForEncryptionHandshake,
            UseEphemeralSelfSignedCertificate = options.UseEphemeralSelfSignedCertificate,
            RequireClientCertificate = options.RequireClientCertificate,
            TrustedClientCertificate = options.TrustedClientCertificate,
            ClientCertificateValidator = options.ClientCertificateValidator,
            HandshakeTimeout = options.HandshakeTimeout ?? TimeSpan.FromSeconds(10)
        },
        _ => throw new ArgumentOutOfRangeException(nameof(endpoint), endpoint.Kind, null)
    };

    private static async Task ObserveRunTaskAsync(Task task)
    {
        try
        {
            await task.ConfigureAwait(false);
        }
        catch
        {
            // Faults are surfaced to tests through WaitForLinkAsync or RunTask.
        }
    }

    private void OnLinkEstablished(INetLink link)
    {
        lock (gate)
        {
            allEstablished.Add(link);
        }
        established.Writer.TryWrite(link);
    }

    private void OnLinkTerminated(INetLink link)
    {
        TaskCompletionSource? waiter = null;
        lock (gate)
        {
            allTerminated.Add(link);
            if (terminationWaiters.Remove(link, out var pending))
            {
                waiter = pending;
            }
        }
        terminated.Writer.TryWrite(link);
        waiter?.TrySetResult();
    }

    public async Task<INetLink> WaitForLinkAsync(TimeSpan? timeout = null)
    {
        var effectiveTimeout = timeout ?? AsyncWait.DefaultTimeout;
        var readTask = established.Reader.ReadAsync().AsTask();
        var delayTask = Task.Delay(effectiveTimeout);
        var completed = await Task.WhenAny(readTask, runTask, delayTask).ConfigureAwait(false);

        if (completed == readTask)
        {
            return await readTask.ConfigureAwait(false);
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
                    $"Server for {Endpoint} stopped before accepting a link: {ex.Message}", ex);
            }

            throw new InvalidOperationException(
                $"Server for {Endpoint} stopped before accepting a link (status: {runTask.Status}).");
        }

        throw new TimeoutException(
            $"Timed out after {effectiveTimeout.TotalSeconds:0.##}s waiting for a server link on {Endpoint}.");
    }

    public async Task WaitForTerminationAsync(INetLink link, TimeSpan? timeout = null)
    {
        var effectiveTimeout = timeout ?? AsyncWait.DefaultTimeout;
        TaskCompletionSource waiter;
        lock (gate)
        {
            if (allTerminated.Contains(link))
            {
                return;
            }
            waiter = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            terminationWaiters[link] = waiter;
        }

        try
        {
            await waiter.Task.WaitAsync(effectiveTimeout).ConfigureAwait(false);
        }
        catch (TimeoutException)
        {
            throw new TimeoutException(
                $"Timed out after {effectiveTimeout.TotalSeconds:0.##}s waiting for link termination on {Endpoint}.");
        }
    }

    public IReadOnlyList<INetLink> EstablishedLinks
    {
        get
        {
            lock (gate)
            {
                return allEstablished.ToList();
            }
        }
    }

    public IReadOnlyList<INetLink> TerminatedLinks
    {
        get
        {
            lock (gate)
            {
                return allTerminated.ToList();
            }
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref disposed, 1) != 0)
        {
            return;
        }

        shutdown.Cancel();

        try
        {
            await runTask.WaitAsync(TimeSpan.FromSeconds(3)).ConfigureAwait(false);
        }
        catch (TimeoutException)
        {
            // The socket/HTTP listeners owned by the library do not always cancel promptly; they are
            // isolated per endpoint and the process will release them.
        }
        catch
        {
            // Cleanup is best-effort.
        }

        foreach (var link in EstablishedLinks)
        {
            link.Dispose();
        }

        Server.Dispose();
        shutdown.Dispose();
    }
}
