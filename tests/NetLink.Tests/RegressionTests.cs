using System.IO.Pipes;
using System.Net;
using System.Net.Sockets;
using System.Net.WebSockets;
using System.Security.Cryptography;
using System.Text;
using NetLink.Tests.Infrastructure;
using Xunit;

namespace NetLink.Tests;

public class RegressionTests
{
    private static NetLinkSocket NewLink()
    {
        return new NetLinkSocket("127.0.0.1", 0)
        {
            SecurityMode = NetLinkSecurityMode.Legacy
        };
    }

    [Fact]
    public void EnumerateChunks_RespectsSegmentOffsetAndCount()
    {
        byte[] backing = Enumerable.Range(0, 20).Select(i => (byte)i).ToArray();
        var segment = new ArraySegment<byte>(backing, 5, 10); // bytes 5..14

        var chunks = Utilities.EnumerateChunks(segment, 4).ToList();
        byte[] reassembled = chunks.SelectMany(c => Utilities.ToArray(c)).ToArray();

        Assert.Equal(new byte[] { 5, 6, 7, 8, 9, 10, 11, 12, 13, 14 }, reassembled);
        Assert.Equal(new[] { 4, 4, 2 }, chunks.Select(c => c.Count).ToArray());
    }

    [Fact]
    public void RsaEncryptDecrypt_WithNonZeroOffsetSegment_RoundTrips()
    {
        using var rsa = RSA.Create(2048);
        byte[] backing = TestData.Random(600);
        var segment = new ArraySegment<byte>(backing, 10, 500);
        byte[] expected = Utilities.ToArray(segment);

        byte[] encrypted = Utilities.EncryptData(segment, rsa);
        byte[] decrypted = Utilities.DecryptData(new ArraySegment<byte>(encrypted), rsa);

        Assert.Equal(expected, decrypted);
    }

    [Fact]
    public void BinaryDeserialize_HandlesNonZeroArraySegmentOffset()
    {
        using var sender = NewLink();
        using var receiver = NewLink();
        var message = ((INetLink)sender).CreateCommand("offset-check");
        message.Data = TestData.Random(32);

        byte[] payload = message.InternalSerializeBinary(sender);
        byte[] framed = new byte[payload.Length + 5];
        Array.Fill(framed, (byte)0xAA);
        Buffer.BlockCopy(payload, 0, framed, 3, payload.Length);
        var segment = new ArraySegment<byte>(framed, 3, payload.Length);

        var decoded = NetMessage.InternalDeSerializeBinary(segment, receiver);

        Assert.Equal("offset-check", decoded.GetCommand());
        Assert.Equal(message.Data, decoded.Data);
    }

    private sealed class OneByteAtATimeStream : MemoryStream
    {
        public OneByteAtATimeStream(byte[] bytes) : base(bytes) { }

        public override int Read(byte[] buffer, int offset, int count) =>
            base.Read(buffer, offset, Math.Min(1, count));

        public override int Read(Span<byte> buffer)
        {
            Span<byte> one = stackalloc byte[1];
            int n = base.Read(one);
            if (n > 0) one.CopyTo(buffer);
            return n;
        }
    }

    [Fact]
    public void ReadUtf8String_HandlesShortReadsFromUnderlyingStream()
    {
        string expected = "this string spans several short reads";
        byte[] bytes;
        using (var ms = new MemoryStream())
        {
            using (var writer = new BinaryWriter(ms, Encoding.UTF8, leaveOpen: true))
            {
                writer.WriteUtf8String(expected);
            }
            bytes = ms.ToArray();
        }

        using var stream = new OneByteAtATimeStream(bytes);
        using var reader = new BinaryReader(stream);

        Assert.Equal(expected, reader.ReadUtf8String());
    }

    [Theory]
    [MemberData(nameof(TransportData.All), MemberType = typeof(TransportData))]
    public async Task SendCommand_WithCanceledToken_ReturnsFalse(TransportKind kind)
    {
        await using var pair = await LinkPairHarness.StartAsync(kind, timeout: TimeSpan.FromSeconds(10));
        using var cts = new CancellationTokenSource();
        cts.Cancel();

        bool sent = await pair.Client.SendCommand(pair.Client.CreateCommand("canceled"), cts.Token);

        Assert.False(sent);
        Assert.True(pair.Client.IsConnected);
    }

    private sealed class CancelBetweenWritesStream : MemoryStream
    {
        private readonly CancellationTokenSource cancellation;
        private int writes;

        public CancelBetweenWritesStream(CancellationTokenSource cancellation)
        {
            this.cancellation = cancellation;
        }

        public bool Closed { get; private set; }

        public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            await base.WriteAsync(buffer, cancellationToken);
            if (Interlocked.Increment(ref writes) == 1)
            {
                cancellation.Cancel();
            }
        }

        protected override void Dispose(bool disposing)
        {
            Closed = true;
            base.Dispose(disposing);
        }
    }

    [Fact]
    public async Task SocketWrite_CancellationBetweenPrefixAndPayload_ClosesStream()
    {
        using var link = NewLink();
        using var cts = new CancellationTokenSource();
        using var stream = new CancelBetweenWritesStream(cts);

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            link.WritePacket(stream, new byte[] { 1, 2, 3 }, cts.Token));

        Assert.True(stream.Closed);
    }

    [Theory]
    [MemberData(nameof(TransportData.All), MemberType = typeof(TransportData))]
    public async Task PendingQuery_CompletesWhenServerLinkDisconnects(TransportKind kind)
    {
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        await using var pair = await LinkPairHarness.StartAsync(kind, new LinkOptions
        {
            ServerQueryHandler = async (link, query, ct) =>
            {
                entered.TrySetResult();
                await Task.Delay(Timeout.Infinite, ct);
                return link.CreateResponse(query, true, "never");
            }
        }, timeout: TimeSpan.FromSeconds(10));

        var queryTask = pair.Client.SendQuery(pair.Client.CreateQuery("pending"), CancellationToken.None);
        await entered.Task.WithTimeout(TimeSpan.FromSeconds(5), "handler entered");

        pair.ServerLink.Dispose();

        var completed = await Task.WhenAny(queryTask, Task.Delay(TimeSpan.FromSeconds(2)));
        Assert.Same(queryTask, completed);
        var response = await queryTask;
        Assert.False(response.IsValid);
        Assert.Equal("Disconnected", response.GetResponse());
    }

    [Fact]
    public async Task SocketClient_FragmentedGuid_CompletesHandshake()
    {
        int port = PortPicker.GetFreePort();
        using var listener = new TcpListener(IPAddress.Loopback, port);
        listener.Start();
        Guid linkGuid = Guid.NewGuid();
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(8));

        var serverTask = Task.Run(async () =>
        {
            var raw = await listener.AcceptTcpClientAsync(cts.Token);
            var stream = raw.GetStream();
            byte[] guid = linkGuid.ToByteArray();
            await stream.WriteAsync(guid.AsMemory(0, 3), cts.Token);
            await stream.FlushAsync(cts.Token);
            await Task.Delay(50, cts.Token);
            await stream.WriteAsync(guid.AsMemory(3, 5), cts.Token);
            await stream.FlushAsync(cts.Token);
            await Task.Delay(50, cts.Token);
            await stream.WriteAsync(guid.AsMemory(8, 8), cts.Token);
            await stream.FlushAsync(cts.Token);
            return raw;
        });

        using INetLink client = new NetLinkSocket("127.0.0.1", port);
        var connected = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        client.OnConnected += (_, _) => connected.TrySetResult();
        var clientTask = client.ConnectAndProcess(cts.Token);

        try
        {
            using var rawServer = await serverTask.WithTimeout(TimeSpan.FromSeconds(5), "fragmented TCP handshake");
            await connected.Task.WithTimeout(TimeSpan.FromSeconds(5), "TCP OnConnected event");
            Assert.Equal(linkGuid, client.Id);
        }
        finally
        {
            cts.Cancel();
            client.Dispose();
            listener.Stop();
            try { await clientTask.WithTimeout(TimeSpan.FromSeconds(2), "TCP client cleanup"); } catch { }
        }
    }

    [Fact]
    public async Task NamedPipeClient_FragmentedGuid_CompletesHandshake()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        string pipeName = $"NetLinkTests_{Guid.NewGuid():N}";
        Guid linkGuid = Guid.NewGuid();
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(8));
        using var primary = new NamedPipeServerStream(pipeName, PipeDirection.Out, 1, PipeTransmissionMode.Byte, PipeOptions.Asynchronous);
        using var serverOut = new NamedPipeServerStream($"{pipeName}:{linkGuid}:MOSI", PipeDirection.Out, 1, PipeTransmissionMode.Byte, PipeOptions.Asynchronous);
        using var serverIn = new NamedPipeServerStream($"{pipeName}:{linkGuid}:MISO", PipeDirection.In, 1, PipeTransmissionMode.Byte, PipeOptions.Asynchronous);

        var serverTask = Task.Run(async () =>
        {
            await primary.WaitForConnectionAsync(cts.Token);
            byte[] guid = linkGuid.ToByteArray();
            await primary.WriteAsync(guid.AsMemory(0, 5), cts.Token);
            await primary.FlushAsync(cts.Token);
            await Task.Delay(50, cts.Token);
            await primary.WriteAsync(guid.AsMemory(5, 11), cts.Token);
            await primary.FlushAsync(cts.Token);
            await serverOut.WaitForConnectionAsync(cts.Token);
            await serverIn.WaitForConnectionAsync(cts.Token);
        });

        using INetLink client = new NetLinkNamedPipe(".", pipeName);
        var connected = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        client.OnConnected += (_, _) => connected.TrySetResult();
        var clientTask = client.ConnectAndProcess(cts.Token);

        try
        {
            await serverTask.WithTimeout(TimeSpan.FromSeconds(5), "fragmented named-pipe handshake");
            await connected.Task.WithTimeout(TimeSpan.FromSeconds(5), "named-pipe OnConnected event");
            Assert.Equal(linkGuid, client.Id);
        }
        finally
        {
            cts.Cancel();
            client.Dispose();
            try { await clientTask.WithTimeout(TimeSpan.FromSeconds(2), "named-pipe client cleanup"); } catch { }
        }
    }

    [Theory]
    [InlineData(NetLinkWebsocket.EncodingType.Binary)]
    [InlineData(NetLinkWebsocket.EncodingType.Text)]
    public async Task WebSocketClient_FragmentedGuid_CompletesHandshake(NetLinkWebsocket.EncodingType encoding)
    {
        int port = PortPicker.GetFreePort();
        using var listener = new HttpListener();
        listener.Prefixes.Add($"http://localhost:{port}/");
        listener.Start();
        Guid linkGuid = Guid.NewGuid();
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(8));
        byte[] guid = encoding == NetLinkWebsocket.EncodingType.Binary
            ? linkGuid.ToByteArray()
            : Encoding.UTF8.GetBytes(linkGuid.ToString());
        WebSocketMessageType messageType = encoding == NetLinkWebsocket.EncodingType.Binary
            ? WebSocketMessageType.Binary
            : WebSocketMessageType.Text;

        var serverTask = Task.Run(async () =>
        {
            var context = await listener.GetContextAsync();
            var webSocketContext = await context.AcceptWebSocketAsync(null);
            var socket = webSocketContext.WebSocket;
            await socket.SendAsync(new ArraySegment<byte>(guid, 0, 5), messageType, false, cts.Token);
            await Task.Delay(50, cts.Token);
            await socket.SendAsync(new ArraySegment<byte>(guid, 5, guid.Length - 5), messageType, true, cts.Token);
            return socket;
        });

        using INetLink client = new NetLinkWebsocket("localhost", port, encoding)
        {
            SecurityMode = NetLinkSecurityMode.Legacy,
            WaitForEncryptionHandshake = false
        };
        var connected = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        client.OnConnected += (_, _) => connected.TrySetResult();
        var clientTask = client.ConnectAndProcess(cts.Token);

        try
        {
            using var serverSocket = await serverTask.WithTimeout(TimeSpan.FromSeconds(5), "fragmented WebSocket handshake");
            await connected.Task.WithTimeout(TimeSpan.FromSeconds(5), "WebSocket OnConnected event");
            Assert.Equal(linkGuid, client.Id);
        }
        finally
        {
            cts.Cancel();
            client.Dispose();
            listener.Stop();
            try { await clientTask.WithTimeout(TimeSpan.FromSeconds(2), "WebSocket client cleanup"); } catch { }
        }
    }

    [Fact]
    public async Task SocketServer_CancellationStopsListening()
    {
        int port = PortPicker.GetFreePort();
        var server = new NetLinkSocketServer(port, "127.0.0.1");
        using var cts = new CancellationTokenSource();
        var runTask = server.Run(cts.Token);

        cts.Cancel();
        await runTask.WaitAsync(TimeSpan.FromSeconds(3));

        using var probe = new TcpClient();
        await Assert.ThrowsAnyAsync<SocketException>(async () =>
            await probe.ConnectAsync(IPAddress.Loopback, port).WaitAsync(TimeSpan.FromSeconds(6)));

        server.Dispose();
    }

    [Fact]
    public async Task SocketServer_OversizedFrame_RemovesLinkAndRaisesTerminated()
    {
        var endpoint = TransportEndpoint.Allocate(TransportKind.Socket);
        await using var server = TransportServer.Start(endpoint, new LinkOptions());
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(8));
        using var raw = new TcpClient();
        await raw.ConnectAsync(endpoint.Host, endpoint.Port, cts.Token);
        var stream = raw.GetStream();

        byte[] guidBuffer = new byte[16];
        int read = 0;
        while (read < guidBuffer.Length)
        {
            int n = await stream.ReadAsync(guidBuffer.AsMemory(read, guidBuffer.Length - read), cts.Token);
            Assert.True(n > 0);
            read += n;
        }
        var link = await server.WaitForLinkAsync(TimeSpan.FromSeconds(5));

        await stream.WriteAsync(BitConverter.GetBytes(int.MaxValue), cts.Token);
        await stream.FlushAsync(cts.Token);

        await server.WaitForTerminationAsync(link, TimeSpan.FromSeconds(5));
        Assert.DoesNotContain(link, server.Server.GetLinks());
    }

    [Fact]
    public async Task WebSocketServer_MalformedMessage_RemovesLinkAndRaisesTerminated()
    {
        var endpoint = TransportEndpoint.Allocate(TransportKind.WebSocketBinary);
        await using var server = TransportServer.Start(endpoint, new LinkOptions());
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        using var raw = new ClientWebSocket();

        await raw.ConnectAsync(new Uri($"ws://{endpoint.Host}:{endpoint.Port}/"), cts.Token);
        var guidBuffer = new byte[64];
        await raw.ReceiveAsync(new ArraySegment<byte>(guidBuffer), cts.Token);
        var link = await server.WaitForLinkAsync(TimeSpan.FromSeconds(5));

        // Compression flag followed by garbage -> deserialization throws inside Listen.
        await raw.SendAsync(new byte[] { 1, 0xDE, 0xAD, 0xBE }, WebSocketMessageType.Binary, true, cts.Token);

        await server.WaitForTerminationAsync(link, TimeSpan.FromSeconds(2));
        Assert.DoesNotContain(link, server.Server.GetLinks());
    }

    [Fact]
    public async Task WebSocketServer_OversizedMessage_RemovesLinkAndRaisesTerminated()
    {
        var endpoint = TransportEndpoint.Allocate(TransportKind.WebSocketBinary);
        await using var server = TransportServer.Start(endpoint, new LinkOptions());
        server.Server.LinkEstablished += link => ((NetLinkWebsocket)link).MaxIncomingMessageSize = 1024;
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(8));
        using var raw = new ClientWebSocket();

        await raw.ConnectAsync(new Uri($"ws://{endpoint.Host}:{endpoint.Port}/"), cts.Token);
        var guidBuffer = new byte[64];
        await raw.ReceiveAsync(new ArraySegment<byte>(guidBuffer), cts.Token);
        var link = await server.WaitForLinkAsync(TimeSpan.FromSeconds(5));

        await raw.SendAsync(new byte[2048], WebSocketMessageType.Binary, true, cts.Token);

        await server.WaitForTerminationAsync(link, TimeSpan.FromSeconds(5));
        Assert.DoesNotContain(link, server.Server.GetLinks());
    }

    [Fact]
    public async Task WebSocketClient_InvalidGuid_DoesNotRemainConnectedOrHangQueries()
    {
        int port = PortPicker.GetFreePort();
        using var listener = new HttpListener();
        listener.Prefixes.Add($"http://localhost:{port}/");
        listener.Start();
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(8));

        var serverTask = Task.Run(async () =>
        {
            var context = await listener.GetContextAsync();
            var webSocketContext = await context.AcceptWebSocketAsync(null);
            await webSocketContext.WebSocket.SendAsync(
                new byte[] { 1, 2, 3 }, WebSocketMessageType.Binary, true, cts.Token);
            return webSocketContext.WebSocket;
        });

        using INetLink client = new NetLinkWebsocket("localhost", port, NetLinkWebsocket.EncodingType.Binary);
        var clientTask = client.ConnectAndProcess(cts.Token);
        using var serverSocket = await serverTask.WithTimeout(TimeSpan.FromSeconds(5), "raw WebSocket handshake");
        await clientTask.WithTimeout(TimeSpan.FromSeconds(5), "client processing after invalid GUID");

        Assert.False(client.IsConnected);
        var response = await client.SendQuery(client.CreateQuery("no-receiver"), CancellationToken.None)
            .WithTimeout(TimeSpan.FromSeconds(2), "query after invalid GUID");
        Assert.False(response.IsValid);
        Assert.Equal("Not connected", response.GetResponse());
    }

    [Fact]
    public async Task QueryHandlerException_ReturnsInvalidResponseInsteadOfHanging()
    {
        await using var pair = await LinkPairHarness.StartAsync(TransportKind.Socket, new LinkOptions
        {
            ServerQueryHandler = (_, _, _) => throw new InvalidOperationException("handler boom")
        }, timeout: TimeSpan.FromSeconds(10));

        var response = await pair.Client.SendQuery(pair.Client.CreateQuery("boom"), CancellationToken.None)
            .WaitAsync(TimeSpan.FromSeconds(2));

        Assert.False(response.IsValid);
    }

    [Fact]
    public async Task NamedPipe_IsConnectedAfterServerDisconnect_DoesNotThrowAndIsFalse()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        await using var pair = await LinkPairHarness.StartAsync(TransportKind.NamedPipe, timeout: TimeSpan.FromSeconds(10));
        await pair.ClientHost.DisposeAsync();
        await pair.ClientHost.Disconnected.WithTimeout(TimeSpan.FromSeconds(5), "client disconnected");

        Assert.False(pair.Client.IsConnected);
    }

    [Fact]
    public async Task GetLinks_ConcurrentWithConnectDisconnect_DoesNotThrow()
    {
        var endpoint = TransportEndpoint.Allocate(TransportKind.Socket);
        var options = new LinkOptions();
        await using var server = TransportServer.Start(endpoint, options);

        using var stop = new CancellationTokenSource(TimeSpan.FromSeconds(8));
        var errors = new System.Collections.Concurrent.ConcurrentBag<Exception>();
        var pollers = Enumerable.Range(0, 3).Select(pollerIndex => Task.Run(() =>
        {
            try
            {
                while (!stop.IsCancellationRequested)
                {
                    foreach (var link in server.Server.GetLinks())
                    {
                        _ = link.Id;
                    }
                }
            }
            catch (Exception ex)
            {
                errors.Add(ex);
            }
        })).ToArray();

        for (int i = 0; i < 15; i++)
        {
            var client = TransportClient.Connect(endpoint, options);
            await client.WaitConnectedAsync(TimeSpan.FromSeconds(5));
            var link = await server.WaitForLinkAsync(TimeSpan.FromSeconds(5));
            await client.DisposeAsync();
            await server.WaitForTerminationAsync(link, TimeSpan.FromSeconds(5));
        }

        stop.Cancel();
        await Task.WhenAll(pollers);
        Assert.Empty(errors);
    }

    [Fact]
    public async Task SocketServer_ClientResetBeforeHandshake_DoesNotKillAcceptLoop()
    {
        int port = PortPicker.GetFreePort();
        using var serverCts = new CancellationTokenSource();
        using var clientCts = new CancellationTokenSource();
        using var server = new NetLinkSocketServer(port, "127.0.0.1")
        {
            AllowEncryption = false,
            SecurityMode = NetLinkSecurityMode.Legacy,
            QueryHandler = (link, query, _) => Task.FromResult(link.CreateResponse(query, true, "alive"))
        };
        var runTask = server.Run(serverCts.Token);

        for (int i = 0; i < 10 && !runTask.IsFaulted; i++)
        {
            using var raw = new TcpClient();
            raw.LingerState = new LingerOption(true, 0);
            await raw.ConnectAsync(IPAddress.Loopback, port);
            raw.Client.Close();
            await Task.Delay(20);
        }
        await Task.Delay(200);
        Assert.False(runTask.IsFaulted, runTask.Exception?.ToString());

        INetLink client = new NetLinkSocket("127.0.0.1", port)
        {
            SecurityMode = NetLinkSecurityMode.Legacy,
            WaitForEncryptionHandshake = false
        };
        var connected = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        client.OnConnected += (_, _) => connected.TrySetResult();
        var clientTask = Task.Run(() => client.ConnectAndProcess(clientCts.Token));

        try
        {
            await connected.Task.WithTimeout(TimeSpan.FromSeconds(5), "client connected after resets");
            var response = await client.SendQuery(client.CreateQuery("alive"), CancellationToken.None)
                .WithTimeout(TimeSpan.FromSeconds(5), "query after resets");
            Assert.True(response.IsValid);
            Assert.Equal("alive", response.GetResponse());
        }
        finally
        {
            clientCts.Cancel();
            client.Dispose();
            serverCts.Cancel();
            try { await runTask.WaitAsync(TimeSpan.FromSeconds(3)); } catch (TimeoutException) { }
            try { await clientTask.WaitAsync(TimeSpan.FromSeconds(3)); } catch (Exception) { }
        }
    }

    [Fact]
    public async Task SemaphoreLock_CancelAfterAcquire_DoesNotLeakSemaphore()
    {
        for (int i = 0; i < 200; i++)
        {
            using var semaphore = new SemaphoreSlim(0, 1);
            using var cts = new CancellationTokenSource();

            Task<IDisposable> task = Utilities.SemaphoreLock.AcquireLockAsync(semaphore, cts.Token);
            semaphore.Release();
            cts.Cancel();

            try
            {
                using IDisposable acquired = await task.WaitAsync(TimeSpan.FromSeconds(2));
            }
            catch (OperationCanceledException)
            {
            }

            Assert.True(semaphore.CurrentCount == 1, $"iteration {i}: semaphore leaked, count={semaphore.CurrentCount}");
        }
    }

    [Fact]
    public async Task GetCertificate_ConcurrentFirstLookup_IsThreadSafe()
    {
        string name = "NetLinkTestMissing_" + Guid.NewGuid().ToString("N");
        using var start = new ManualResetEventSlim(false);

        var tasks = Enumerable.Range(0, 6).Select(_ => Task.Run(() =>
        {
            start.Wait();
            return Utilities.GetCertificate(name);
        })).ToArray();

        start.Set();
        var results = await Task.WhenAll(tasks).WaitAsync(TimeSpan.FromSeconds(10));
        Assert.All(results, Assert.Null);
    }

    [Fact]
    public async Task WebSocketServer_CancellationStopsListening()
    {
        int port = PortPicker.GetFreePort();
        using var server = new NetLinkWebsocketServer(port, "localhost");
        using var cts = new CancellationTokenSource();
        var runTask = server.Run(cts.Token);

        cts.Cancel();
        await runTask.WaitAsync(TimeSpan.FromSeconds(3));

        using var probe = new TcpClient();
        await Assert.ThrowsAnyAsync<SocketException>(async () =>
            await probe.ConnectAsync("localhost", port).WaitAsync(TimeSpan.FromSeconds(6)));
    }

    [Fact]
    public async Task NamedPipeServer_MalformedMessage_RemovesLinkAndRaisesTerminated()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        var endpoint = TransportEndpoint.Allocate(TransportKind.NamedPipe);
        await using var server = TransportServer.Start(endpoint, new LinkOptions());
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(8));

        using var primary = new NamedPipeClientStream(".", endpoint.PipeName, PipeDirection.In, PipeOptions.Asynchronous);
        await primary.ConnectAsync(2000, cts.Token);
        byte[] guidBuffer = new byte[16];
        int read = 0;
        while (read < guidBuffer.Length)
        {
            int n = await primary.ReadAsync(guidBuffer.AsMemory(read, guidBuffer.Length - read), cts.Token);
            Assert.True(n > 0);
            read += n;
        }
        primary.Dispose();

        Guid linkGuid = new Guid(guidBuffer);
        using var clientIn = new NamedPipeClientStream(".", $"{endpoint.PipeName}:{linkGuid}:MOSI", PipeDirection.In, PipeOptions.Asynchronous);
        using var clientOut = new NamedPipeClientStream(".", $"{endpoint.PipeName}:{linkGuid}:MISO", PipeDirection.Out, PipeOptions.Asynchronous);
        await clientIn.ConnectAsync(cts.Token);
        await clientOut.ConnectAsync(cts.Token);
        var link = await server.WaitForLinkAsync(TimeSpan.FromSeconds(5));

        // Compression flag followed by garbage inside a valid length-prefixed frame.
        byte[] frame = { 4, 0, 0, 0, 1, 0xDE, 0xAD, 0xBE };
        await clientOut.WriteAsync(frame, cts.Token);
        await clientOut.FlushAsync(cts.Token);

        await server.WaitForTerminationAsync(link, TimeSpan.FromSeconds(5));
        Assert.DoesNotContain(link, server.Server.GetLinks());
    }

    [Theory]
    [InlineData(0)]
    [InlineData(int.MaxValue)]
    public async Task NamedPipeClient_InvalidFrameLength_RaisesDisconnectedWithoutFaulting(int frameLength)
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        string pipeName = $"NetLinkTests_{Guid.NewGuid():N}";
        Guid linkGuid = Guid.NewGuid();
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(8));
        using var primary = new NamedPipeServerStream(pipeName, PipeDirection.Out, 1, PipeTransmissionMode.Byte, PipeOptions.Asynchronous);
        using var serverOut = new NamedPipeServerStream($"{pipeName}:{linkGuid}:MOSI", PipeDirection.Out, 1, PipeTransmissionMode.Byte, PipeOptions.Asynchronous);
        using var serverIn = new NamedPipeServerStream($"{pipeName}:{linkGuid}:MISO", PipeDirection.In, 1, PipeTransmissionMode.Byte, PipeOptions.Asynchronous);

        var serverTask = Task.Run(async () =>
        {
            await primary.WaitForConnectionAsync(cts.Token);
            await primary.WriteAsync(linkGuid.ToByteArray(), cts.Token);
            await serverOut.WaitForConnectionAsync(cts.Token);
            await serverIn.WaitForConnectionAsync(cts.Token);
            await serverOut.WriteAsync(BitConverter.GetBytes(frameLength), cts.Token);
            await serverOut.FlushAsync(cts.Token);
        });

        using var client = new NetLinkNamedPipe(".", pipeName);
        var disconnected = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        client.OnDisconnected += (_, _) => disconnected.TrySetResult();

        var clientTask = client.ConnectAndProcess(cts.Token);
        await serverTask.WithTimeout(TimeSpan.FromSeconds(5), "raw named-pipe server handshake");
        await clientTask.WithTimeout(TimeSpan.FromSeconds(5), "client processing after invalid frame length");
        await disconnected.Task.WithTimeout(TimeSpan.FromSeconds(5), "client OnDisconnected event");
    }

    [Theory]
    [MemberData(nameof(TransportData.All), MemberType = typeof(TransportData))]
    public async Task ConnectAndProcess_WithAlreadyCanceledToken_CompletesWithoutThrowing(TransportKind kind)
    {
        var endpoint = TransportEndpoint.Allocate(kind);
        INetLink link = kind switch
        {
            TransportKind.Socket => new NetLinkSocket(endpoint.Host, endpoint.Port),
            TransportKind.NamedPipe => new NetLinkNamedPipe(endpoint.Host, endpoint.PipeName),
            TransportKind.WebSocketBinary => new NetLinkWebsocket(endpoint.Host, endpoint.Port, NetLinkWebsocket.EncodingType.Binary),
            TransportKind.WebSocketText => new NetLinkWebsocket(endpoint.Host, endpoint.Port, NetLinkWebsocket.EncodingType.Text),
            _ => throw new ArgumentOutOfRangeException(nameof(kind))
        };
        using var cts = new CancellationTokenSource();
        cts.Cancel();

        try
        {
            await link.ConnectAndProcess(cts.Token).WaitAsync(TimeSpan.FromSeconds(3));
            Assert.False(link.IsConnected);
        }
        finally
        {
            link.Dispose();
        }
    }
}
