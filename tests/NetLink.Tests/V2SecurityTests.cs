using System.Net.WebSockets;
using System.Security.Cryptography;
using System.Text;
using NetLink.Tests.Infrastructure;
using Xunit;

namespace NetLink.Tests;

public class V2SecurityTests
{
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(15);

    private static bool IsEncrypted(INetLink link) => link switch
    {
        NetLinkSocket socket => socket.IsEncrypted,
        NetLinkNamedPipe pipe => pipe.IsEncrypted,
        NetLinkWebsocket websocket => websocket.IsEncrypted,
        _ => throw new InvalidOperationException($"Unexpected link type {link.GetType().Name}.")
    };

    private static async Task<byte[]> ReceiveBinaryAsync(ClientWebSocket socket, CancellationToken ct)
    {
        byte[] buffer = new byte[4096];
        using MemoryStream message = new();
        WebSocketReceiveResult result;
        do
        {
            result = await socket.ReceiveAsync(buffer, ct);
            Assert.Equal(WebSocketMessageType.Binary, result.MessageType);
            message.Write(buffer, 0, result.Count);
        }
        while (!result.EndOfMessage);
        return message.ToArray();
    }

    [Fact]
    public async Task WebSocket_V2SubProtocol_SelectsBinaryUnencryptedHandshake()
    {
        var endpoint = TransportEndpoint.Allocate(TransportKind.WebSocketBinary);
        await using var server = TransportServer.Start(endpoint, new LinkOptions
        {
            AllowEncryption = false,
            ServerSecurityMode = NetLinkSecurityMode.RequireV2
        });
        using var cts = new CancellationTokenSource(Timeout);
        using var raw = new ClientWebSocket();
        raw.Options.AddSubProtocol("netlink-v2");
        raw.Options.SetRequestHeader("User-Agent", "Mozilla/5.0 NetLinkRawTest");
        await raw.ConnectAsync(new Uri($"ws://{endpoint.Host}:{endpoint.Port}/"), cts.Token);

        Assert.Equal("netlink-v2", raw.SubProtocol);
        byte[] guidBytes = await ReceiveBinaryAsync(raw, cts.Token);
        Assert.Equal(16, guidBytes.Length);

        byte[] handshakeBytes = await ReceiveBinaryAsync(raw, cts.Token);
        using var helper = new NetLinkSocket("127.0.0.1", 0)
        {
            SecurityMode = NetLinkSecurityMode.Legacy
        };
        NetMessage handshake = NetMessage.InternalDeSerializeBinary(new ArraySegment<byte>(handshakeBytes), helper);
        Assert.Equal("StartEncrypt", handshake.GetQuery());
        Assert.Equal("2", handshake.GetHeader("protocolVersion"));
        Assert.Equal("0", handshake.GetHeader("v2Encryption"));
        Assert.False(handshake.IsQueryResponse);

        NetMessage response = ((INetLink)helper).CreateQuery("StartEncrypt");
        response.QueryId = handshake.QueryId;
        response.IsQueryResponse = true;
        response.Headers["protocolVersion"] = "2";
        response.Headers["v2Encryption"] = "0";
        byte[] responseBytes = response.InternalSerializeBinary(helper);
        await raw.SendAsync(new ArraySegment<byte>(responseBytes), WebSocketMessageType.Binary, true, cts.Token);

        var link = await server.WaitForLinkAsync(TimeSpan.FromSeconds(5));
        await AsyncWait.WaitUntilAsync(
            () => link.ProtocolVersion == 2,
            TimeSpan.FromSeconds(5),
            "unencrypted V2 WebSocket handshake");
        Assert.False(link.IsAuthenticated);
        raw.Abort();
    }

    [Fact]
    public void DefaultSecurityMode_IsRequireV2()
    {
        using var socketClient = new NetLinkSocket("127.0.0.1", 1);
        using var pipeClient = new NetLinkNamedPipe(".", "NetLinkTests_DefaultMode");
        using var webSocketClient = new NetLinkWebsocket("localhost", 1, NetLinkWebsocket.EncodingType.Binary);
        using var socketServer = new NetLinkSocketServer(0, "127.0.0.1");
        using var pipeServer = new NetLinkNamedPipeServer("NetLinkTests_DefaultMode");
        using var webSocketServer = new NetLinkWebsocketServer(0, "localhost");
        using var aggregate = new NetLinkAggregateServer(Array.Empty<INetLinkServer>());

        Assert.Equal(NetLinkSecurityMode.RequireV2, ((INetLink)socketClient).SecurityMode);
        Assert.Equal(NetLinkSecurityMode.RequireV2, ((INetLink)pipeClient).SecurityMode);
        Assert.Equal(NetLinkSecurityMode.RequireV2, ((INetLink)webSocketClient).SecurityMode);
        Assert.Equal(NetLinkSecurityMode.RequireV2, ((INetLinkServer)socketServer).SecurityMode);
        Assert.Equal(NetLinkSecurityMode.RequireV2, ((INetLinkServer)pipeServer).SecurityMode);
        Assert.Equal(NetLinkSecurityMode.RequireV2, ((INetLinkServer)webSocketServer).SecurityMode);
        Assert.Equal(NetLinkSecurityMode.RequireV2, ((INetLinkServer)aggregate).SecurityMode);
        Assert.True(((INetLink)socketClient).WaitForEncryptionHandshake);
        Assert.True(((INetLink)pipeClient).WaitForEncryptionHandshake);
        Assert.True(((INetLink)webSocketClient).WaitForEncryptionHandshake);
        Assert.True(((INetLinkServer)socketServer).WaitForEncryptionHandshake);
        Assert.True(((INetLinkServer)pipeServer).WaitForEncryptionHandshake);
        Assert.True(((INetLinkServer)webSocketServer).WaitForEncryptionHandshake);
        Assert.True(((INetLinkServer)aggregate).WaitForEncryptionHandshake);
    }

    [Fact]
    public async Task DefaultSocketServerAndClient_AuthenticateWithV2()
    {
        using var certificate = TestCertificate.Create("NetLinkV2Default");
        int port = PortPicker.GetFreePort();
        var received = new TaskCompletionSource<NetMessage>(TaskCreationOptions.RunContinuationsAsynchronously);
        using var server = new NetLinkSocketServer(port, "127.0.0.1")
        {
            Certificate = certificate,
            QueryHandler = (link, query, _) =>
            {
                received.TrySetResult(query);
                return Task.FromResult(link.CreateResponse(query, true, "default-v2"));
            }
        };
        using var serverCts = new CancellationTokenSource();
        var serverTask = server.Run(serverCts.Token);

        using var client = new NetLinkSocket("127.0.0.1", port)
        {
            TrustedServerCertificate = certificate
        };
        using var clientCts = new CancellationTokenSource();
        var connected = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        client.OnConnected += (_, _) => connected.TrySetResult();
        var clientTask = client.ConnectAndProcess(clientCts.Token);

        try
        {
            await connected.Task.WithTimeout(Timeout, "default V2 client connect");
            await AsyncWait.WaitUntilAsync(() => client.IsAuthenticated, Timeout, "default client V2 authentication");
            var response = await ((INetLink)client).SendQuery(((INetLink)client).CreateQuery("default"), CancellationToken.None)
                .WithTimeout(Timeout, "default V2 query");
            var serverQuery = await received.Task.WithTimeout(Timeout, "default V2 server query");

            Assert.True(response.IsValid);
            Assert.True(response.IsEncrypted);
            Assert.True(response.IsVerified);
            Assert.Equal("default-v2", response.GetResponse());
            Assert.True(serverQuery.IsEncrypted);
            Assert.True(serverQuery.IsVerified);
        }
        finally
        {
            clientCts.Cancel();
            serverCts.Cancel();
            client.Dispose();
            server.Dispose();
            try { await clientTask.WithTimeout(TimeSpan.FromSeconds(2), "client cleanup"); } catch { }
            try { await serverTask.WithTimeout(TimeSpan.FromSeconds(2), "server cleanup"); } catch { }
        }
    }

    [Theory]
    [MemberData(nameof(TransportData.Binary), MemberType = typeof(TransportData))]
    public async Task V2_EphemeralSelfSignedCertificate_EncryptsWithExplicitAcceptance(TransportKind kind)
    {
        await using var pair = await LinkPairHarness.StartAsync(kind, new LinkOptions
        {
            AllowEncryption = true,
            SecurityMode = NetLinkSecurityMode.RequireV2,
            UseEphemeralSelfSignedCertificate = true,
            AcceptAnyServerCertificate = true,
            ServerQueryHandler = (link, query, _) =>
                Task.FromResult(link.CreateResponse(query, true, "ephemeral-v2"))
        }, Timeout);

        await pair.WaitForAuthenticationAsync(Timeout);
        Assert.True(pair.Client.IsAuthenticated);
        Assert.True(pair.ServerLink.IsAuthenticated);
        Assert.True(pair.Client.IsVerified);
        Assert.True(IsEncrypted(pair.Client));
        Assert.True(IsEncrypted(pair.ServerLink));

        var response = await pair.Client.SendQuery(pair.Client.CreateQuery("ephemeral"), CancellationToken.None)
            .WithTimeout(Timeout, "ephemeral certificate query");
        Assert.True(response.IsValid);
        Assert.True(response.IsEncrypted);
        Assert.True(response.IsVerified);
        Assert.Equal("ephemeral-v2", response.GetResponse());
    }

    [Fact]
    public async Task V2_EphemeralSelfSignedCertificate_IsRejectedWithoutExplicitAcceptance()
    {
        await using var pair = await LinkPairHarness.StartAsync(TransportKind.Socket, new LinkOptions
        {
            AllowEncryption = true,
            SecurityMode = NetLinkSecurityMode.RequireV2,
            UseEphemeralSelfSignedCertificate = true,
            AcceptAnyServerCertificate = false,
            HandshakeTimeout = TimeSpan.FromSeconds(2)
        }, Timeout);

        await pair.ClientHost.Disconnected.WithTimeout(Timeout, "client to reject untrusted ephemeral certificate");
        Assert.False(pair.Client.IsAuthenticated);
        Assert.False(pair.ServerLink.IsAuthenticated);
    }

    [Fact]
    public async Task V2_ConfiguredCertificate_TakesPrecedenceOverEphemeralOption()
    {
        using var certificate = TestCertificate.Create("NetLinkConfiguredPrecedence");
        await using var pair = await LinkPairHarness.StartAsync(TransportKind.Socket, new LinkOptions
        {
            AllowEncryption = true,
            SecurityMode = NetLinkSecurityMode.RequireV2,
            ServerCertificate = certificate,
            UseEphemeralSelfSignedCertificate = true,
            TrustedServerCertificate = certificate,
            ServerQueryHandler = (link, query, _) =>
                Task.FromResult(link.CreateResponse(query, true, "configured"))
        }, Timeout);

        await pair.WaitForAuthenticationAsync(Timeout);
        var response = await pair.Client.SendQuery(pair.Client.CreateQuery("configured"), CancellationToken.None)
            .WithTimeout(Timeout, "configured certificate query");
        Assert.True(response.IsValid);
        Assert.Equal("configured", response.GetResponse());
    }

    [Theory]
    [MemberData(nameof(TransportData.Binary), MemberType = typeof(TransportData))]
    public async Task V2_RequireV2WithoutEncryption_UsesUnencryptedV2Links(TransportKind kind)
    {
        using var certificate = TestCertificate.Create("NetLinkV2Plaintext");
        var captured = new TaskCompletionSource<NetMessage>(TaskCreationOptions.RunContinuationsAsynchronously);

        await using var pair = await LinkPairHarness.StartAsync(kind, new LinkOptions
        {
            AllowEncryption = false,
            SecurityMode = NetLinkSecurityMode.RequireV2,
            ServerCertificate = certificate,
            ServerQueryHandler = (link, query, _) =>
            {
                captured.TrySetResult(query);
                return Task.FromResult(link.CreateResponse(query, true, "plaintext-v2"));
            }
        }, Timeout);

        await AsyncWait.WaitUntilAsync(
            () => pair.Client.ProtocolVersion == 2 && pair.ServerLink.ProtocolVersion == 2,
            Timeout,
            "unencrypted V2 negotiation");
        Assert.False(pair.Client.IsAuthenticated);
        Assert.False(pair.ServerLink.IsAuthenticated);
        Assert.False(pair.Client.IsVerified);
        Assert.False(pair.ServerLink.IsVerified);
        Assert.False(IsEncrypted(pair.Client));
        Assert.False(IsEncrypted(pair.ServerLink));

        var response = await pair.Client.SendQuery(pair.Client.CreateQuery("plaintext"), CancellationToken.None)
            .WithTimeout(Timeout, "unencrypted V2 query");
        var serverQuery = await captured.Task.WithTimeout(Timeout, "unencrypted V2 server query");

        Assert.True(response.IsValid);
        Assert.False(response.IsEncrypted);
        Assert.False(response.IsVerified);
        Assert.Equal(2, response.ProtocolVersion);
        Assert.Equal("plaintext-v2", response.GetResponse());
        Assert.False(serverQuery.IsEncrypted);
        Assert.False(serverQuery.IsVerified);
        Assert.Equal(2, serverQuery.ProtocolVersion);
    }

    [Fact]
    public async Task V2_RequireV2WithoutEncryption_StillRejectsLegacyClient()
    {
        await using var pair = await LinkPairHarness.StartAsync(TransportKind.Socket, new LinkOptions
        {
            AllowEncryption = false,
            ServerSecurityMode = NetLinkSecurityMode.RequireV2,
            ClientSecurityMode = NetLinkSecurityMode.Legacy,
            HandshakeTimeout = TimeSpan.FromMilliseconds(500)
        }, Timeout);

        await pair.ServerHost.WaitForTerminationAsync(pair.ServerLink, Timeout);
        Assert.Equal(1, pair.ServerLink.ProtocolVersion);
    }

    [Theory]
    [MemberData(nameof(TransportData.Binary), MemberType = typeof(TransportData))]
    public async Task V2_Auto_AuthenticatesAndEncryptsBothDirections(TransportKind kind)
    {
        using var serverCertificate = TestCertificate.Create("NetLinkV2Server");
        var serverReceivedCommand = new TaskCompletionSource<NetMessage>(TaskCreationOptions.RunContinuationsAsynchronously);
        var clientReceivedCommand = new TaskCompletionSource<NetMessage>(TaskCreationOptions.RunContinuationsAsynchronously);
        var responsePayload = TestData.Compressible(16 * 1024);

        await using var pair = await LinkPairHarness.StartAsync(kind, new LinkOptions
        {
            AllowEncryption = true,
            SecurityMode = NetLinkSecurityMode.Auto,
            ServerCertificate = serverCertificate,
            TrustedServerCertificate = serverCertificate,
            ServerCommandHandler = (_, command, _) =>
            {
                serverReceivedCommand.TrySetResult(command);
                return Task.CompletedTask;
            },
            ClientCommandHandler = (_, command, _) =>
            {
                clientReceivedCommand.TrySetResult(command);
                return Task.CompletedTask;
            },
            ServerQueryHandler = (link, query, _) =>
            {
                var response = link.CreateResponse(query, valid: true, "v2-answer");
                response.AddHeader("secret", "protected");
                response.Data = responsePayload;
                return Task.FromResult(response);
            }
        }, Timeout);

        await pair.WaitForAuthenticationAsync(Timeout);
        Assert.True(pair.Client.IsAuthenticated);
        Assert.True(pair.ServerLink.IsAuthenticated);
        Assert.True(pair.Client.IsVerified);
        Assert.False(pair.ServerLink.IsVerified);
        Assert.Equal(2, pair.Client.ProtocolVersion);
        Assert.Equal(2, pair.ServerLink.ProtocolVersion);
        Assert.True(IsEncrypted(pair.Client));
        Assert.True(IsEncrypted(pair.ServerLink));

        var commandData = TestData.Random(2048);
        var command = pair.Client.CreateCommand("secure-command").AddHeader("token", "secret-token");
        command.Data = commandData;
        Assert.True(await pair.Client.SendCommand(command, CancellationToken.None));
        var receivedCommand = await serverReceivedCommand.Task.WithTimeout(Timeout, "V2 command reception");
        Assert.True(receivedCommand.IsEncrypted);
        Assert.True(receivedCommand.IsVerified);
        Assert.Equal(2, receivedCommand.ProtocolVersion);
        Assert.Equal(commandData, receivedCommand.Data);

        var query = pair.Client.CreateQuery("secure-query").AddHeader("k", "v");
        var response = await pair.Client.SendQuery(query, CancellationToken.None)
            .WithTimeout(Timeout, "V2 query response");
        Assert.True(response.IsValid);
        Assert.True(response.IsEncrypted);
        Assert.True(response.IsVerified);
        Assert.True(response.IsCompressed);
        Assert.Equal("v2-answer", response.GetResponse());
        Assert.Equal("protected", response.GetHeader("secret"));
        Assert.Equal(responsePayload, response.Data);

        var push = pair.ServerLink.CreateCommand("server-push");
        push.Data = Encoding.UTF8.GetBytes("server-v2-payload");
        Assert.True(await pair.ServerLink.SendCommand(push, CancellationToken.None));
        var receivedPush = await clientReceivedCommand.Task.WithTimeout(Timeout, "V2 server push");
        Assert.True(receivedPush.IsEncrypted);
        Assert.True(receivedPush.IsVerified);
        Assert.Equal(Encoding.UTF8.GetBytes("server-v2-payload"), receivedPush.Data);
    }

    [Theory]
    [MemberData(nameof(TransportData.Binary), MemberType = typeof(TransportData))]
    public async Task V2_RequireWithMutualCertificates_VerifiesBothPeers(TransportKind kind)
    {
        using var serverCertificate = TestCertificate.Create("NetLinkV2ServerMutual");
        using var clientCertificate = TestCertificate.Create("NetLinkV2ClientMutual");

        await using var pair = await LinkPairHarness.StartAsync(kind, new LinkOptions
        {
            AllowEncryption = true,
            SecurityMode = NetLinkSecurityMode.RequireV2,
            RequireClientCertificate = true,
            ServerCertificate = serverCertificate,
            ClientCertificate = clientCertificate,
            TrustedServerCertificate = serverCertificate,
            TrustedClientCertificate = clientCertificate,
            ServerQueryHandler = (link, query, _) =>
                Task.FromResult(link.CreateResponse(query, true, "mutual-ok"))
        }, Timeout);

        await pair.WaitForAuthenticationAsync(Timeout);
        Assert.True(pair.Client.IsAuthenticated);
        Assert.True(pair.ServerLink.IsAuthenticated);
        Assert.True(pair.Client.IsVerified);
        Assert.True(pair.ServerLink.IsVerified);

        var response = await pair.Client.SendQuery(pair.Client.CreateQuery("mutual"), CancellationToken.None)
            .WithTimeout(Timeout, "mutual V2 query");
        Assert.True(response.IsValid);
        Assert.True(response.IsEncrypted);
        Assert.True(response.IsVerified);
        Assert.Equal("mutual-ok", response.GetResponse());
    }

    [Fact]
    public async Task V2_AutoWithEcdsaServerCertificate_Works()
    {
        using var serverCertificate = TestCertificate.CreateEcdsa("NetLinkV2EcdsaServer");
        await using var pair = await LinkPairHarness.StartAsync(TransportKind.Socket, new LinkOptions
        {
            AllowEncryption = true,
            SecurityMode = NetLinkSecurityMode.Auto,
            ServerCertificate = serverCertificate,
            TrustedServerCertificate = serverCertificate,
            ServerQueryHandler = (link, query, _) =>
                Task.FromResult(link.CreateResponse(query, true, "ecdsa-v2"))
        }, Timeout);

        await pair.WaitForAuthenticationAsync(Timeout);
        Assert.True(pair.Client.IsAuthenticated);
        var response = await pair.Client.SendQuery(pair.Client.CreateQuery("ecdsa"), CancellationToken.None)
            .WithTimeout(Timeout, "ECDSA V2 query");
        Assert.True(response.IsValid);
        Assert.True(response.IsEncrypted);
        Assert.Equal("ecdsa-v2", response.GetResponse());
    }

    [Fact]
    public async Task V2_AutoFallsBackToLegacy_WhenEitherPeerIsLegacy()
    {
        var response = await RunFallbackAsync(serverMode: NetLinkSecurityMode.Auto, clientMode: NetLinkSecurityMode.Legacy);
        Assert.False(response.IsVerified);

        response = await RunFallbackAsync(serverMode: NetLinkSecurityMode.Legacy, clientMode: NetLinkSecurityMode.Auto);
        Assert.False(response.IsVerified);

        static async Task<NetMessage> RunFallbackAsync(NetLinkSecurityMode serverMode, NetLinkSecurityMode clientMode)
        {
            using var cert = TestCertificate.Create("NetLinkV2Fallback");
            await using var pair = await LinkPairHarness.StartAsync(TransportKind.Socket, new LinkOptions
            {
                AllowEncryption = true,
                ServerSecurityMode = serverMode,
                ClientSecurityMode = clientMode,
                ServerCertificate = cert,
                TrustedServerCertificate = cert,
                ServerQueryHandler = (link, query, _) =>
                    Task.FromResult(link.CreateResponse(query, true, "legacy-fallback"))
            }, Timeout);
            await pair.WaitForEncryptionAsync(Timeout);
            Assert.False(pair.Client.IsAuthenticated);
            Assert.False(pair.Client.IsVerified);
            var answer = await pair.Client.SendQuery(pair.Client.CreateQuery("fallback"), CancellationToken.None)
                .WithTimeout(Timeout, "legacy fallback query");
            Assert.True(answer.IsValid);
            Assert.Equal("legacy-fallback", answer.GetResponse());
            return answer;
        }
    }

    [Theory]
    [MemberData(nameof(TransportData.Binary), MemberType = typeof(TransportData))]
    public async Task V2_RequireServer_RejectsLegacyClient(TransportKind kind)
    {
        using var serverCertificate = TestCertificate.Create("NetLinkV2RequireServer");
        await using var pair = await LinkPairHarness.StartAsync(kind, new LinkOptions
        {
            AllowEncryption = true,
            ServerSecurityMode = NetLinkSecurityMode.RequireV2,
            ClientSecurityMode = NetLinkSecurityMode.Legacy,
            ServerCertificate = serverCertificate,
            TrustedServerCertificate = serverCertificate,
            HandshakeTimeout = TimeSpan.FromSeconds(2)
        }, Timeout);

        await pair.ServerHost.WaitForTerminationAsync(pair.ServerLink, Timeout);
        Assert.False(pair.ServerLink.IsAuthenticated);
    }

    [Theory]
    [MemberData(nameof(TransportData.Binary), MemberType = typeof(TransportData))]
    public async Task V2_RequireClient_RejectsLegacyServer(TransportKind kind)
    {
        using var serverCertificate = TestCertificate.Create("NetLinkV2RequireClient");
        await using var pair = await LinkPairHarness.StartAsync(kind, new LinkOptions
        {
            AllowEncryption = true,
            ServerSecurityMode = NetLinkSecurityMode.Legacy,
            ClientSecurityMode = NetLinkSecurityMode.RequireV2,
            ServerCertificate = serverCertificate,
            TrustedServerCertificate = serverCertificate,
            HandshakeTimeout = TimeSpan.FromSeconds(2)
        }, Timeout);

        await pair.ClientHost.Disconnected.WithTimeout(Timeout, "RequireV2 client to reject legacy server");
        Assert.False(pair.Client.IsAuthenticated);
    }

    [Fact]
    public async Task V2_InvalidServerTrust_RejectsConnection()
    {
        using var serverCertificate = TestCertificate.Create("NetLinkV2UntrustedServer");
        using var otherCertificate = TestCertificate.Create("NetLinkV2WrongPin");
        await using var pair = await LinkPairHarness.StartAsync(TransportKind.Socket, new LinkOptions
        {
            AllowEncryption = true,
            SecurityMode = NetLinkSecurityMode.Auto,
            ServerCertificate = serverCertificate,
            TrustedServerCertificate = otherCertificate
        }, Timeout);

        await pair.ClientHost.Disconnected.WithTimeout(Timeout, "client to reject untrusted certificate");
        Assert.False(pair.Client.IsAuthenticated);
        Assert.False(pair.ServerLink.IsAuthenticated);
    }

    [Fact]
    public async Task V2_QuerySentImmediatelyAfterConnect_WaitsForAuthenticationAndIsEncrypted()
    {
        using var serverCertificate = TestCertificate.Create("NetLinkV2Immediate");
        var captured = new TaskCompletionSource<NetMessage>(TaskCreationOptions.RunContinuationsAsynchronously);
        await using var pair = await LinkPairHarness.StartAsync(TransportKind.Socket, new LinkOptions
        {
            AllowEncryption = true,
            SecurityMode = NetLinkSecurityMode.RequireV2,
            ServerCertificate = serverCertificate,
            TrustedServerCertificate = serverCertificate,
            ServerQueryHandler = (link, query, _) =>
            {
                captured.TrySetResult(query);
                return Task.FromResult(link.CreateResponse(query, true, "immediate-ok"));
            }
        }, Timeout);

        var response = await pair.Client.SendQuery(pair.Client.CreateQuery("immediate"), CancellationToken.None)
            .WithTimeout(Timeout, "immediate RequireV2 query");
        var serverQuery = await captured.Task.WithTimeout(Timeout, "server immediate query receipt");
        Assert.True(response.IsValid);
        Assert.True(response.IsEncrypted);
        Assert.True(response.IsVerified);
        Assert.True(serverQuery.IsEncrypted);
        Assert.True(serverQuery.IsVerified);
        Assert.Equal("immediate-ok", response.GetResponse());
    }

    [Fact]
    public void V2_Packet_TamperingAndReplay_AreRejected()
    {
        byte[] clientToServer = RandomNumberGenerator.GetBytes(32);
        byte[] serverToClient = RandomNumberGenerator.GetBytes(32);
        using var sender = new NetLinkSocket("127.0.0.1", 0);
        using var receiver = new NetLinkSocket("127.0.0.1", 0);
        sender.InstallV2Session(clientToServer, serverToClient, peerVerified: true);
        receiver.InstallV2Session(serverToClient, clientToServer, peerVerified: true);
        var message = ((INetLink)sender).CreateCommand("secret-command");
        message.Data = Encoding.UTF8.GetBytes("secret-payload");

        byte[] packet = message.InternalSerializeBinary(sender);
        Assert.True((packet[0] & (byte)NetMessage.MessageFlags.V2) != 0);
        Assert.DoesNotContain("secret-command", Encoding.UTF8.GetString(packet));
        Assert.DoesNotContain("secret-payload", Encoding.UTF8.GetString(packet));

        var decoded = NetMessage.InternalDeSerializeBinary(new ArraySegment<byte>(packet), receiver);
        Assert.Equal("secret-command", decoded.GetCommand());
        Assert.Equal(Encoding.UTF8.GetBytes("secret-payload"), decoded.Data);
        Assert.True(decoded.IsEncrypted);
        Assert.True(decoded.IsVerified);
        Assert.Equal(2, decoded.ProtocolVersion);

        Assert.Throws<InvalidDataException>(() =>
            NetMessage.InternalDeSerializeBinary(new ArraySegment<byte>(packet), receiver));

        using var tamperedSender = new NetLinkSocket("127.0.0.1", 0);
        using var tamperedReceiver = new NetLinkSocket("127.0.0.1", 0);
        tamperedSender.InstallV2Session(clientToServer, serverToClient, peerVerified: true);
        tamperedReceiver.InstallV2Session(serverToClient, clientToServer, peerVerified: true);
        byte[] original = ((INetLink)tamperedSender).CreateCommand("tamper-me").InternalSerializeBinary(tamperedSender);
        byte[] tampered = (byte[])original.Clone();
        tampered[^1] ^= 0x01;

        Assert.Throws<InvalidDataException>(() =>
            NetMessage.InternalDeSerializeBinary(new ArraySegment<byte>(tampered), tamperedReceiver));

        byte[] flagsTampered = (byte[])original.Clone();
        flagsTampered[0] ^= (byte)NetMessage.MessageFlags.Compressed;
        Assert.Throws<InvalidDataException>(() =>
            NetMessage.InternalDeSerializeBinary(new ArraySegment<byte>(flagsTampered), tamperedReceiver));

        var recovered = NetMessage.InternalDeSerializeBinary(new ArraySegment<byte>(original), tamperedReceiver);
        Assert.Equal("tamper-me", recovered.GetCommand());
    }

    [Fact]
    public async Task V2_RequireOnTextWebSocket_IsRejected()
    {
        int port = PortPicker.GetFreePort();
        using var client = new NetLinkWebsocket("localhost", port, NetLinkWebsocket.EncodingType.Text)
        {
            SecurityMode = NetLinkSecurityMode.RequireV2
        };

        await client.ConnectAndProcess(CancellationToken.None)
            .WithTimeout(TimeSpan.FromSeconds(2), "text WebSocket RequireV2 rejection");

        Assert.False(client.IsAuthenticated);
        Assert.False(client.IsConnected);
    }

    [Fact]
    public async Task V2_RequireWithoutClientCertificate_RejectsAndTimesOutCleanly()
    {
        using var serverCertificate = TestCertificate.Create("NetLinkV2NoClientCert");
        await using var pair = await LinkPairHarness.StartAsync(TransportKind.Socket, new LinkOptions
        {
            AllowEncryption = true,
            ServerSecurityMode = NetLinkSecurityMode.RequireV2,
            ClientSecurityMode = NetLinkSecurityMode.Auto,
            RequireClientCertificate = true,
            ServerCertificate = serverCertificate,
            TrustedServerCertificate = serverCertificate,
            HandshakeTimeout = TimeSpan.FromMilliseconds(500)
        }, Timeout);

        await pair.ClientHost.Disconnected.WithTimeout(Timeout, "client without certificate to abort");
        await pair.ServerHost.WaitForTerminationAsync(pair.ServerLink, Timeout);
        Assert.False(pair.ServerLink.IsAuthenticated);
        Assert.False(pair.ServerLink.IsVerified);
    }
}
