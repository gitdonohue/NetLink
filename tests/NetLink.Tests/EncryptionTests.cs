using System.Text;
using NetLink.Tests.Infrastructure;
using Xunit;

namespace NetLink.Tests;

public class EncryptionTests
{
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(15);

    private static bool IsEncrypted(INetLink link) => link switch
    {
        NetLinkSocket socket => socket.IsEncrypted,
        NetLinkNamedPipe pipe => pipe.IsEncrypted,
        NetLinkWebsocket websocket => websocket.IsEncrypted,
        _ => throw new InvalidOperationException($"Unexpected link type {link.GetType().Name}.")
    };

    [Theory]
    [MemberData(nameof(TransportData.Binary), MemberType = typeof(TransportData))]
    public async Task MutualCertificates_CompleteHandshake_AndEncryptTrafficBothWays(TransportKind kind)
    {
        using var serverCertificate = TestCertificate.Create("NetLinkTestServer");
        using var clientCertificate = TestCertificate.Create("NetLinkTestClient");

        var serverReceivedCommand = new TaskCompletionSource<NetMessage>(TaskCreationOptions.RunContinuationsAsynchronously);
        var clientReceivedCommand = new TaskCompletionSource<NetMessage>(TaskCreationOptions.RunContinuationsAsynchronously);
        var responsePayload = TestData.Random(1024);

        await using var pair = await LinkPairHarness.StartAsync(kind, new LinkOptions
        {
            AllowEncryption = true,
            ServerCertificate = serverCertificate,
            ClientCertificate = clientCertificate,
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
                var response = link.CreateResponse(query, valid: true, "encrypted-answer");
                response.AddHeader("secret-header", "hidden-value");
                response.Data = responsePayload;
                return Task.FromResult(response);
            }
        }, Timeout);

        await pair.WaitForEncryptionAsync(Timeout);

        Assert.True(IsEncrypted(pair.Client));
        Assert.True(IsEncrypted(pair.ServerLink));

        // Client -> server command, including enough data to exercise encryption.
        var command = pair.Client.CreateCommand("secure-command").AddHeader("token", "secret-token");
        command.Data = TestData.Compressible(4096);
        Assert.True(await pair.Client.SendCommand(command, CancellationToken.None));
        var receivedCommand = await serverReceivedCommand.Task.WithTimeout(Timeout, "encrypted command reception");
        Assert.True(receivedCommand.IsEncrypted);
        Assert.True(receivedCommand.IsCompressed);
        Assert.Equal("secure-command", receivedCommand.GetCommand());
        Assert.Equal("secret-token", receivedCommand.GetHeader("token"));
        Assert.Equal(command.Data, receivedCommand.Data);

        // Client -> server query round trip.
        var query = pair.Client.CreateQuery("secure-query");
        var response = await pair.Client.SendQuery(query, CancellationToken.None)
            .WithTimeout(Timeout, "encrypted query response");
        Assert.True(response.IsValid);
        Assert.True(response.IsEncrypted);
        Assert.Equal("encrypted-answer", response.GetResponse());
        Assert.Equal("hidden-value", response.GetHeader("secret-header"));
        Assert.Equal(responsePayload, response.Data);

        // Server -> client command.
        var push = pair.ServerLink.CreateCommand("server-push").AddHeader("k", "v");
        push.Data = Encoding.UTF8.GetBytes("pushed-data");
        Assert.True(await pair.ServerLink.SendCommand(push, CancellationToken.None));
        var receivedPush = await clientReceivedCommand.Task.WithTimeout(Timeout, "encrypted push reception");
        Assert.True(receivedPush.IsEncrypted);
        Assert.Equal("server-push", receivedPush.GetCommand());
        Assert.Equal("v", receivedPush.GetHeader("k"));
        Assert.Equal(Encoding.UTF8.GetBytes("pushed-data"), receivedPush.Data);
    }

    [Theory]
    [MemberData(nameof(TransportData.Binary), MemberType = typeof(TransportData))]
    public async Task WaitForEncryptionHandshake_ImmediateClientQuery_IsEncrypted(TransportKind kind)
    {
        using var serverCertificate = TestCertificate.Create("NetLinkWaitClientServer");
        using var clientCertificate = TestCertificate.Create("NetLinkWaitClientClient");
        var received = new TaskCompletionSource<NetMessage>(TaskCreationOptions.RunContinuationsAsynchronously);

        await using var pair = await LinkPairHarness.StartAsync(kind, new LinkOptions
        {
            AllowEncryption = true,
            WaitForEncryptionHandshake = true,
            ServerCertificate = serverCertificate,
            ClientCertificate = clientCertificate,
            ServerQueryHandler = (link, query, _) =>
            {
                received.TrySetResult(query);
                return Task.FromResult(link.CreateResponse(query, true, "waited"));
            }
        }, Timeout);

        // Sent immediately after connection events, before the legacy handshake has necessarily completed.
        var response = await pair.Client.SendQuery(pair.Client.CreateQuery("early"), CancellationToken.None)
            .WithTimeout(Timeout, "early encrypted query response");
        var query = await received.Task.WithTimeout(Timeout, "early encrypted query reception");

        Assert.True(query.IsEncrypted);
        Assert.True(response.IsEncrypted);
        Assert.True(response.IsValid);
        Assert.Equal("waited", response.GetResponse());
    }

    [Theory]
    [MemberData(nameof(TransportData.Binary), MemberType = typeof(TransportData))]
    public async Task WaitForEncryptionHandshake_ImmediateServerQuery_IsEncrypted(TransportKind kind)
    {
        using var serverCertificate = TestCertificate.Create("NetLinkWaitServerServer");
        using var clientCertificate = TestCertificate.Create("NetLinkWaitServerClient");
        var received = new TaskCompletionSource<NetMessage>(TaskCreationOptions.RunContinuationsAsynchronously);

        await using var pair = await LinkPairHarness.StartAsync(kind, new LinkOptions
        {
            AllowEncryption = true,
            WaitForEncryptionHandshake = true,
            ServerCertificate = serverCertificate,
            ClientCertificate = clientCertificate,
            ClientQueryHandler = (link, query, _) =>
            {
                received.TrySetResult(query);
                return Task.FromResult(link.CreateResponse(query, true, "server-waited"));
            }
        }, Timeout);

        // Sent from the server before the client's legacy handshake response has been processed.
        var response = await pair.ServerLink.SendQuery(pair.ServerLink.CreateQuery("early-server"), CancellationToken.None)
            .WithTimeout(Timeout, "early encrypted server query response");
        var query = await received.Task.WithTimeout(Timeout, "early encrypted server query reception");

        Assert.True(query.IsEncrypted);
        Assert.True(response.IsEncrypted);
        Assert.True(response.IsValid);
        Assert.Equal("server-waited", response.GetResponse());
    }

    [Fact]
    public async Task WaitForEncryptionHandshake_MissingHandshake_FailsClosed()
    {
        await using var pair = await LinkPairHarness.StartAsync(TransportKind.Socket, new LinkOptions
        {
            AllowEncryption = false,
            WaitForEncryptionHandshake = true,
            HandshakeTimeout = TimeSpan.FromMilliseconds(500)
        }, Timeout);

        var response = await pair.Client.SendQuery(pair.Client.CreateQuery("no-handshake"), CancellationToken.None)
            .WithTimeout(Timeout, "query without expected handshake");

        Assert.False(response.IsValid);
        Assert.False(response.IsEncrypted);
        Assert.Equal("Disconnected", response.GetResponse());
    }

    [Fact]
    public async Task ServerWithEcdsaCertificate_DoesNotSendAesKeyInPlaintext()
    {
        using var ecdsaCertificate = TestCertificate.CreateEcdsa("NetLinkEcdsaServer");

        await using var pair = await LinkPairHarness.StartAsync(TransportKind.Socket, new LinkOptions
        {
            AllowEncryption = true,
            ServerCertificate = ecdsaCertificate,
            ServerQueryHandler = (link, query, _) =>
                Task.FromResult(link.CreateResponse(query, true, "unencrypted-fallback"))
        }, Timeout);

        // Give an erroneous handshake plenty of time to complete.
        await Task.Delay(300);
        Assert.Null(((NetLinkSharedBase)pair.Client).AesKey);
        Assert.Null(((NetLinkSharedBase)pair.ServerLink).AesKey);

        var response = await pair.Client.SendQuery(pair.Client.CreateQuery("check"), CancellationToken.None)
            .WithTimeout(Timeout, "query without RSA server certificate");
        Assert.True(response.IsValid);
        Assert.False(response.IsEncrypted);
        Assert.Equal("unencrypted-fallback", response.GetResponse());
    }

    [Fact]
    public async Task WebSocketText_WithServerCertificate_DoesNotNegotiateUnsupportedEncryption()
    {
        using var serverCertificate = TestCertificate.Create("NetLinkTextServer");

        await using var pair = await LinkPairHarness.StartAsync(TransportKind.WebSocketText, new LinkOptions
        {
            AllowEncryption = true,
            ServerCertificate = serverCertificate,
            ServerQueryHandler = (link, query, _) =>
                Task.FromResult(link.CreateResponse(query, true, "text-mode"))
        }, Timeout);

        await Task.Delay(300);
        Assert.Null(((NetLinkSharedBase)pair.Client).AesKey);
        Assert.Null(((NetLinkSharedBase)pair.ServerLink).AesKey);

        var response = await pair.Client.SendQuery(pair.Client.CreateQuery("check"), CancellationToken.None)
            .WithTimeout(Timeout, "text mode query");
        Assert.True(response.IsValid);
        Assert.False(response.IsEncrypted);
        Assert.Equal("text-mode", response.GetResponse());
    }

    [Theory]
    [MemberData(nameof(TransportData.Binary), MemberType = typeof(TransportData))]
    public async Task ServerCertificateOnly_EncryptsTrafficWithoutClientCertificate(TransportKind kind)
    {
        using var serverCertificate = TestCertificate.Create("NetLinkTestServerOnly");
        var captured = new TaskCompletionSource<NetMessage>(TaskCreationOptions.RunContinuationsAsynchronously);

        await using var pair = await LinkPairHarness.StartAsync(kind, new LinkOptions
        {
            AllowEncryption = true,
            ServerCertificate = serverCertificate,
            ServerQueryHandler = (link, query, _) =>
            {
                captured.TrySetResult(query);
                var response = link.CreateResponse(query, valid: true, "server-cert-only");
                response.Data = new byte[] { 1, 2, 3, 4 };
                return Task.FromResult(response);
            }
        }, Timeout);

        await pair.WaitForEncryptionAsync(Timeout);
        Assert.True(IsEncrypted(pair.Client));
        Assert.True(IsEncrypted(pair.ServerLink));

        var response = await pair.Client.SendQuery(pair.Client.CreateQuery("encrypted?"), CancellationToken.None)
            .WithTimeout(Timeout, "encrypted query response");
        var serverQuery = await captured.Task.WithTimeout(Timeout, "encrypted query reception");

        Assert.True(serverQuery.IsEncrypted);
        Assert.True(response.IsEncrypted);
        Assert.True(response.IsValid);
        Assert.Equal("server-cert-only", response.GetResponse());
        Assert.Equal(new byte[] { 1, 2, 3, 4 }, response.Data);
    }
}
