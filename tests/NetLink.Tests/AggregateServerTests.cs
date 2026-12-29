using System.Security.Cryptography.X509Certificates;
using System.Threading.Channels;
using NetLink.Tests.Infrastructure;
using Xunit;

namespace NetLink.Tests;

public class AggregateServerTests
{
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(15);

    private static void AssertSettings(
        INetLinkServer server,
        X509Certificate2? certificate,
        bool allowEncryption,
        bool allowOutgoingCompression)
    {
        Assert.Same(certificate, server.GetType().GetProperty(nameof(NetLinkAggregateServer.Certificate))!.GetValue(server));
        Assert.Equal(allowEncryption, server.GetType().GetProperty(nameof(NetLinkAggregateServer.AllowEncryption))!.GetValue(server));
        Assert.Equal(allowOutgoingCompression, server.GetType().GetProperty(nameof(NetLinkAggregateServer.AllowOutgoingCompression))!.GetValue(server));
    }

    [Fact]
    public void AggregateServer_UnspecifiedSettingsPreserveInnerServerConfiguration()
    {
        using var certificate = TestCertificate.Create("NetLinkAggregateDefaults");
        var servers = new INetLinkServer[]
        {
            new NetLinkSocketServer(0, "127.0.0.1")
            {
                Certificate = certificate,
                AllowEncryption = false,
                AllowOutgoingCompression = false
            },
            new NetLinkNamedPipeServer("NetLinkTests_AggregateDefaults")
            {
                Certificate = certificate,
                AllowEncryption = false,
                AllowOutgoingCompression = false
            },
            new NetLinkWebsocketServer(0, "localhost")
            {
                Certificate = certificate,
                AllowEncryption = false,
                AllowOutgoingCompression = false
            }
        };

        using var aggregate = new NetLinkAggregateServer(servers);

        Assert.All(servers, server => AssertSettings(server, certificate, allowEncryption: false, allowOutgoingCompression: false));
    }

    [Fact]
    public void AggregateServer_ExplicitSettingsAreForwarded()
    {
        using var certificate = TestCertificate.Create("NetLinkAggregateOverrides");
        var servers = new INetLinkServer[]
        {
            new NetLinkSocketServer(0, "127.0.0.1") { Certificate = certificate },
            new NetLinkNamedPipeServer("NetLinkTests_AggregateOverrides") { Certificate = certificate },
            new NetLinkWebsocketServer(0, "localhost") { Certificate = certificate }
        };

        using var aggregate = new NetLinkAggregateServer(servers)
        {
            Certificate = null,
            AllowEncryption = false,
            AllowOutgoingCompression = false
        };

        Assert.All(servers, server => AssertSettings(server, certificate: null, allowEncryption: false, allowOutgoingCompression: false));
    }

    [Fact]
    public void AggregateServer_ForwardsV2SecuritySettings()
    {
        using var certificate = TestCertificate.Create("NetLinkAggregateV2");
        Func<X509Certificate2, bool> validator = _ => true;
        var servers = new INetLinkServer[]
        {
            new NetLinkSocketServer(0, "127.0.0.1"),
            new NetLinkNamedPipeServer("NetLinkTests_AggregateV2"),
            new NetLinkWebsocketServer(0, "localhost")
        };

        using var aggregate = new NetLinkAggregateServer(servers)
        {
            SecurityMode = NetLinkSecurityMode.RequireV2,
            WaitForEncryptionHandshake = true,
            UseEphemeralSelfSignedCertificate = true,
            RequireClientCertificate = true,
            TrustedClientCertificate = certificate,
            ClientCertificateValidator = validator,
            HandshakeTimeout = TimeSpan.FromSeconds(3)
        };

        Assert.All(servers, server =>
        {
            Assert.Equal(NetLinkSecurityMode.RequireV2,
                server.GetType().GetProperty(nameof(NetLinkAggregateServer.SecurityMode))!.GetValue(server));
            Assert.True((bool)server.GetType().GetProperty(nameof(NetLinkAggregateServer.WaitForEncryptionHandshake))!.GetValue(server)!);
            Assert.True((bool)server.GetType().GetProperty(nameof(NetLinkAggregateServer.UseEphemeralSelfSignedCertificate))!.GetValue(server)!);
            Assert.True((bool)server.GetType().GetProperty(nameof(NetLinkAggregateServer.RequireClientCertificate))!.GetValue(server)!);
            Assert.Same(certificate,
                server.GetType().GetProperty(nameof(NetLinkAggregateServer.TrustedClientCertificate))!.GetValue(server));
            Assert.Same(validator,
                server.GetType().GetProperty(nameof(NetLinkAggregateServer.ClientCertificateValidator))!.GetValue(server));
            Assert.Equal(TimeSpan.FromSeconds(3),
                server.GetType().GetProperty(nameof(NetLinkAggregateServer.HandshakeTimeout))!.GetValue(server));
        });
    }

    [Fact]
    public async Task AggregateServer_HostsMultipleTransports_AndRoutesPerLink()
    {
        var endpoints = new List<TransportEndpoint>
        {
            TransportEndpoint.Allocate(TransportKind.Socket),
            TransportEndpoint.Allocate(TransportKind.WebSocketBinary)
        };
        if (OperatingSystem.IsWindows())
        {
            endpoints.Add(TransportEndpoint.Allocate(TransportKind.NamedPipe));
        }

        var options = new LinkOptions
        {
            ServerQueryHandler = (link, query, _) =>
            {
                var response = link.CreateResponse(query, valid: true, $"aggregate:{link.TransportName}");
                response.AddHeader("transport", link.TransportName);
                response.AddHeader("link-id", link.Id.ToString());
                return Task.FromResult(response);
            }
        };

        var innerServers = endpoints.Select(endpoint => TransportServer.CreateServer(endpoint, options)).ToList();
        using var aggregate = new NetLinkAggregateServer(innerServers);
        aggregate.QueryHandler = options.ServerQueryHandler;

        var established = Channel.CreateUnbounded<INetLink>();
        var terminated = Channel.CreateUnbounded<INetLink>();
        aggregate.LinkEstablished += link => established.Writer.TryWrite(link);
        aggregate.LinkTerminated += link => terminated.Writer.TryWrite(link);

        using var cts = new CancellationTokenSource();
        var runTask = aggregate.Run(cts.Token);
        var clients = new List<TransportClient>();
        var links = new List<INetLink>();

        try
        {
            foreach (var endpoint in endpoints)
            {
                clients.Add(TransportClient.Connect(endpoint, options));
            }

            await Task.WhenAll(clients.Select(c => c.WaitConnectedAsync(Timeout)))
                .WithTimeout(Timeout, "aggregate clients to connect");

            using var readCts = CancellationTokenSource.CreateLinkedTokenSource(cts.Token);
            readCts.CancelAfter(Timeout);
            for (int i = 0; i < endpoints.Count; i++)
            {
                links.Add(await established.Reader.ReadAsync(readCts.Token));
            }

            Assert.Equal(
                endpoints.Select(e => e.Kind.ExpectedTransportName()).OrderBy(x => x),
                links.Select(l => l.TransportName).OrderBy(x => x));

            await AsyncWait.WaitUntilAsync(
                () => aggregate.GetLinks().Count() == endpoints.Count,
                Timeout,
                "aggregate GetLinks to report every endpoint");

            foreach (var client in clients)
            {
                var query = client.Link.CreateQuery("aggregate-check");
                var response = await client.Link.SendQuery(query, CancellationToken.None)
                    .WithTimeout(Timeout, $"aggregate query on {client.Kind}");

                Assert.True(response.IsValid);
                Assert.True(response.IsQueryResponse);
                Assert.Equal($"aggregate:{client.Link.TransportName}", response.GetResponse());
                Assert.Equal(client.Link.TransportName, response.GetHeader("transport"));
                Assert.Equal(client.Link.Id.ToString(), response.GetHeader("link-id"));
            }

            foreach (var client in clients)
            {
                await client.DisposeAsync();
            }

            for (int i = 0; i < endpoints.Count; i++)
            {
                using var readTermCts = CancellationTokenSource.CreateLinkedTokenSource(cts.Token);
                readTermCts.CancelAfter(Timeout);
                await terminated.Reader.ReadAsync(readTermCts.Token);
            }

            await AsyncWait.WaitUntilAsync(
                () => !aggregate.GetLinks().Any(),
                Timeout,
                "aggregate GetLinks to become empty after disconnects");
        }
        finally
        {
            foreach (var client in clients)
            {
                await client.DisposeAsync();
            }

            foreach (var link in links)
            {
                link.Dispose();
            }

            cts.Cancel();
            try
            {
                await runTask.WaitAsync(TimeSpan.FromSeconds(5));
            }
            catch
            {
                // Listeners are being torn down.
            }

            aggregate.Dispose();
        }
    }
}
