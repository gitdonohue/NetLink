using System.Threading.Channels;
using NetLink.Tests.Infrastructure;
using Xunit;

namespace NetLink.Tests;

public class MultiClientTests
{
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(15);

    [Theory]
    [MemberData(nameof(TransportData.All), MemberType = typeof(TransportData))]
    public async Task Server_AcceptsMultipleClients_AndExchangesMessagesWithEach(TransportKind kind)
    {
        var endpoint = TransportEndpoint.Allocate(kind);
        var receivedCommands = Channel.CreateUnbounded<string>();
        var options = new LinkOptions
        {
            ServerQueryHandler = (link, query, _) =>
            {
                var response = link.CreateResponse(query, valid: true, $"echo:{query.GetQuery()}");
                response.AddHeader("link-id", link.Id.ToString());
                return Task.FromResult(response);
            },
            ClientCommandHandler = (_, command, _) =>
            {
                receivedCommands.Writer.TryWrite(command.GetCommand());
                return Task.CompletedTask;
            }
        };

        await using var server = TransportServer.Start(endpoint, options);
        var clients = new List<TransportClient>();

        try
        {
            for (int i = 0; i < 3; i++)
            {
                clients.Add(TransportClient.Connect(endpoint, options));
            }

            await Task.WhenAll(clients.Select(c => c.WaitConnectedAsync(Timeout)))
                .WithTimeout(Timeout, "all clients to connect");

            var serverLinks = new List<INetLink>();
            for (int i = 0; i < clients.Count; i++)
            {
                serverLinks.Add(await server.WaitForLinkAsync(Timeout));
            }

            Assert.Equal(3, serverLinks.Select(l => l.Id).Distinct().Count());
            Assert.Equal(
                clients.Select(c => c.Link.Id).OrderBy(id => id),
                serverLinks.Select(l => l.Id).OrderBy(id => id));
            Assert.Equal(3, server.Server.GetLinks().Count());

            // Each client can query the server and gets a response tied to that client's link.
            var queries = clients.Select(c =>
                c.Link.SendQuery(c.Link.CreateQuery($"from-{c.Link.Id}"), CancellationToken.None)).ToList();
            await Task.WhenAll(queries).WithTimeout(Timeout, "multi-client queries");

            for (int i = 0; i < clients.Count; i++)
            {
                var response = await queries[i];
                Assert.True(response.IsValid);
                Assert.Equal($"echo:from-{clients[i].Link.Id}", response.GetResponse());
                Assert.Equal(clients[i].Link.Id.ToString(), response.GetHeader("link-id"));
            }

            // Broadcast a distinct command to each connected client link.
            for (int i = 0; i < serverLinks.Count; i++)
            {
                Assert.True(await serverLinks[i].SendCommand(
                    serverLinks[i].CreateCommand($"broadcast-{i}"), CancellationToken.None));
            }

            var received = new List<string>();
            using var readCts = new CancellationTokenSource(Timeout);
            for (int i = 0; i < serverLinks.Count; i++)
            {
                received.Add(await receivedCommands.Reader.ReadAsync(readCts.Token));
            }

            Assert.Equal(
                Enumerable.Range(0, serverLinks.Count).Select(i => $"broadcast-{i}").OrderBy(x => x),
                received.OrderBy(x => x));

            foreach (var client in clients)
            {
                await client.DisposeAsync();
            }

            await Task.WhenAll(serverLinks.Select(link => server.WaitForTerminationAsync(link, Timeout)))
                .WithTimeout(Timeout, "all server links to terminate");
            await AsyncWait.WaitUntilAsync(
                () => !server.Server.GetLinks().Any(),
                Timeout,
                "server link list to become empty");
        }
        finally
        {
            foreach (var client in clients)
            {
                await client.DisposeAsync();
            }
        }
    }
}
