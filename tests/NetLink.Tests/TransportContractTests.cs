using System.Text;
using NetLink.Tests.Infrastructure;
using Xunit;

namespace NetLink.Tests;

/// <summary>
/// Behaviour that every transport must provide through the public INetLink API.
/// Each test runs against a real server and client over the selected transport.
/// </summary>
public class TransportContractTests
{
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(10);

    [Theory]
    [MemberData(nameof(TransportData.All), MemberType = typeof(TransportData))]
    public async Task Connect_EstablishesMatchingLinkIdentity(TransportKind kind)
    {
        await using var pair = await LinkPairHarness.StartAsync(kind, timeout: Timeout);

        Assert.NotEqual(Guid.Empty, pair.Client.Id);
        Assert.Equal(pair.Client.Id, pair.ServerLink.Id);
        Assert.True(pair.Client.IsConnected);
        Assert.True(pair.ServerLink.IsConnected);
        Assert.Equal(kind.ExpectedTransportName(), pair.Client.TransportName);
        Assert.Equal(kind.ExpectedTransportName(), pair.ServerLink.TransportName);
        Assert.Contains(pair.ServerLink, pair.ServerHost.Server.GetLinks());
        Assert.NotNull(pair.Client.Properties);
        Assert.NotNull(pair.ServerLink.Properties);
    }

    [Theory]
    [MemberData(nameof(TransportData.All), MemberType = typeof(TransportData))]
    public async Task Command_ClientToServer_RoundTripsHeadersAndPayload(TransportKind kind)
    {
        var received = new TaskCompletionSource<(INetLink Link, NetMessage Message)>(
            TaskCreationOptions.RunContinuationsAsynchronously);

        await using var pair = await LinkPairHarness.StartAsync(kind, new LinkOptions
        {
            ServerCommandHandler = (link, command, _) =>
            {
                received.TrySetResult((link, command));
                return Task.CompletedTask;
            }
        }, Timeout);

        var payload = TestData.Random(16);
        var command = pair.Client.CreateCommand("client-ping")
            .AddHeader("request", "value")
            .AddHeader("unicode", "héllo 🌍");
        command.Data = payload;

        Assert.True(await pair.Client.SendCommand(command, CancellationToken.None).WithTimeout(Timeout, "command send"));
        var (handlerLink, message) = await received.Task.WithTimeout(Timeout, "server command handler");

        Assert.Same(pair.ServerLink, handlerLink);
        Assert.Same(pair.ServerLink, message.Link);
        Assert.Equal("client-ping", message.GetCommand());
        Assert.Equal("value", message.GetHeader("request"));
        Assert.Equal("héllo 🌍", message.GetHeader("unicode"));
        Assert.Equal(payload, message.Data);
        Assert.Equal(Guid.Empty, message.QueryId);
        Assert.False(message.IsQueryResponse);
        Assert.False(message.IsCompressed);
        Assert.False(message.IsEncrypted);
    }

    [Theory]
    [MemberData(nameof(TransportData.All), MemberType = typeof(TransportData))]
    public async Task Command_ServerToClient_RoundTripsHeadersAndPayload(TransportKind kind)
    {
        var received = new TaskCompletionSource<(INetLink Link, NetMessage Message)>(
            TaskCreationOptions.RunContinuationsAsynchronously);

        await using var pair = await LinkPairHarness.StartAsync(kind, new LinkOptions
        {
            ClientCommandHandler = (link, command, _) =>
            {
                received.TrySetResult((link, command));
                return Task.CompletedTask;
            }
        }, Timeout);

        var payload = TestData.Random(48, seed: 7);
        var command = pair.ServerLink.CreateCommand("server-push").AddHeader("source", "server");
        command.Data = payload;

        Assert.True(await pair.ServerLink.SendCommand(command, CancellationToken.None).WithTimeout(Timeout, "command send"));
        var (handlerLink, message) = await received.Task.WithTimeout(Timeout, "client command handler");

        Assert.Same(pair.Client, handlerLink);
        Assert.Equal("server-push", message.GetCommand());
        Assert.Equal("server", message.GetHeader("source"));
        Assert.Equal(payload, message.Data);
        Assert.False(message.IsEncrypted);
    }

    [Theory]
    [MemberData(nameof(TransportData.All), MemberType = typeof(TransportData))]
    public async Task Query_ClientToServer_ReturnsResponseWithMetadataAndPayload(TransportKind kind)
    {
        var captured = new TaskCompletionSource<(INetLink Link, NetMessage Query)>(
            TaskCreationOptions.RunContinuationsAsynchronously);

        await using var pair = await LinkPairHarness.StartAsync(kind, new LinkOptions
        {
            ServerQueryHandler = (link, query, _) =>
            {
                captured.TrySetResult((link, query));
                var response = link.CreateResponse(query, valid: true, "server-answer");
                response.AddHeader("answer-header", "yes");
                response.Data = new byte[] { 9, 8, 7, 0 };
                return Task.FromResult(response);
            }
        }, Timeout);

        var query = pair.Client.CreateQuery("client-question")
            .AddHeader("question-header", "abc");
        query.Data = Encoding.UTF8.GetBytes("question-payload");

        var response = await pair.Client.SendQuery(query, CancellationToken.None)
            .WithTimeout(Timeout, "client query response");

        var (handlerLink, serverQuery) = await captured.Task.WithTimeout(Timeout, "server query handler");
        Assert.Same(pair.ServerLink, handlerLink);
        Assert.Equal("client-question", serverQuery.GetQuery());
        Assert.Equal("abc", serverQuery.GetHeader("question-header"));
        Assert.Equal(Encoding.UTF8.GetBytes("question-payload"), serverQuery.Data);
        Assert.Equal(query.QueryId, serverQuery.QueryId);
        Assert.False(serverQuery.IsQueryResponse);

        Assert.True(response.IsValid);
        Assert.True(response.IsQueryResponse);
        Assert.Equal(query.QueryId, response.QueryId);
        Assert.Equal("server-answer", response.GetResponse());
        Assert.Equal("yes", response.GetHeader("answer-header"));
        Assert.Equal(new byte[] { 9, 8, 7, 0 }, response.Data);
        Assert.Same(pair.Client, response.Link);
    }

    [Theory]
    [MemberData(nameof(TransportData.All), MemberType = typeof(TransportData))]
    public async Task Query_ServerToClient_ReturnsResponseWithMetadataAndPayload(TransportKind kind)
    {
        var captured = new TaskCompletionSource<(INetLink Link, NetMessage Query)>(
            TaskCreationOptions.RunContinuationsAsynchronously);

        await using var pair = await LinkPairHarness.StartAsync(kind, new LinkOptions
        {
            ClientQueryHandler = (link, query, _) =>
            {
                captured.TrySetResult((link, query));
                var response = link.CreateResponse(query, valid: true, "client-answer");
                response.Data = Encoding.UTF8.GetBytes("client-response-data");
                return Task.FromResult(response);
            }
        }, Timeout);

        var query = pair.ServerLink.CreateQuery("server-question").AddHeader("key", "value");
        var response = await pair.ServerLink.SendQuery(query, CancellationToken.None)
            .WithTimeout(Timeout, "server query response");

        var (handlerLink, clientQuery) = await captured.Task.WithTimeout(Timeout, "client query handler");
        Assert.Same(pair.Client, handlerLink);
        Assert.Equal("server-question", clientQuery.GetQuery());
        Assert.Equal("value", clientQuery.GetHeader("key"));

        Assert.True(response.IsValid);
        Assert.True(response.IsQueryResponse);
        Assert.Equal(query.QueryId, response.QueryId);
        Assert.Equal("client-answer", response.GetResponse());
        Assert.Equal(Encoding.UTF8.GetBytes("client-response-data"), response.Data);
    }

    [Theory]
    [MemberData(nameof(TransportData.All), MemberType = typeof(TransportData))]
    public async Task Queries_ConcurrentOutOfOrderResponses_AreMatchedByQueryId(TransportKind kind)
    {
        const int queryCount = 8;

        await using var pair = await LinkPairHarness.StartAsync(kind, new LinkOptions
        {
            ServerQueryHandler = async (link, query, ct) =>
            {
                int index = int.Parse(query.GetHeader("index"));
                // Later queries finish first, forcing out-of-order responses.
                await Task.Delay((queryCount - index) * 5, ct);
                var response = link.CreateResponse(query, valid: true, $"answer-{index}");
                response.Data = Encoding.UTF8.GetBytes($"payload-{index}");
                return response;
            }
        }, Timeout);

        var queries = Enumerable.Range(0, queryCount).Select(i =>
        {
            var query = pair.Client.CreateQuery($"query-{i}").AddHeader("index", i.ToString());
            return (Index: i, Query: query, Task: pair.Client.SendQuery(query, CancellationToken.None));
        }).ToList();

        await Task.WhenAll(queries.Select(q => q.Task)).WithTimeout(Timeout, "concurrent queries");

        foreach (var (index, query, task) in queries)
        {
            var response = await task;
            Assert.True(response.IsValid, $"query {index} response invalid: {response.GetResponse()}");
            Assert.True(response.IsQueryResponse);
            Assert.Equal(query.QueryId, response.QueryId);
            Assert.Equal($"answer-{index}", response.GetResponse());
            Assert.Equal(Encoding.UTF8.GetBytes($"payload-{index}"), response.Data);
        }
    }

    [Theory]
    [MemberData(nameof(TransportData.All), MemberType = typeof(TransportData))]
    public async Task LargePayload_RoundTripsInBothDirections(TransportKind kind)
    {
        var received = new TaskCompletionSource<NetMessage>(TaskCreationOptions.RunContinuationsAsynchronously);
        var requestPayload = TestData.Random(24 * 1024, seed: 21);
        var responsePayload = TestData.Compressible(48 * 1024);

        await using var pair = await LinkPairHarness.StartAsync(kind, new LinkOptions
        {
            ServerQueryHandler = (link, query, _) =>
            {
                received.TrySetResult(query);
                var response = link.CreateResponse(query, valid: true, "large-ok");
                response.Data = responsePayload;
                return Task.FromResult(response);
            }
        }, Timeout);

        var query = pair.Client.CreateQuery("large-payload");
        query.Data = requestPayload;

        var response = await pair.Client.SendQuery(query, CancellationToken.None)
            .WithTimeout(Timeout, "large query response");
        var serverQuery = await received.Task.WithTimeout(Timeout, "large query reception");

        Assert.Equal(requestPayload, serverQuery.Data);
        Assert.True(response.IsValid);
        Assert.Equal(responsePayload, response.Data);
        Assert.True(serverQuery.Data.Length > 4096, "payload should exceed a single websocket frame");

        if (!kind.UsesTextEncoding())
        {
            // Both links negotiate compression by default and the payload is well above the 128-byte threshold.
            Assert.True(serverQuery.IsCompressed);
            Assert.True(response.IsCompressed);
        }
    }

    [Theory]
    [MemberData(nameof(TransportData.All), MemberType = typeof(TransportData))]
    public async Task CanceledQuery_ReturnsCanceledResponse_AndLinkRemainsUsable(TransportKind kind)
    {
        await using var pair = await LinkPairHarness.StartAsync(kind, new LinkOptions
        {
            ServerQueryHandler = async (link, query, ct) =>
            {
                if (query.GetQuery() == "hang")
                {
                    await Task.Delay(System.Threading.Timeout.Infinite, ct);
                }
                return link.CreateResponse(query, valid: true, "still-alive");
            }
        }, Timeout);

        using var cts = new CancellationTokenSource(TimeSpan.FromMilliseconds(150));
        var hanging = pair.Client.CreateQuery("hang");
        var canceledResponse = await pair.Client.SendQuery(hanging, cts.Token)
            .WithTimeout(Timeout, "canceled query response");

        Assert.False(canceledResponse.IsValid);
        Assert.True(canceledResponse.IsQueryResponse);
        Assert.Equal(hanging.QueryId, canceledResponse.QueryId);
        Assert.Equal("Cancelled", canceledResponse.GetResponse());

        var followUp = await pair.Client.SendQuery(pair.Client.CreateQuery("next"), CancellationToken.None)
            .WithTimeout(Timeout, "follow-up query response");
        Assert.True(followUp.IsValid);
        Assert.Equal("still-alive", followUp.GetResponse());
    }

    [Theory]
    [MemberData(nameof(TransportData.All), MemberType = typeof(TransportData))]
    public async Task QueryHandlerLocalCancellation_ReturnsInvalidResponse_AndLinkRemainsUsable(TransportKind kind)
    {
        await using var pair = await LinkPairHarness.StartAsync(kind, new LinkOptions
        {
            ServerQueryHandler = async (link, query, _) =>
            {
                if (query.GetQuery() == "handler-cancel")
                {
                    using var handlerCts = new CancellationTokenSource();
                    handlerCts.Cancel();
                    await Task.Delay(1, handlerCts.Token);
                }
                return link.CreateResponse(query, valid: true, "still-alive");
            }
        }, Timeout);

        var query = pair.Client.CreateQuery("handler-cancel");
        var response = await pair.Client.SendQuery(query, CancellationToken.None)
            .WithTimeout(Timeout, "handler-local cancellation response");

        Assert.False(response.IsValid);
        Assert.True(response.IsQueryResponse);
        Assert.Equal(query.QueryId, response.QueryId);
        Assert.Equal("Query handler error", response.GetResponse());

        var followUp = await pair.Client.SendQuery(pair.Client.CreateQuery("next"), CancellationToken.None)
            .WithTimeout(Timeout, "follow-up query response");
        Assert.True(followUp.IsValid);
        Assert.Equal("still-alive", followUp.GetResponse());
    }

    [Theory]
    [MemberData(nameof(TransportData.All), MemberType = typeof(TransportData))]
    public async Task DuplicateQueryId_IsRejectedWhileFirstQueryIsPending(TransportKind kind)
    {
        var handlerEntered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var releaseHandler = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

        await using var pair = await LinkPairHarness.StartAsync(kind, new LinkOptions
        {
            ServerQueryHandler = async (link, query, _) =>
            {
                handlerEntered.TrySetResult();
                await releaseHandler.Task;
                return link.CreateResponse(query, valid: true, "first-ok");
            }
        }, Timeout);

        var query = pair.Client.CreateQuery("duplicate");
        var firstTask = pair.Client.SendQuery(query, CancellationToken.None);
        await handlerEntered.Task.WithTimeout(Timeout, "server query handler start");

        var duplicateResponse = await pair.Client.SendQuery(query, CancellationToken.None)
            .WithTimeout(Timeout, "duplicate query rejection");
        Assert.False(duplicateResponse.IsValid);
        Assert.Equal("Duplicate QueryId", duplicateResponse.GetResponse());

        releaseHandler.TrySetResult();
        var firstResponse = await firstTask.WithTimeout(Timeout, "first query response");
        Assert.True(firstResponse.IsValid);
        Assert.Equal("first-ok", firstResponse.GetResponse());
    }

    [Theory]
    [MemberData(nameof(TransportData.All), MemberType = typeof(TransportData))]
    public async Task Query_WithoutHandler_GetsDefaultValidResponse(TransportKind kind)
    {
        await using var pair = await LinkPairHarness.StartAsync(kind, timeout: Timeout);

        var response = await pair.Client.SendQuery(pair.Client.CreateQuery("default-handler"), CancellationToken.None)
            .WithTimeout(Timeout, "default query response");

        Assert.True(response.IsValid);
        Assert.True(response.IsQueryResponse);
        Assert.Equal(string.Empty, response.GetResponse());
    }

    [Theory]
    [MemberData(nameof(TransportData.All), MemberType = typeof(TransportData))]
    public async Task ServerLinkDisposal_CancelsCommandAndQueryHandlers(TransportKind kind)
    {
        var commandEntered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var queryEntered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var commandCancelled = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var queryCancelled = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

        await using var pair = await LinkPairHarness.StartAsync(kind, new LinkOptions
        {
            ServerCommandHandler = async (_, _, ct) =>
            {
                commandEntered.TrySetResult();
                try
                {
                    await Task.Delay(System.Threading.Timeout.Infinite, ct);
                }
                catch (OperationCanceledException)
                {
                    commandCancelled.TrySetResult();
                    throw;
                }
            },
            ServerQueryHandler = async (link, query, ct) =>
            {
                queryEntered.TrySetResult();
                try
                {
                    await Task.Delay(System.Threading.Timeout.Infinite, ct);
                }
                catch (OperationCanceledException)
                {
                    queryCancelled.TrySetResult();
                    throw;
                }
                return link.CreateResponse(query, false, "unreachable");
            }
        }, Timeout);

        Assert.True(await pair.Client.SendCommand(pair.Client.CreateCommand("work"), CancellationToken.None));
        var queryTask = pair.Client.SendQuery(pair.Client.CreateQuery("work"), CancellationToken.None);
        await Task.WhenAll(commandEntered.Task, queryEntered.Task)
            .WithTimeout(Timeout, "server handlers to start");

        pair.ServerLink.Dispose();

        await Task.WhenAll(commandCancelled.Task, queryCancelled.Task)
            .WithTimeout(Timeout, "server handlers to be cancelled");
        var response = await queryTask.WithTimeout(Timeout, "query after server link disposal");
        Assert.False(response.IsValid);
    }

    [Theory]
    [MemberData(nameof(TransportData.All), MemberType = typeof(TransportData))]
    public async Task ClientLinkDisposal_CancelsCommandAndQueryHandlers(TransportKind kind)
    {
        var commandEntered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var queryEntered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var commandCancelled = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var queryCancelled = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

        await using var pair = await LinkPairHarness.StartAsync(kind, new LinkOptions
        {
            ClientCommandHandler = async (_, _, ct) =>
            {
                commandEntered.TrySetResult();
                try
                {
                    await Task.Delay(System.Threading.Timeout.Infinite, ct);
                }
                catch (OperationCanceledException)
                {
                    commandCancelled.TrySetResult();
                    throw;
                }
            },
            ClientQueryHandler = async (link, query, ct) =>
            {
                queryEntered.TrySetResult();
                try
                {
                    await Task.Delay(System.Threading.Timeout.Infinite, ct);
                }
                catch (OperationCanceledException)
                {
                    queryCancelled.TrySetResult();
                    throw;
                }
                return link.CreateResponse(query, false, "unreachable");
            }
        }, Timeout);

        Assert.True(await pair.ServerLink.SendCommand(pair.ServerLink.CreateCommand("work"), CancellationToken.None));
        var queryTask = pair.ServerLink.SendQuery(pair.ServerLink.CreateQuery("work"), CancellationToken.None);
        await Task.WhenAll(commandEntered.Task, queryEntered.Task)
            .WithTimeout(Timeout, "client handlers to start");

        pair.Client.Dispose();

        await Task.WhenAll(commandCancelled.Task, queryCancelled.Task)
            .WithTimeout(Timeout, "client handlers to be cancelled");
        var response = await queryTask.WithTimeout(Timeout, "query after client link disposal");
        Assert.False(response.IsValid);
    }

    [Theory]
    [MemberData(nameof(TransportData.All), MemberType = typeof(TransportData))]
    public async Task ClientDisconnect_RaisesEventsAndRemovesServerLink(TransportKind kind)
    {
        await using var pair = await LinkPairHarness.StartAsync(kind, timeout: Timeout);

        await pair.ClientHost.DisposeAsync();

        await pair.ClientHost.Disconnected.WithTimeout(Timeout, "client OnDisconnected event");
        await pair.ServerHost.WaitForTerminationAsync(pair.ServerLink, Timeout);
        await AsyncWait.WaitUntilAsync(
            () => !pair.ServerHost.Server.GetLinks().Contains(pair.ServerLink),
            Timeout,
            "server active link list to drop the disconnected link");
        await AsyncWait.WaitUntilAsync(
            () => !pair.ServerLink.IsConnected,
            Timeout,
            "server link IsConnected to become false");
    }
}
