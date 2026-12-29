using System.Net.WebSockets;
using System.Text;
using System.Text.Json;
using NetLink.Tests.Infrastructure;
using Xunit;

namespace NetLink.Tests;

/// <summary>
/// Wire-format compatibility tests using a raw ClientWebSocket that behaves like the
/// JavaScript/Python example clients (Headers as an inline JSON object on requests,
/// Headers as a JSON-encoded string on server messages).
/// </summary>
public class WebSocketInteropTests
{
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(10);

    private static async Task SendTextAsync(ClientWebSocket socket, string text, CancellationToken ct)
    {
        byte[] bytes = Encoding.UTF8.GetBytes(text);
        await socket.SendAsync(new ArraySegment<byte>(bytes), WebSocketMessageType.Text, endOfMessage: true, ct);
    }

    private static async Task<string> ReceiveTextAsync(ClientWebSocket socket, CancellationToken ct)
    {
        var buffer = new byte[4096];
        using var message = new MemoryStream();
        WebSocketReceiveResult result;
        do
        {
            result = await socket.ReceiveAsync(new ArraySegment<byte>(buffer), ct);
            if (result.MessageType == WebSocketMessageType.Close)
            {
                throw new InvalidOperationException("WebSocket was closed while a text message was expected.");
            }
            message.Write(buffer, 0, result.Count);
        }
        while (!result.EndOfMessage);

        return Encoding.UTF8.GetString(message.ToArray());
    }

    [Fact]
    public async Task WebSocketText_InteroperatesWithRawBrowserStyleClient()
    {
        using var cts = new CancellationTokenSource(Timeout);
        var receivedCommand = new TaskCompletionSource<NetMessage>(TaskCreationOptions.RunContinuationsAsynchronously);
        var options = new LinkOptions
        {
            ServerCommandHandler = (_, command, _) =>
            {
                receivedCommand.TrySetResult(command);
                return Task.CompletedTask;
            },
            ServerQueryHandler = (link, query, _) =>
            {
                var response = link.CreateResponse(query, valid: true, "server-reply");
                response.AddHeader("extra", "header");
                response.Data = new byte[] { 4, 5, 6 };
                return Task.FromResult(response);
            }
        };

        var endpoint = TransportEndpoint.Allocate(TransportKind.WebSocketText);
        await using var server = TransportServer.Start(endpoint, options);

        using var raw = new ClientWebSocket();
        // Browsers always send a User-Agent; NetLink's server uses its presence to select text
        // encoding (NetLink's own text-mode client sends "User-Agent: Json").
        raw.Options.SetRequestHeader("User-Agent", "Mozilla/5.0 NetLinkRawTest");
        await raw.ConnectAsync(new Uri($"ws://{endpoint.Host}:{endpoint.Port}/"), cts.Token);

        // The first server message is the link GUID as text.
        string guidText = await ReceiveTextAsync(raw, cts.Token).WithTimeout(Timeout, "link guid message");
        Assert.True(Guid.TryParse(guidText, out var linkId));
        var serverLink = await server.WaitForLinkAsync(Timeout);
        Assert.Equal(linkId, serverLink.Id);

        // External client -> server command: Headers is an inline object, Data is base64.
        await SendTextAsync(raw, """{"Headers":{"command":"browser-command","custom":"yes"},"Data":"AQID"}""", cts.Token);
        var command = await receivedCommand.Task.WithTimeout(Timeout, "server command handler");
        Assert.Equal("browser-command", command.GetCommand());
        Assert.Equal("yes", command.GetHeader("custom"));
        Assert.Equal(new byte[] { 1, 2, 3 }, command.Data);

        // Server -> external client command: Headers is a JSON-encoded string (as expected by Netlink.js).
        var serverCommand = serverLink.CreateCommand("server-command").AddHeader("h", "v");
        serverCommand.Data = new byte[] { 7, 8 };
        Assert.True(await serverLink.SendCommand(serverCommand, CancellationToken.None));

        string commandJson = await ReceiveTextAsync(raw, cts.Token).WithTimeout(Timeout, "server command message");
        using (var document = JsonDocument.Parse(commandJson))
        {
            var root = document.RootElement;
            var headersElement = root.GetProperty("Headers");
            Assert.Equal(JsonValueKind.String, headersElement.ValueKind);
            using var headers = JsonDocument.Parse(headersElement.GetString()!);
            Assert.Equal("server-command", headers.RootElement.GetProperty("command").GetString());
            Assert.Equal("v", headers.RootElement.GetProperty("h").GetString());
            Assert.Equal(Convert.ToBase64String(new byte[] { 7, 8 }), root.GetProperty("Data").GetString());
        }

        // External client -> server query, answered with a NetLink text response.
        var queryId = Guid.NewGuid();
        await SendTextAsync(raw, $$"""
            {"Headers":{"query":"browser-query","q":"1"},"QueryId":"{{queryId}}","IsQueryResponse":false,"Data":"AQID"}
            """, cts.Token);

        string responseJson = await ReceiveTextAsync(raw, cts.Token).WithTimeout(Timeout, "server query response");
        using (var document = JsonDocument.Parse(responseJson))
        {
            var root = document.RootElement;
            Assert.Equal(queryId.ToString(), root.GetProperty("QueryId").GetString());
            Assert.True(root.GetProperty("IsQueryResponse").GetBoolean());
            using var headers = JsonDocument.Parse(root.GetProperty("Headers").GetString()!);
            Assert.Equal("server-reply", headers.RootElement.GetProperty("response").GetString());
            Assert.Equal("header", headers.RootElement.GetProperty("extra").GetString());
            Assert.Equal(Convert.ToBase64String(new byte[] { 4, 5, 6 }), root.GetProperty("Data").GetString());
        }

        // Server -> external client query, answered in the browser client's response format.
        var serverQuery = serverLink.CreateQuery("to-browser").AddHeader("n", "1");
        var serverQueryTask = serverLink.SendQuery(serverQuery, CancellationToken.None);

        string queryJson = await ReceiveTextAsync(raw, cts.Token).WithTimeout(Timeout, "server query message");
        Guid incomingQueryId;
        using (var document = JsonDocument.Parse(queryJson))
        {
            var root = document.RootElement;
            incomingQueryId = Guid.Parse(root.GetProperty("QueryId").GetString()!);
            Assert.False(root.GetProperty("IsQueryResponse").GetBoolean());
            using var headers = JsonDocument.Parse(root.GetProperty("Headers").GetString()!);
            Assert.Equal("to-browser", headers.RootElement.GetProperty("query").GetString());
            Assert.Equal("1", headers.RootElement.GetProperty("n").GetString());
        }

        await SendTextAsync(raw, $$"""
            {"Headers":{"response":"browser-reply"},"QueryId":"{{incomingQueryId}}","IsQueryResponse":true}
            """, cts.Token);

        var answer = await serverQueryTask.WithTimeout(Timeout, "server query response");
        Assert.True(answer.IsValid);
        Assert.Equal("browser-reply", answer.GetResponse());
        Assert.Equal(incomingQueryId, answer.QueryId);

        raw.Abort();
    }
}
