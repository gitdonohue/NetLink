using NetLink.Tests.Infrastructure;
using Xunit;

namespace NetLink.Tests;

public class FailureModeTests
{
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(5);

    private static async Task AssertNotConnectedBehaviorAsync(INetLink link)
    {
        Assert.False(link.IsConnected);

        var command = link.CreateCommand("not-connected");
        Assert.False(await link.SendCommand(command, CancellationToken.None));

        var query = link.CreateQuery("not-connected");
        var response = await link.SendQuery(query, CancellationToken.None).WithTimeout(Timeout, "not-connected query");

        Assert.False(response.IsValid);
        Assert.True(response.IsQueryResponse);
        Assert.Equal(query.QueryId, response.QueryId);
        Assert.Equal("Not connected", response.GetResponse());
    }

    [Fact]
    public async Task UnconnectedSocket_ReportsNotConnectedForCommandsAndQueries()
    {
        using INetLink link = new NetLinkSocket("127.0.0.1", 1);
        await AssertNotConnectedBehaviorAsync(link);
    }

    [Fact]
    public async Task UnconnectedNamedPipe_ReportsNotConnectedForCommandsAndQueries()
    {
        using INetLink link = new NetLinkNamedPipe(".", @"NetLinkTests\never-connected");
        await AssertNotConnectedBehaviorAsync(link);
    }

    [Fact]
    public async Task UnconnectedWebSocket_ReportsNotConnectedForCommandsAndQueries()
    {
        using INetLink link = new NetLinkWebsocket("localhost", 1, NetLinkWebsocket.EncodingType.Binary);
        await AssertNotConnectedBehaviorAsync(link);
    }
}
