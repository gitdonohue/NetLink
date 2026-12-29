using NetLink.Tests.Infrastructure;
using Xunit;

namespace NetLink.Tests;

public class CompressionTests
{
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(10);

    public static IEnumerable<object[]> BinaryTransportsWithCompressionSetting()
    {
        foreach (var row in TransportData.Binary)
        {
            var kind = (TransportKind)row[0];
            yield return new object[] { kind, true };
            yield return new object[] { kind, false };
        }
    }

    [Theory]
    [MemberData(nameof(BinaryTransportsWithCompressionSetting))]
    public async Task ServerCompressionSetting_ControlsCompressionOfServerResponses(
        TransportKind kind,
        bool serverAllowsCompression)
    {
        var clientPayload = TestData.Compressible(8 * 1024);
        var serverPayload = TestData.Compressible(8 * 1024);
        var received = new TaskCompletionSource<NetMessage>(TaskCreationOptions.RunContinuationsAsynchronously);

        await using var pair = await LinkPairHarness.StartAsync(kind, new LinkOptions
        {
            AllowOutgoingCompression = serverAllowsCompression,
            ServerQueryHandler = (link, query, _) =>
            {
                received.TrySetResult(query);
                var response = link.CreateResponse(query, valid: true, "compressed-or-not");
                response.Data = serverPayload;
                return Task.FromResult(response);
            }
        }, Timeout);

        var query = pair.Client.CreateQuery("compression-check");
        query.Data = clientPayload;

        var response = await pair.Client.SendQuery(query, CancellationToken.None)
            .WithTimeout(Timeout, "compression query response");
        var serverQuery = await received.Task.WithTimeout(Timeout, "server query reception");

        // The client link sends compressed by default.
        Assert.True(serverQuery.IsCompressed);
        Assert.Equal(clientPayload, serverQuery.Data);

        // The server link follows the server's AllowOutgoingCompression setting.
        Assert.Equal(serverAllowsCompression, response.IsCompressed);
        Assert.True(response.IsValid);
        Assert.Equal(serverPayload, response.Data);
    }
}
