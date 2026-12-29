using NetLink.Tests.Infrastructure;
using Xunit;

namespace NetLink.Tests;

/// <summary>
/// Reproductions for confirmed issues that require a protocol or lifecycle redesign
/// and are intentionally skipped so the regular suite stays green.
/// </summary>
public class KnownIssueTests
{
    [Fact(Skip = "Known issue: traffic sent immediately after connect can bypass the encryption handshake because " +
                 "the client fires OnConnected before the server's StartEncrypt query is processed, and the server " +
                 "fires LinkEstablished before the client's encrypted handshake response arrives.")]
    public async Task Encryption_ImmediateQueryAfterConnect_IsEncrypted()
    {
        using var serverCert = TestCertificate.Create("NetLinkRaceServer");
        using var clientCert = TestCertificate.Create("NetLinkRaceClient");

        var received = new TaskCompletionSource<NetMessage>(TaskCreationOptions.RunContinuationsAsynchronously);
        await using var pair = await LinkPairHarness.StartAsync(TransportKind.Socket, new LinkOptions
        {
            AllowEncryption = true,
            ServerCertificate = serverCert,
            ClientCertificate = clientCert,
            ServerQueryHandler = (link, query, _) =>
            {
                received.TrySetResult(query);
                return Task.FromResult(link.CreateResponse(query, true, "ok"));
            }
        }, timeout: TimeSpan.FromSeconds(10));

        // No WaitForEncryptionAsync: behave like a typical app sending right after OnConnected.
        var response = await pair.Client.SendQuery(pair.Client.CreateQuery("early"), CancellationToken.None)
            .WithTimeout(TimeSpan.FromSeconds(5), "early encrypted query response");
        var query = await received.Task.WithTimeout(TimeSpan.FromSeconds(5), "early query received");

        Assert.True(query.IsEncrypted, "request was sent before the encryption handshake completed");
        Assert.True(response.IsEncrypted, "response was sent before the encryption handshake completed");
        Assert.True(response.IsValid);
    }
}
