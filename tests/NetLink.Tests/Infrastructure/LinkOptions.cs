using System.Security.Cryptography.X509Certificates;

namespace NetLink.Tests.Infrastructure;

/// <summary>
/// Configuration for a client/server link pair created by the test harness.
/// </summary>
public sealed class LinkOptions
{
    /// <summary>Enables the link-level encryption handshake on the server. Off by default so tests are deterministic.</summary>
    public bool AllowEncryption { get; init; }

    /// <summary>Value passed to the server's <c>AllowOutgoingCompression</c> setting.</summary>
    public bool AllowOutgoingCompression { get; init; } = true;

    public X509Certificate2? ServerCertificate { get; init; }
    public X509Certificate2? ClientCertificate { get; init; }

    public Func<INetLink, NetMessage, CancellationToken, Task>? ServerCommandHandler { get; init; }
    public Func<INetLink, NetMessage, CancellationToken, Task<NetMessage>>? ServerQueryHandler { get; init; }
    public Func<INetLink, NetMessage, CancellationToken, Task>? ClientCommandHandler { get; init; }
    public Func<INetLink, NetMessage, CancellationToken, Task<NetMessage>>? ClientQueryHandler { get; init; }
}
