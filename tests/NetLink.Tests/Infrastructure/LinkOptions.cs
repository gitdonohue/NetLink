using System.Security.Cryptography.X509Certificates;

namespace NetLink.Tests.Infrastructure;

/// <summary>
/// Configuration for a client/server link pair created by the test harness.
/// </summary>
public sealed class LinkOptions
{
    /// <summary>Enables the link-level encryption handshake on the server. Off by default so tests are deterministic.</summary>
    public bool AllowEncryption { get; init; }

    public NetLinkSecurityMode SecurityMode { get; init; } = NetLinkSecurityMode.Legacy;
    public NetLinkSecurityMode? ServerSecurityMode { get; init; }
    public NetLinkSecurityMode? ClientSecurityMode { get; init; }
    public bool WaitForEncryptionHandshake { get; init; }
    public bool UseEphemeralSelfSignedCertificate { get; init; }
    public bool AcceptAnyServerCertificate { get; init; }
    public bool RequireClientCertificate { get; init; }
    public TimeSpan? HandshakeTimeout { get; init; }

    /// <summary>Value passed to the server's <c>AllowOutgoingCompression</c> setting.</summary>
    public bool AllowOutgoingCompression { get; init; } = true;

    public X509Certificate2? ServerCertificate { get; init; }
    public X509Certificate2? ClientCertificate { get; init; }
    public X509Certificate2? TrustedServerCertificate { get; init; }
    public Func<X509Certificate2, bool>? ServerCertificateValidator { get; init; }
    public X509Certificate2? TrustedClientCertificate { get; init; }
    public Func<X509Certificate2, bool>? ClientCertificateValidator { get; init; }

    public Func<INetLink, NetMessage, CancellationToken, Task>? ServerCommandHandler { get; init; }
    public Func<INetLink, NetMessage, CancellationToken, Task<NetMessage>>? ServerQueryHandler { get; init; }
    public Func<INetLink, NetMessage, CancellationToken, Task>? ClientCommandHandler { get; init; }
    public Func<INetLink, NetMessage, CancellationToken, Task<NetMessage>>? ClientQueryHandler { get; init; }
}
