// SPDX-License-Identifier: MIT

namespace NetLink;

public sealed class NetLinkAggregateServer : INetLinkServer
{
    private System.Security.Cryptography.X509Certificates.X509Certificate2? certificate;
    public System.Security.Cryptography.X509Certificates.X509Certificate2? Certificate
    {
        get => certificate;
        init
        {
            certificate = value;
            foreach (var server in Servers) { SetServerSetting(server, nameof(Certificate), value); }
        }
    }

    private bool allowEncryption = true;
    public bool AllowEncryption
    {
        get => allowEncryption;
        init
        {
            allowEncryption = value;
            foreach (var server in Servers) { SetServerSetting(server, nameof(AllowEncryption), value); }
        }
    }

    private bool allowOutgoingCompression = true;
    public bool AllowOutgoingCompression
    {
        get => allowOutgoingCompression;
        init
        {
            allowOutgoingCompression = value;
            foreach (var server in Servers) { SetServerSetting(server, nameof(AllowOutgoingCompression), value); }
        }
    }

    private NetLinkSecurityMode securityMode = NetLinkSecurityMode.RequireV2;
    public NetLinkSecurityMode SecurityMode
    {
        get => securityMode;
        init
        {
            securityMode = value;
            foreach (var server in Servers) { SetServerSetting(server, nameof(SecurityMode), value); }
        }
    }

    private bool waitForEncryptionHandshake = true;
    public bool WaitForEncryptionHandshake
    {
        get => waitForEncryptionHandshake;
        init
        {
            waitForEncryptionHandshake = value;
            foreach (var server in Servers) { SetServerSetting(server, nameof(WaitForEncryptionHandshake), value); }
        }
    }

    private bool useEphemeralSelfSignedCertificate;
    public bool UseEphemeralSelfSignedCertificate
    {
        get => useEphemeralSelfSignedCertificate;
        init
        {
            useEphemeralSelfSignedCertificate = value;
            foreach (var server in Servers) { SetServerSetting(server, nameof(UseEphemeralSelfSignedCertificate), value); }
        }
    }

    private bool requireClientCertificate;
    public bool RequireClientCertificate
    {
        get => requireClientCertificate;
        init
        {
            requireClientCertificate = value;
            foreach (var server in Servers) { SetServerSetting(server, nameof(RequireClientCertificate), value); }
        }
    }

    private System.Security.Cryptography.X509Certificates.X509Certificate2? trustedClientCertificate;
    public System.Security.Cryptography.X509Certificates.X509Certificate2? TrustedClientCertificate
    {
        get => trustedClientCertificate;
        init
        {
            trustedClientCertificate = value;
            foreach (var server in Servers) { SetServerSetting(server, nameof(TrustedClientCertificate), value); }
        }
    }

    private Func<System.Security.Cryptography.X509Certificates.X509Certificate2, bool>? clientCertificateValidator;
    public Func<System.Security.Cryptography.X509Certificates.X509Certificate2, bool>? ClientCertificateValidator
    {
        get => clientCertificateValidator;
        init
        {
            clientCertificateValidator = value;
            foreach (var server in Servers) { SetServerSetting(server, nameof(ClientCertificateValidator), value); }
        }
    }

    private TimeSpan handshakeTimeout = TimeSpan.FromSeconds(10);
    public TimeSpan HandshakeTimeout
    {
        get => handshakeTimeout;
        init
        {
            handshakeTimeout = value;
            foreach (var server in Servers) { SetServerSetting(server, nameof(HandshakeTimeout), value); }
        }
    }

    private static void SetServerSetting(INetLinkServer server, string propertyName, object? value)
    {
        // INetLinkServer exposes init-only settings so existing implementations remain
        // compatible. Aggregate initializers run after child construction, so apply the
        // explicit override through that same public setter at runtime.
        typeof(INetLinkServer).GetProperty(propertyName)!.SetValue(server, value);
    }

    public event Action<INetLink>? LinkEstablished;
    public event Action<INetLink>? LinkTerminated;


    public Func<INetLink, NetMessage, CancellationToken, Task>? CommandHandler 
    { 
        set
        {
            foreach (var server in Servers) { server.CommandHandler = value; }
        }
    }

    public Func<INetLink, NetMessage, CancellationToken, Task<NetMessage>>? QueryHandler 
    {
        set
        {
            foreach (var server in Servers) { server.QueryHandler = value; }
        }
    }

    private readonly HashSet<INetLinkServer> Servers = new();
    public NetLinkAggregateServer(IEnumerable<INetLinkServer> linkServers)
    {
        foreach(var server in linkServers)
        {
            Servers.Add(server);
            server.LinkEstablished += (link) => LinkEstablished?.Invoke(link);
            server.LinkTerminated += (link) => LinkTerminated?.Invoke(link);
        }
    }

    public void Dispose()
    {
        foreach (var server in Servers) 
        {
            server.Dispose();
        }
        Servers.Clear();
    }

    public IEnumerable<INetLink> GetLinks()
    {
        foreach (var server in Servers)
        {
            foreach(var link in server.GetLinks())
            {
                yield return link;
            }
        }
    }

    public async Task Run(CancellationToken ct)
    {
        await Task.WhenAll( Servers.Select(async x => await x.Run(ct) ) );
    }
}
