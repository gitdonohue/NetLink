// SPDX-License-Identifier: MIT

namespace NetLink;

public sealed class NetLinkAggregateServer : INetLinkServer
{
    private const string PerServerSettingsMessage =
        "Server settings cannot be set on NetLinkAggregateServer. Configure each inner server individually.";

    private static InvalidOperationException SettingsNotSupported() => new(PerServerSettingsMessage);

    public System.Security.Cryptography.X509Certificates.X509Certificate2? Certificate
    {
        get => null;
        init => throw SettingsNotSupported();
    }

    public bool AllowEncryption
    {
        get => true;
        init => throw SettingsNotSupported();
    }

    public bool AllowOutgoingCompression
    {
        get => true;
        init => throw SettingsNotSupported();
    }

    public NetLinkSecurityMode SecurityMode
    {
        get => NetLinkSecurityMode.RequireV2;
        init => throw SettingsNotSupported();
    }

    public bool WaitForEncryptionHandshake
    {
        get => true;
        init => throw SettingsNotSupported();
    }

    public bool UseEphemeralSelfSignedCertificate
    {
        get => false;
        init => throw SettingsNotSupported();
    }

    public bool RequireClientCertificate
    {
        get => false;
        init => throw SettingsNotSupported();
    }

    public System.Security.Cryptography.X509Certificates.X509Certificate2? TrustedClientCertificate
    {
        get => null;
        init => throw SettingsNotSupported();
    }

    public Func<System.Security.Cryptography.X509Certificates.X509Certificate2, bool>? ClientCertificateValidator
    {
        get => null;
        init => throw SettingsNotSupported();
    }

    public TimeSpan HandshakeTimeout
    {
        get => TimeSpan.FromSeconds(10);
        init => throw SettingsNotSupported();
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
