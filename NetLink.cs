// SPDX-License-Identifier: MIT

namespace NetLink;

//
// An abstraction for a client to server network link.
// Links are full duplex and support asynchronous commands and requests.
// In the OSI model, this would sit between the Presentation(6) and Application(7) layers.
//
// Supports link-level compression.
// Supports link-level encryption and/or validation using X509 certificates (not in Text mode, obviously).
//
// Supported transports:
// - Sockets
// - Windows Named Pipes
// - Websockets (binary and text)
// - Quic (NetLink.Quic package)
//
//
// To create a certificate which includes a private key:
// openssl req -x509 -newkey rsa:2048 -keyout key.pem -out cert.pem -sha256 -days 900 -nodes
// openssl pkcs12 -inkey key.pem -in cert.pem -export -out installable_cert.pfx
// Or
// https://certificatetools.com/
//
// Note:
// On Windows, if you get a "Could not start websocket server on xxxx:yyyy: Access is denied.", you can either run as administrator or run the following:
// netsh http add urlacl url=http://xxxx:yyyy/ user=YOUR_DOMAIN\YourUserName
//


public enum NetLinkSecurityMode
{
    /// <summary>Use the original NetLink protocol only.</summary>
    Legacy = 0,
    /// <summary>Prefer authenticated V2 when both peers support it, otherwise fall back to V1.</summary>
    Auto = 1,
    /// <summary>Require authenticated V2 and reject legacy/unauthenticated peers.</summary>
    RequireV2 = 2
}

public interface INetLink : IDisposable
{
    Guid Id { get; }
    bool IsConnected { get; }
    IReadOnlyDictionary<string, string> Properties { get; }
    public string TransportName { get; }

    [System.Text.Json.Serialization.JsonIgnore]
    public bool TransportHandlesEncryption { get; }

    [System.Text.Json.Serialization.JsonIgnore]
    public System.Security.Cryptography.X509Certificates.X509Certificate2? Certificate { get; }

    public NetLinkSecurityMode SecurityMode { get => NetLinkSecurityMode.RequireV2; set { } }
    public bool WaitForEncryptionHandshake { get => true; set { } }
    public bool AcceptAnyServerCertificate { get => false; set { } }
    public bool IsAuthenticated => false;
    public int ProtocolVersion => 1;
    public bool IsVerified => false;

    event EventHandler? OnConnected;
    event EventHandler? OnDisconnected;
    Func<INetLink, NetMessage, CancellationToken, Task>? CommandHandler { set; }
    Func<INetLink, NetMessage, CancellationToken, Task<NetMessage>>? QueryHandler { set; }

    Task ConnectAndProcess(CancellationToken ct);
    Task<bool> SendCommand(NetMessage command, CancellationToken ct);
    Task<NetMessage> SendQuery(NetMessage query, CancellationToken ct);

    public static bool Verbose { get; set; }


    public NetMessage CreateCommand(string command = "") => new(this, "command", command);
    public NetMessage CreateQuery(string query = "") => new(this, "query", query) { QueryId = Guid.NewGuid() };
    public NetMessage CreateResponse(NetMessage query, bool valid, string response) => new(this, "response", response) { QueryId = query.QueryId, IsQueryResponse = true, IsValid = valid };
}

public interface INetLinkServer : IDisposable
{
    bool AllowEncryption { init; }
    bool AllowOutgoingCompression { init; }
    System.Security.Cryptography.X509Certificates.X509Certificate2? Certificate { init; }
    NetLinkSecurityMode SecurityMode { get => NetLinkSecurityMode.RequireV2; init { } }
    bool WaitForEncryptionHandshake { get => true; init { } }
    bool UseEphemeralSelfSignedCertificate { get => false; init { } }
    bool RequireClientCertificate { get => false; init { } }
    System.Security.Cryptography.X509Certificates.X509Certificate2? TrustedClientCertificate { get => null; init { } }
    Func<System.Security.Cryptography.X509Certificates.X509Certificate2, bool>? ClientCertificateValidator { get => null; init { } }
    TimeSpan HandshakeTimeout { get => TimeSpan.FromSeconds(10); init { } }

    event Action<INetLink>? LinkEstablished;
    event Action<INetLink>? LinkTerminated;

    Func<INetLink, NetMessage, CancellationToken, Task>? CommandHandler { set; }
    Func<INetLink, NetMessage, CancellationToken, Task<NetMessage>>? QueryHandler { set; }

    IEnumerable<INetLink> GetLinks();

    Task Run(CancellationToken ct);

    public static string DefaultServerCertificateName { get; set; } = "NetLinkServer";
    public static string DefaultClientCertificateName { get; set; } = "NetLinkClient";

}

public sealed partial class NetMessage
{
    public Dictionary<string,string> Headers { get; set; } = new();
    public byte[] Data { get; set; } = {};
    
    public Guid QueryId { get; set; } = Guid.Empty;
    public bool IsValid { get; set; } = true;
    
    public bool IsQueryResponse { get; internal set; } = false;
    public bool IsEncrypted { get; internal set; }
    public bool IsCompressed { get; internal set; }
    public int ProtocolVersion { get; internal set; } = 1;
    [System.Text.Json.Serialization.JsonIgnore] public bool IsVerified { get; internal set; }
    
    public INetLink Link { get; init; }

    public string GetHeader(string key) => Headers.TryGetValue(key, out var header) ? header : string.Empty;
    public string GetCommand() => GetHeader("command");
    public string GetQuery() => GetHeader("query");
    public string GetResponse() => GetHeader("response");
    public NetMessage AddHeader(string key, string value) { this.Headers[key] = value; return this; }

    public static int MaxToStringLen { get; set; } = 512;

    // Maximum size of an incoming serialized or decompressed message. Increase before
    // creating links when interoperability with peers sending larger messages is required.
    public static int MaxMessageSize { get; set; } = 64 * 1024 * 1024;
}
