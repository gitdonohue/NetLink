# NetLink

NetLink Client-Server Helper Library for .Net/C# (.NET 10).

## Description

A helper library to establish client-server links of over different transports (tcp-sockets/named-pipes/web-sockets/...).

NetLink is a simple way to establish a network link between a server and client(s), and have commands and queries be sent asynchronously between both.
This can be used for simple IPC, or to manage remote connections.

## Features

- Simple integration
- Connection-based links
- Commands and Queries
- Bi-directional, asynchronous
- Strings, headers and byte array payloads
- Works over TCP Sockets, WebSockets or Named Pipes
- link-level Compression
- link-level Encryption and/or Validation (using X509 Certificates)
- Clients in C#, C++, Python and Javascript

Incoming serialized and decompressed messages are limited to 64 MiB by default. Applications that need to exchange larger legacy messages can increase `NetMessage.MaxMessageSize` before creating their links.

## Nuget

The nuget package can be found at: https://www.nuget.org/packages/NetLink

## Examples

The following examples can be found in https://github.com/gitdonohue/NetLink/blob/develop/Examples.

### Client Examples

A client link can be created via the ```NetLinkSocket```, ```NetLinkNamedPipe``` or ```NetLinkWebsocket``` classes, to connect to a server. For example:
```
INetLink netlinkCLient = new NetLinkSocket(server: "localhost", port: 4445);
```

In order to handle events, ```CommandHandler``` and ```QueryHandler``` event handlers can be bound:
```
netlinkCLient.CommandHandler = async (INetLink link, NetMessage command, CancellationToken ct) =>
{
    Console.WriteLine($"Client Processing command: {command.GetCommand()}");
    await Task.Delay(100, ct); // some work here...
};

netlinkCLient.QueryHandler = async (INetLink link, NetMessage query, CancellationToken ct) =>
{
    await Task.Delay(100, ct); // some work here...
    var resp = link.CreateResponse(query, true, "Client OK");
    return resp;
};
```

The ```SendCommand()``` and ```SendQuery()``` methods can be used to send to the server. For example:
```
await netlinkCLient.SendCommand(netlinkCLient.CreateCommand("clientToServerCommand"), ct);

var serverResponse = await netlinkCLient.SendQuery(netlinkCLient.CreateQuery("clientToServerQuery").AddHeader("headerName","headerValue"), ct);
Console.WriteLine($"Server response: {serverResponse.GetResponse()}");
```

### Server Examples

A server endpoint can be created using the ```NetLinkSocketServer```, ```NetLinkWebsocketServer``` or ```NetLinkNamedPipeServer``` classes, for example:
```
var netLinkServer = new NetLinkSocketServer(port: 4444, server: "auto");
```

The server could accept connections using several methods by using the ```NetLinkAggregateServer``` class, for example:
```
var netLinkServer = new NetLinkAggregateServer(new List<INetLinkServer>()
{
    new NetLinkSocketServer(port: 4444, server: "auto"),
    new NetLinkSocketServer(port: 4445, server: "localhost") { AllowEncryption = false },
    new NetLinkSocketServer(port: 4446, server: "127.0.0.1") { AllowEncryption = false },
    new NetLinkNamedPipeServer(pipeName: @"Netlink\NetlinkNamedPipeServerExample"),
    new NetLinkWebsocketServer(port: 5555, server: "localhost")
});
```

In order to handle events, the ```LinkEstablished```, ```LinkTerminated```, ```CommandHandler``` and ```QueryHandler``` event handlers can be bound:
```
netLinkServer.LinkEstablished += (link) => Console.WriteLine($"client->server link established: {link}");
netLinkServer.LinkTerminated += (link) => Console.WriteLine($"client->server link terminated: {link}");

netLinkServer.CommandHandler = async (INetLink link, NetMessage command, CancellationToken ct) =>
{
    Console.WriteLine($"Server Processing command: {command.GetCommand()}");
    await Task.Delay(100, ct); // some work here...
};

netLinkServer.QueryHandler = async (INetLink link, NetMessage query, CancellationToken ct) =>
{
    Console.WriteLine($"Server Processing query: {query.GetQuery()}");

    await Task.Delay(100, ct); // some work here...
    //string queryName = query.GetQuery();

    var resp = link.CreateResponse(query, true, "Server OK");
    return resp;
};
```

Then, all you need to do start handling connection is:
```
await netLinkServer.Run(ct); // Listen for incoming connections
```

Just like on the clients, the ```SendCommand()``` and ```SendQuery()``` methods can be used to send to a client link.

The list of active connections can be iterated through using the ```GetLinks()``` method, for broadcating.  For example:
```
foreach (var clientLink in netLinkServer.GetLinks())
{
    await clientLink.SendCommand(clientLink.CreateCommand("serverToClientCommand"), ct);

    var clientRepsonse = await clientLink.SendQuery(clientLink.CreateQuery("ServerToClientQuery").AddHeader("headerName", "headerValue"), ct);
    Console.WriteLine($"Client response: {clientRepsonse.GetResponse()}");
}
```

### Web Client Example

A browser can attach to a local WebSocket endpoint, as show in the following example.
See [NetlinkWebsocketTest.html](/Examples/NetlinkWebsocketTest.html) (uses [Netlink.js](/Examples/Netlink.js)).

<img width="995" alt="image" src="https://github.com/gitdonohue/NetLink/assets/44268295/4934f6e8-90d2-4584-9429-ea3bcd46db50">

Note: Encryption not supported, to be used on localhost or VPN/LAN only.

### C++ Client Example

See [NetLinkSocketClient.hpp](/NetLink/cpp/NetLinkSocketClient.hpp) / [NetLinkSocketClient.cpp](/NetLink/cpp/NetLinkSocketClient.cpp)

Example pending

## Encryption

Encrypted links are enabled by default when the server has a certificate with a private key. The client must trust the server certificate through the system certificate chain, `TrustedServerCertificate`, or `ServerCertificateValidator`:
```
var server = new NetLinkSocketServer(port: 4444, server: "127.0.0.1")
{
    Certificate = serverCertificate
};
```
```
INetLink client = new NetLinkSocket("127.0.0.1", 4444)
{
    TrustedServerCertificate = serverCertificate
};
```
When `AllowEncryption` is false or no usable server certificate is available, peers negotiate an unencrypted link.

To create a certificate which includes a private key:
```
openssl req -x509 -newkey rsa:2048 -keyout key.pem -out cert.pem -sha256 -days 900 -nodes
openssl pkcs12 -inkey key.pem -in cert.pem -export -out installable_cert.pfx
```
Or
https://certificatetools.com/

By default, certificate chains and server hostnames are validated. Applications can instead use `TrustedServerCertificate` for an exact certificate pin or `ServerCertificateValidator` for custom validation. For mutual client-certificate authentication, set `RequireClientCertificate = true` on the server and configure `TrustedClientCertificate` or `ClientCertificateValidator`; pass the client certificate to the client link.

`SecurityMode` defaults to `NetLinkSecurityMode.RequireV2`. `NetLinkSecurityMode.Legacy` is deprecated and retained only for the transition period with older peers.

To prevent application traffic from being sent before an encryption handshake completes, `WaitForEncryptionHandshake` is enabled by default on clients and servers. Sends made immediately after `OnConnected`/`LinkEstablished` wait until the handshake finishes and its encryption keys are installed. The wait is bounded by `HandshakeTimeout` (default 10 seconds); if an expected handshake never completes, the link is closed rather than sending plaintext. Set `WaitForEncryptionHandshake = false` to opt out when encryption is disabled and the server will not send a handshake.

### Encryption protocol (V2)

V2 is supported on TCP sockets, named pipes and binary WebSockets. It uses an authenticated ECDH P-256 handshake followed by AES-256-GCM packet encryption.

**Handshake**

1. The server generates a fresh ephemeral ECDH P-256 key pair and a random 32-byte nonce.
2. It sends its certificate (DER), ephemeral public key, nonce, and whether a client certificate is requested.
3. The server signs a transcript containing the protocol version, link ID, handshake query ID, certificate bytes, client-certificate request flag, nonce, and ephemeral public key. The signature uses RSA-PSS (SHA-256) or ECDSA (SHA-256), depending on the certificate key type.
4. The client validates the server certificate and signature, generates its own ephemeral ECDH key pair and nonce, and—if `RequireClientCertificate` is enabled—adds its client certificate and signature over the complete client transcript.
5. Both sides derive a shared secret using ECDH. HKDF-SHA256 expands it into two separate 256-bit traffic keys: one for client-to-server packets and one for server-to-client packets. No AES key is transmitted over the wire.
6. If `RequireClientCertificate` is enabled, the server validates the client certificate and signature. Client certificates are optional otherwise.

Certificate validation uses the system chain and server hostname by default, or `TrustedServerCertificate` / `ServerCertificateValidator` on the client and `TrustedClientCertificate` / `ClientCertificateValidator` on the server. `IsAuthenticated` is true after an authenticated encrypted V2 session is established, and `IsVerified` reports whether the peer certificate was validated.

**Record protection**

Each encrypted V2 packet contains:

- A flags byte identifying V2, encryption, and optional compression.
- An 8-byte monotonically increasing sequence number.
- An AES-256-GCM ciphertext and 16-byte authentication tag.

The sequence number is part of the authenticated data and the GCM nonce, and each direction uses its own key. Packets with modified flags, ciphertext, tags, or sequence numbers are rejected; replayed, reordered, or legacy packets are rejected once V2 is negotiated. Optional Deflate compression is applied before encryption, with decompression bounded by `NetMessage.MaxMessageSize`.

If `AllowEncryption` is false or no usable server certificate is available, V2 negotiates an unencrypted session instead. Unencrypted V2 packets still use V2 framing and sequence numbers but have no AES-GCM layer; `RequireV2` still rejects legacy peers. For that reason the protocol mode and encryption state are separate: `RequireV2` requires the V2 protocol, while a certificate and `AllowEncryption = true` enable its encryption layer.

### Ephemeral self-signed certificates (opportunistic encryption)

For local/LAN use where you want encryption without certificate deployment, the server can generate an in-memory self-signed certificate for its lifetime:
```
var server = new NetLinkSocketServer(port: 4444, server: "127.0.0.1")
{
    UseEphemeralSelfSignedCertificate = true
};
```
The generated certificate is reused for the lifetime of that server instance. If `Certificate` is also configured, the configured certificate takes precedence.

The client must explicitly accept the untrusted certificate, either with `AcceptAnyServerCertificate = true` or a custom `ServerCertificateValidator`:
```
INetLink client = new NetLinkSocket("127.0.0.1", 4444)
{
    AcceptAnyServerCertificate = true
};
```
**Security tradeoff:** This provides opportunistic encryption. Passive eavesdroppers cannot read application traffic, and packet tampering or replay without the session keys is rejected. However, the client performs **no server identity authentication**; an active man-in-the-middle can substitute its own certificate, establish separate sessions, and read or modify traffic. Because an ephemeral certificate changes when the server restarts, it cannot be pinned across restarts. Leave `AcceptAnyServerCertificate` false (the default) and use a system-trusted certificate, explicit pin, or certificate validation callback when server identity matters.

## Caveat Emptor

This package is meant to be a time-saver, easy to use, client-server library, for IPC or LAN use.  It is not meant as a robust, secure, highly scalable or performant system for a large number of connections.

## Testing

An xUnit test harness lives in `tests/NetLink.Tests`. It exercises the library through its public API:

- **Transport contract tests** run the same command/query/large-payload/cancellation/disconnect scenarios over real TCP sockets, Windows named pipes and WebSockets (binary and text).
- **`LinkPairHarness`, `TransportServer` and `TransportClient`** manage server/client lifecycles, synchronous listener startup, timeouts and cleanup for integration tests.
- **Serialization, encryption and utility tests** cover binary/text wire formats, compression, RSA/AES round-trips and malformed input handling.
- **WebSocket interop tests** drive the text protocol with a raw `ClientWebSocket` in the same format used by the JavaScript/Python example clients.
- **Additional integration tests** cover multi-client servers, aggregate servers, encryption handshakes, compression settings and failure modes.

Run the tests with:

```
dotnet test tests/NetLink.Tests/NetLink.Tests.csproj -p:GeneratePackageOnBuild=false
```

Named-pipe tests run on Windows; on other platforms they are skipped.
