// SPDX-License-Identifier: MIT

using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using static NetLink.Utilities;

namespace NetLink;

public sealed class NetLinkSocket : NetLinkSharedBase, INetLink
{
    public string TransportName => "Socket";
    public bool TransportHandlesEncryption => false;

    public Guid Id => LinkGuid;

    public bool IsConnected => NetworkStream?.Socket.Connected ?? false;
    public bool IsEncrypted => IsAuthenticated || AesKey != null || PublicKeyRsa != null;
    public bool IsVerified => PeerVerified;

	IReadOnlyDictionary<string, string> INetLink.Properties => Properties;

	public event EventHandler? OnConnected;
    public event EventHandler? OnDisconnected;

    private string ServerName { get; init; } = "localHost";
    private int ServerPort { get; init; } = -1;

    private Guid LinkGuid { get; set; }

    public NetLinkSocket(string server, int port, X509Certificate2? certificate = null)
        : base(certificate)
    {
        ServerName = server;
        ServerPort = port;
        ExpectedServerName = server;
        IsInitiator = true;
    }

    private NetworkStream? NetworkStream { get; set; }

    internal NetLinkSocket(NetworkStream stream, Guid id, X509Certificate2? certificate)
        : base(certificate)
    {
        NetworkStream = stream;
        LinkGuid = id;
    }

    public void Dispose()
    {
        CloseStream();
    }

    public override string ToString() => Id.ToString();

    private void CloseStream()
    {
        NetworkStream?.Close();
        NetworkStream = null;
        CancelDisconnectedToken();
    }

	public async Task ConnectAndProcess(CancellationToken ct)
    {
        ResetAtConnection();

        //Trace($"connecting to {ServerName}:{ServerPort}...");
        try
        {
            var guid_buffer = new byte[16];

            IPEndPoint endPoint = new IPEndPoint(GetServerAddress(ServerName), ServerPort);
            Trace($"connecting to {ServerName}({endPoint})...");

            Socket clientSocket = new Socket(endPoint.AddressFamily, SocketType.Stream, ProtocolType.Tcp);

            while (!ct.IsCancellationRequested)
            {
                using CancellationTokenSource tcts = new();
                tcts.CancelAfter(2000);
                using CancellationTokenSource linkedCts = CancellationTokenSource.CreateLinkedTokenSource(tcts.Token, ct);
                try
                {
                    await clientSocket.ConnectAsync(endPoint, linkedCts.Token);
                    break;
                }
                catch (OperationCanceledException)
                {
                    if (ct.IsCancellationRequested) throw;
                    // Timed out; retry with a fresh socket.
                    clientSocket.Dispose();
                    clientSocket = new Socket(endPoint.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
                }
            }

            if (ct.IsCancellationRequested)
            {
                clientSocket.Dispose();
                Trace("connection attempt cancelled.");
                return;
            }

            Trace($"Server sending session GUID...");
            int rCount = 0;
            while (rCount < guid_buffer.Length)
            {
                int read = await clientSocket.ReceiveAsync(guid_buffer.AsMemory(rCount, guid_buffer.Length - rCount), SocketFlags.None, ct);
                if (read == 0) throw new EndOfStreamException("The server disconnected while sending the link guid");
                rCount += read;
            }

            var linkGuid = new Guid(guid_buffer);
            LinkGuid = linkGuid;

            //OnConnected?.Invoke(this, EventArgs.Empty);
            _ = Task.Run(() => OnConnected?.Invoke(this, EventArgs.Empty));

            var clientStream = new NetworkStream(clientSocket, ownsSocket: true);

            NetworkStream = clientStream;
            PrepareClientHandshakeWait();

            try
            {
                await Listen(ct);
            }
            catch (Exception e)
            {
                Trace($"Link listener error: {e.Message}");
                //throw;
            }

            Trace("disconnected.");
            //OnDisconnected?.Invoke(this, EventArgs.Empty);
            _ = Task.Run(() => OnDisconnected?.Invoke(this, EventArgs.Empty));
        }
        catch (OperationCanceledException)
        {
            Trace("connection attempt cancelled.");
            return;
        }
    }

    internal async Task Listen(CancellationToken ct)
    {
        if (NetworkStream == null) throw new InvalidOperationException("No input stream set.");

        try
        {
            while (!ct.IsCancellationRequested && IsConnected)
            {
                byte[]? packet;
                try
                {
                    //Trace($"{Role} Waiting for ReceivePacket...");
                    packet = await ReceivePacket(NetworkStream, ct);
                }
                catch (TaskCanceledException)
                {
                    CloseStream();
                    continue;
                }
                catch (EndOfStreamException)
                {
                    CloseStream();
                    continue;
                }

                if (packet != null && packet.Length > 0)
                {
                    NetMessage message;
                    try
                    {
                        message = NetMessage.InternalDeSerializeBinary(packet, this);
                    }
                    catch (Exception e)
                    {
                        Trace($"{Role} Invalid packet received: {e.Message}");
                        CloseStream();
                        continue;
                    }

                    if (message.GetQuery() == "StartEncrypt")
                    {
                        await ProcessReceivedMessage(message, ct);
                    }
                    else
                    {
                        _ = Task.Run(() => ProcessReceivedMessage(message, ct));
                    }
                }
                else
                {
                    Trace($"{Role} Empty packet received.");
                    await Task.Delay(1000, ct); // to avoid spam
                }
            }
        }
        finally
        {
            CancelDisconnectedToken();
            Trace($"{Role} Read task stopped.");
        }
    }

    private readonly SemaphoreSlim writeLock = new(1);

    internal async Task<bool> WritePacket(Stream outputStream, ArraySegment<byte> data, CancellationToken ct)
    {
        //Trace($"{Role} Packet sending ({data.Count})...");
        using (await SemaphoreLock.AcquireLockAsync(writeLock, ct))
        {
            try
            {
                await outputStream.WriteAsync(BitConverter.GetBytes(data.Count), ct);
                await outputStream.WriteAsync(data, ct);
                Trace($"{Role} Packet sent ({data.Count})");
                return true;
            }
            catch (OperationCanceledException)
            {
                // The prefix or payload may have been written partially. The peer cannot
                // frame subsequent messages safely unless this connection is closed.
                try { outputStream.Close(); } catch { }
                CloseStream();
                throw;
            }
            catch (Exception e) when (e is IOException || e is ObjectDisposedException)
            {
                Trace($"{Role} Stream write failed.");
                CloseStream();
                return false;
            }
        }
    }

    private async Task<byte[]> ReceivePacket(Stream inputStream, CancellationToken ct)
    {
        MemoryStream ms = new();

        //Trace($"{Role} Packet waiting for read...");

        try
        {
            byte[] buffer = new byte[4];
            int headerOffset = 0;
            while (headerOffset < 4)
            {
                int readLength = await inputStream.ReadAsync(buffer.AsMemory(headerOffset, 4 - headerOffset), ct);
                if (readLength == 0) throw new EndOfStreamException("Peer disconnected");
                headerOffset += readLength;
            }

            int len = BitConverter.ToInt32(buffer, 0);
            if (len <= 0 || len > MaxWireMessageSize) throw new IOException($"Invalid packet length: {len}");
            buffer = new byte[len];
            //Trace($"{Role} Packet receiving ({len})...");
            int offset = 0;
            while (offset < len)
            {
                int readLen = await inputStream.ReadAsync(buffer.AsMemory(offset, len - offset), ct);
                if (readLen == 0) throw new EndOfStreamException("Peer disconnected");

                ms.Write(buffer, offset, readLen);
                offset += readLen;
            }
        }
        catch (OperationCanceledException)
        {
            throw new EndOfStreamException("Peer disconnected");
        }
        //Trace($"{Role} Packet received ({len})");
        return ms.ToArray();
    }

    //private SemaphoreSlim sendSemaphore = new SemaphoreSlim(1); // Websockets can only have one SendAsync in flight at any given time.

    internal async Task<bool> SendInternal(ArraySegment<byte> data, CancellationToken ct)
    {
        if (NetworkStream != null)
        {
            //using (await SemaphoreLock.AcquireLockAsync(QuerySemaphore, ct))
            //using (await SemaphoreLock.AcquireLockAsync(sendSemaphore, ct, $"{Role} sendSemaphore"))
            {
                return await WritePacket(NetworkStream, data, ct);
            }
        }
        return false;
    }

    private byte[] SerializeMessage(NetMessage message) => message.InternalSerializeBinary(this);

    protected override async Task<bool> SendMessageImpl(NetMessage message, CancellationToken ct)
    {
        if (IsConnected)
        {
            return await SendInternal(SerializeMessage(message), ct);
        }
        return false;
    }

    public async Task<bool> SendCommand(NetMessage command, CancellationToken ct) => await SendMessage(command, ct);

    public async Task<NetMessage> SendQuery(NetMessage query, CancellationToken ct)
    {
        Trace($"{Role} Sending query: {query}");
        //using (await SemaphoreLock.AcquireLockAsync(QuerySemaphore, ct))
        {
            if (IsConnected)
            {
                if (!await WaitForSendReadyAsync(ct))
                {
                    return INetLink.CreateResponse(query, false,
                        ct.IsCancellationRequested ? "Cancelled" :
                        DisconnectedToken.IsCancellationRequested ? "Disconnected" : "Authentication required");
                }
                CancellationToken disconnectToken = DisconnectedToken;
                using CancellationTokenSource linkedCts =
                    CancellationTokenSource.CreateLinkedTokenSource(disconnectToken, ct);
                using SemaphoreSlim requestSemaphore = new(0);
                // Register the semaphore BEFORE sending the query
                if (!PendingRequests.TryAdd(query.QueryId, requestSemaphore))
                {
                    return INetLink.CreateResponse(query, false, "Duplicate QueryId");
                }

                try
                {
                    bool sent;
                    await OutboundGate.WaitAsync(linkedCts.Token);
                    try
                    {
                        sent = await SendInternal(SerializeMessage(query), linkedCts.Token);
                    }
                    finally
                    {
                        OutboundGate.Release();
                    }
                    if (!sent)
                    {
                        PendingRequests.TryRemove(query.QueryId, out _); // Clean up
                        return INetLink.CreateResponse(query, false, "Request failed");
                    }

                    Trace($"{Role} Query sent, waiting for response: {query}");
                    await requestSemaphore.WaitAsync(linkedCts.Token);
                    return WaitResponse(query, linkedCts.Token);
                }
                catch (OperationCanceledException)
                {
                    PendingRequests.TryRemove(query.QueryId, out _); // Clean up
                    bool disconnected = !ct.IsCancellationRequested && disconnectToken.IsCancellationRequested;
                    return INetLink.CreateResponse(query, false, disconnected ? "Disconnected" : "Cancelled");
                }
                catch (InvalidOperationException e)
                {
                    PendingRequests.TryRemove(query.QueryId, out _); // Clean up
                    Trace($"{Role} InvalidOperationException: {e.Message}");
                    return INetLink.CreateResponse(query, false, "Invalid link state");
                }
            }
            return INetLink.CreateResponse(query, false, "Not connected");
        }
    }
}

public sealed class NetLinkSocketServer : INetLinkServer
{
    public NetLinkSocketServer(int port, string server = "auto") 
    { 
        Port = port; 
        Server = server;
        Endpoint = new IPEndPoint(GetServerAddress(server), Port);
    }
    
    public string Server { get; init; }
    private int Port { get; init; }
    private IPEndPoint? Endpoint { get; init; }

    public System.Security.Cryptography.X509Certificates.X509Certificate2? Certificate { get; init; } = null;
    public bool AllowEncryption { get; init; } = true;
    public bool AllowOutgoingCompression { get; init; } = true;
    public NetLinkSecurityMode SecurityMode { get; init; } = NetLinkSecurityMode.RequireV2;
    public bool WaitForEncryptionHandshake { get; init; } = true;
    public bool UseEphemeralSelfSignedCertificate { get; init; }
    public bool RequireClientCertificate { get; init; }
    public System.Security.Cryptography.X509Certificates.X509Certificate2? TrustedClientCertificate { get; init; }
    public Func<System.Security.Cryptography.X509Certificates.X509Certificate2, bool>? ClientCertificateValidator { get; init; }
    public TimeSpan HandshakeTimeout { get; init; } = TimeSpan.FromSeconds(10);

    public event Action<INetLink>? LinkEstablished;
    public event Action<INetLink>? LinkTerminated;
    public Func<INetLink, NetMessage, CancellationToken, Task>? CommandHandler { get; set; }
    public Func<INetLink, NetMessage, CancellationToken, Task<NetMessage>>? QueryHandler { get; set; }

    private readonly CancellationTokenSource disposeTokenSource = new();
    private readonly object listenerGate = new();
    private readonly object linksGate = new();
    private readonly object certificateGate = new();
    private X509Certificate2? ephemeralCertificate;
    private TcpListener? listener;

    private X509Certificate2? ResolveCertificate() => Utilities.ResolveServerCertificate(
        Certificate,
        UseEphemeralSelfSignedCertificate,
        ref ephemeralCertificate,
        certificateGate,
        Server);

    public void Dispose()
    {
        disposeTokenSource.Cancel();
        TcpListener? activeListener;
        lock (listenerGate)
        {
            activeListener = listener;
            listener = null;
        }
        try
        {
            activeListener?.Stop();
        }
        catch (SocketException)
        {
        }
        catch (ObjectDisposedException)
        {
        }
    }

    private HashSet<INetLink> ActiveLinks { get; set; } = new();
    public IEnumerable<INetLink> GetLinks()
    {
        lock (linksGate)
        {
            return ActiveLinks.ToList();
        }
    }

    public async Task Run(CancellationToken ct)
    {
        using var linkedCts = CancellationTokenSource.CreateLinkedTokenSource(ct, disposeTokenSource.Token);
        CancellationToken token = linkedCts.Token;

        var serverSocket = new TcpListener(Endpoint!);
        lock (listenerGate)
        {
            listener = serverSocket;
        }
        serverSocket.Start();

        try
        {
            while (!token.IsCancellationRequested)
            {
                Trace($"Server Waiting for client connection on socket: {Server} ({Endpoint})...");

                TcpClient? client;
                try
                {
                    client = await serverSocket.AcceptTcpClientAsync(token);
                }
                catch (OperationCanceledException)
                {
                    return;
                }
                catch (ObjectDisposedException)
                {
                    return;
                }
                catch (SocketException e)
                {
                    if (token.IsCancellationRequested)
                    {
                        return;
                    }

                    // A connection can be reset or aborted between completing the TCP
                    // handshake and being accepted by the listener. On Windows this surfaces
                    // as a SocketException from AcceptTcpClientAsync. It only affects that
                    // pending connection and must not terminate the accept loop.
                    Trace($"Server failed to accept client connection: {e.Message}");
                    try
                    {
                        await Task.Delay(10, token);
                    }
                    catch (OperationCanceledException)
                    {
                        return;
                    }
                    continue;
                }

                if (client == null)
                {
                    Trace("Server terminated.");
                    return;
                }

                Trace("Server received client connection.");

                // Create a new pipe for this client link
                Guid link_guid = Guid.NewGuid();

                try
                {
                    NetworkStream clientStream = client.GetStream();

                    // Send new link guid to client on primary pipe
                    await clientStream.WriteAsync(link_guid.ToByteArray(), token);

                    _ = HandleClientAsync(client, clientStream, link_guid, token);
                }
                catch (Exception e) when (e is IOException || e is SocketException || e is ObjectDisposedException || e is OperationCanceledException)
                {
                    Trace($"Server failed to initialize client connection: {e.Message}");
                    client.Dispose();
                    if (token.IsCancellationRequested) return;
                }
            }
        }
        finally
        {
            lock (listenerGate)
            {
                if (ReferenceEquals(listener, serverSocket)) listener = null;
            }
            try
            {
                serverSocket.Stop();
            }
            catch (SocketException)
            {
            }
            catch (ObjectDisposedException)
            {
            }
        }
    }

    private async Task HandleClientAsync(TcpClient client, NetworkStream clientStream, Guid linkGuid, CancellationToken ct)
    {
        NetLinkSocket? link = null;
        bool linkAdded = false;
        bool linkEstablished = false;
        try
        {
            link = new NetLinkSocket(clientStream, linkGuid, ResolveCertificate())
            {
                AllowCompression = this.AllowOutgoingCompression,
                AllowEncryption = this.AllowEncryption,
                SecurityMode = this.SecurityMode,
                WaitForEncryptionHandshake = this.WaitForEncryptionHandshake,
                RequireClientCertificate = this.RequireClientCertificate,
                TrustedClientCertificate = this.TrustedClientCertificate,
                ClientCertificateValidator = this.ClientCertificateValidator,
                HandshakeTimeout = this.HandshakeTimeout
            };
            string remote = client.Client.RemoteEndPoint?.ToString() ?? string.Empty;
            link.SetProperty("remote", remote);
            lock (linksGate)
            {
                ActiveLinks.Add(link);
            }
            linkAdded = true;

            await link.InternalOnLinkEstablished(ct);

            link.CommandHandler = this.CommandHandler;
            link.QueryHandler = this.QueryHandler;
            LinkEstablished?.Invoke(link);
            linkEstablished = true;

            await link.Listen(ct);
        }
        catch (OperationCanceledException)
        {
        }
        catch (Exception e)
        {
            Trace($"Link listener error: {e.Message}");
        }
        finally
        {
            if (linkAdded && link != null)
            {
                lock (linksGate)
                {
                    ActiveLinks.Remove(link);
                }
            }
            if (linkEstablished && link != null)
            {
                LinkTerminated?.Invoke(link);
            }
            link?.Dispose();
            client.Dispose();
        }
    }
}
