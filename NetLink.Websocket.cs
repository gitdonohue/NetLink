// SPDX-License-Identifier: MIT

using System.Net;
using System.Net.WebSockets;
using System.Security.Cryptography.X509Certificates;
using static NetLink.Utilities;

namespace NetLink;

public sealed class NetLinkWebsocket : NetLinkSharedBase, INetLink
{
    public string TransportName => "WebSocket";
    public bool TransportHandlesEncryption => false;

    public Guid Id => LinkGuid;

    public bool IsConnected => websocket?.State == WebSocketState.Open;
    public bool IsEncrypted => IsAuthenticated || AesKey != null || PublicKeyRsa != null;
    public bool IsVerified => PeerVerified;

    public event EventHandler? OnConnected;
    public event EventHandler? OnDisconnected;

    private string ServerName { get; init; } = string.Empty;
    private int ServerPort { get; init; }

    private WebSocket? websocket;

    private Guid LinkGuid { get; set; }

    public enum EncodingType { Binary, Text };
    internal EncodingType Encoding { get; init; } = EncodingType.Binary;

	IReadOnlyDictionary<string, string> INetLink.Properties => Properties;

	internal NetLinkWebsocket(WebSocket ws, Guid id, EncodingType encoding, X509Certificate2? certificate)
        : base(certificate)
    {
        websocket = ws;
        LinkGuid = id;
        Encoding = encoding;
        //OnConnected?.Invoke(this, EventArgs.Empty);
        _ = Task.Run(() => OnConnected?.Invoke(this, EventArgs.Empty));
    }

    public NetLinkWebsocket(string server, int port, EncodingType encoding, X509Certificate2? certificate = null)
        : base(certificate)
    {
        ServerName = server;
        ServerPort = port;
        Encoding = encoding;
        ExpectedServerName = server;
    }

    public override string ToString() => Id.ToString();

    public async Task ConnectAndProcess(CancellationToken ct)
    {
        ResetAtConnection();
        if (SecurityMode == NetLinkSecurityMode.RequireV2 && Encoding == EncodingType.Text)
        {
            Trace("RequireV2 is not supported on text-mode WebSockets.");
            Dispose();
            return;
        }

        ClientWebSocket clientWebSocket = new();
        websocket = clientWebSocket;

        // Force text encoding.
        if (Encoding == EncodingType.Text)
        {
            clientWebSocket.Options.SetRequestHeader("User-Agent", "Json");
        }

        string servername = (ServerName == "localhost") ? ServerName : GetServerAddress(ServerName).ToString();
        Uri uri = new($"ws://{servername}:{ServerPort}/");

        Trace($"connecting to {uri}...");
        try
        {
            while (!ct.IsCancellationRequested)
            {
                CancellationTokenSource tcts = new();
                tcts.CancelAfter(2000);
                using CancellationTokenSource linkedCts = CancellationTokenSource.CreateLinkedTokenSource(tcts.Token, ct);
                try
                {
                    await clientWebSocket.ConnectAsync(uri, linkedCts.Token);
                    break;
                }
                catch (WebSocketException e)
                {
                    throw new Exception($"Error connecting to websocket: {e.Message}");
                }
                catch (OperationCanceledException)
                {
                    if (ct.IsCancellationRequested) throw;
                    clientWebSocket.Abort();
                    clientWebSocket = new();
                    websocket = clientWebSocket;
                }
            }

            if (ct.IsCancellationRequested)
            {
                Dispose();
                Trace("connection attempt cancelled.");
                return;
            }

            // The first complete message received from the server is the link guid.
            var receiveBuffer = new byte[512];
            using var guidStream = new MemoryStream();
            WebSocketReceiveResult result;
            do
            {
                result = await clientWebSocket.ReceiveAsync(receiveBuffer, ct);
                if (guidStream.Length + result.Count > receiveBuffer.Length)
                {
                    throw new InvalidDataException("The server sent an oversized link guid");
                }
                guidStream.Write(receiveBuffer, 0, result.Count);
            } while (!result.EndOfMessage);

            int guidLength = (int)guidStream.Length;
            if (result.MessageType == WebSocketMessageType.Binary && guidLength == 16)
            {
                LinkGuid = new Guid(new ArraySegment<byte>(guidStream.GetBuffer(), 0, 16));
            }
            else if (result.MessageType == WebSocketMessageType.Text && guidLength > 0)
            {
                LinkGuid = new Guid(System.Text.Encoding.UTF8.GetString(guidStream.GetBuffer(), 0, guidLength));
            }
            else
            {
                Trace("connection attempt failed, invalid data received from server.");
                Dispose();
                return;
            }
        }
        catch (OperationCanceledException)
        {
            Dispose();
            Trace("connection attempt cancelled.");
            return;
        }
        catch
        {
            Dispose();
            throw;
        }
        
        Trace("connected.");
        PrepareClientHandshakeWait();
        _ = Task.Run(() => OnConnected?.Invoke(this, EventArgs.Empty));

        await Listen(ct);

        Trace("disconnected.");
        //OnDisconnected?.Invoke(this, EventArgs.Empty);
        _ = Task.Run(() => OnDisconnected?.Invoke(this, EventArgs.Empty));
    }

    internal async Task Listen(CancellationToken ct)
    {
        var receiveBuffer = new byte[4096];
        try
        {
            while (!ct.IsCancellationRequested)
            {
                if (!IsConnected)
                {
                    Trace("Socket not connected.");
                    break;
                }

                if (websocket == null) throw new InvalidOperationException();

                using var messageStream = new MemoryStream();
                WebSocketMessageType messageType = WebSocketMessageType.Binary;
                try
                {
                    while (true)
                    {
                        WebSocketReceiveResult result = await websocket.ReceiveAsync(receiveBuffer, ct);
                        if (result.MessageType == WebSocketMessageType.Close)
                        {
                            Trace("Close message received.");
                            if (websocket.State == WebSocketState.CloseReceived)
                            {
                                await websocket.CloseAsync(WebSocketCloseStatus.NormalClosure, null, ct);
                            }
                            return;
                        }

                        messageType = result.MessageType;
                        if (result.Count > 0)
                        {
                            if (messageStream.Length + result.Count > MaxWireMessageSize)
                            {
                                Trace($"WebSocket message exceeded the {MaxWireMessageSize} byte limit.");
                                return;
                            }
                            messageStream.Write(receiveBuffer, 0, result.Count);
                        }
                        if (result.EndOfMessage)
                        {
                            break;
                        }
                    }
                }
                catch (WebSocketException e)
                {
                    Trace($"Listening stopped: {e.Message}");
                    return;
                }
                catch (Exception e) when (e is OperationCanceledException || e is TaskCanceledException)
                {
                    Trace("Listening cancelled.");
                    return;
                }

                if (messageStream.Length == 0)
                {
                    Trace("Empty websocket message received.");
                    continue;
                }

                NetMessage message;
                try
                {
                    var messageData = new ArraySegment<byte>(messageStream.GetBuffer(), 0, (int)messageStream.Length);
                    message = DeSerialize(messageData, messageType);
                }
                catch (Exception e)
                {
                    Trace($"Invalid websocket message received: {e.Message}");
                    return;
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
        }
        finally
        {
            CancelDisconnectedToken();
        }
    }

    public void Dispose()
    {
        CancelDisconnectedToken();
        websocket?.Dispose();
        websocket = null;
    }

    private readonly SemaphoreSlim sendSemaphore = new(1); // Websockets can only have one SendAsync in flight at any given time.

    internal async Task<bool> SendInternal(ArraySegment<byte> data, CancellationToken ct)
    {
        if (websocket != null)
        {
            using (await SemaphoreLock.AcquireLockAsync(sendSemaphore, ct))
            {
                try
                {
                    if (websocket == null || websocket.State != WebSocketState.Open)
                    {
                        return false;
                    }
                    WebSocketMessageType messageType = (Encoding == EncodingType.Binary) ? WebSocketMessageType.Binary : WebSocketMessageType.Text;
                    await websocket.SendAsync(data, messageType, messageFlags: WebSocketMessageFlags.EndOfMessage, ct);
                    return true;
                }
                catch (WebSocketException e)
                {
                    Trace($"{Role} Websocket send failed: {e.Message}");
                    return false;
                }
                catch (ObjectDisposedException)
                {
                    return false;
                }
            }
        }
        return false;
    }

    internal async Task<bool> SendInternal(Guid guid, CancellationToken ct)
    {
        if (Encoding == EncodingType.Text)
        {
            return await SendInternal(System.Text.Encoding.UTF8.GetBytes(guid.ToString()), ct);
        }
        else
        {
            return await SendInternal(guid.ToByteArray(), ct);
        }
    }

    private byte[] SerializeMessage(NetMessage message)
    {
        switch (Encoding)
        {
            case EncodingType.Text: return message.SerializeText(this);
            default: return message.InternalSerializeBinary(this);
        }
    }

    private NetMessage DeSerialize(ArraySegment<byte> data, WebSocketMessageType type)
    {
        try
        {
            return (type == WebSocketMessageType.Text) ?
                NetMessage.DeSerializeText(data, this)
                : NetMessage.InternalDeSerializeBinary(data, this);
        }
        catch (Exception ex)
        {
            throw new InvalidOperationException($"Data not deserializable to NetMessage: {ex.Message}");
        }
    }

    protected override async Task<bool> SendMessageImpl(NetMessage command, CancellationToken ct)
    {
        if (IsConnected)
        {
            return await SendInternal(SerializeMessage(command), ct);
        }
        return false;
    }

    public async Task<bool> SendCommand(NetMessage command, CancellationToken ct) => await SendMessage(command, ct);

    public async Task<NetMessage> SendQuery(NetMessage query, CancellationToken ct)
    {
        Trace($"{Role} Sending query: {query}");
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

public sealed class NetLinkWebsocketServer : INetLinkServer
{
    public NetLinkWebsocketServer(int port, string server = "auto") 
    { 
        Port = port;
        ServerName = server;
    }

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

    public string ServerName { get; init; }
    private int Port { get; init; }

    private readonly CancellationTokenSource disposeTokenSource = new();
    private readonly object listenerGate = new();
    private readonly object linksGate = new();
    private readonly object certificateGate = new();
    private X509Certificate2? ephemeralCertificate;
    private HttpListener? httpListener;

    private X509Certificate2? ResolveCertificate() => Utilities.ResolveServerCertificate(
        Certificate,
        UseEphemeralSelfSignedCertificate,
        ref ephemeralCertificate,
        certificateGate,
        ServerName);
    private HashSet<INetLink> ActiveLinks { get; set; } = new();
    public IEnumerable<INetLink> GetLinks()
    {
        lock (linksGate)
        {
            return ActiveLinks.ToList();
        }
    }

    private bool Verbose => INetLink.Verbose;

    public void Dispose()
    {
        disposeTokenSource.Cancel();
        HttpListener? listener;
        lock (listenerGate)
        {
            listener = httpListener;
            httpListener = null;
        }
        try
        {
            listener?.Close();
        }
        catch (ObjectDisposedException)
        {
        }
    }

    public async Task Run(CancellationToken ct)
    {
        using var linkedCts = CancellationTokenSource.CreateLinkedTokenSource(ct, disposeTokenSource.Token);
        CancellationToken token = linkedCts.Token;

        //Trace($"Websocket server starting on {Address}...");
        var listener = new HttpListener();
        lock (listenerGate)
        {
            httpListener = listener;
        }

        string serverName = ServerName;
        if (serverName == "auto")
        {
            serverName = GetServerAddress(ServerName).ToString();
        }

        string address = $"{serverName}:{Port}";
        listener.Prefixes.Add($"http://{address}/");
        try
        {
            listener.Start();
        }
        catch (HttpListenerException e)
        {
            Trace($"Could not start websocket server on {address}: {e.Message}");
            lock (listenerGate)
            {
                if (ReferenceEquals(httpListener, listener)) httpListener = null;
            }
            try { listener.Close(); } catch (ObjectDisposedException) { }
            return;
        }

        try
        {
            while (!token.IsCancellationRequested)
            {
                // Wait for connection
                Trace($"Server waiting for client connection on websocket: {ServerName} ({address})...");
                HttpListenerContext? context = await listener.GetContextAsync().WithCancellationToken(token);
                if (context is null) return;

                _ = HandleClientAsync(context, token);
            }
        }
        finally
        {
            lock (listenerGate)
            {
                if (ReferenceEquals(httpListener, listener)) httpListener = null;
            }
            try { listener.Close(); } catch (ObjectDisposedException) { }
        }
    }

    private async Task HandleClientAsync(HttpListenerContext context, CancellationToken ct)
    {
        NetLinkWebsocket? link = null;
        bool linkAdded = false;
        bool linkEstablished = false;
        try
        {
            Trace($"Client connected from : {context.Request.UserHostName} ({context.Request.RemoteEndPoint})");

            if (!context.Request.IsWebSocketRequest)
            {
                Trace($"Error: not a websocket request.");
                context.Response.Abort();
                return;
            }

            string? selectedSubProtocol = null;
            string? requestedSubProtocols = context.Request.Headers["Sec-WebSocket-Protocol"];
            if (!string.IsNullOrWhiteSpace(requestedSubProtocols))
            {
                foreach (string protocol in requestedSubProtocols.Split(','))
                {
                    if (protocol.Trim().Equals("netlink-v2", StringComparison.OrdinalIgnoreCase))
                    {
                        selectedSubProtocol = "netlink-v2";
                        break;
                    }
                }
            }

            HttpListenerWebSocketContext? webSocketContext =
                await context.AcceptWebSocketAsync(subProtocol: selectedSubProtocol).WithCancellationToken(ct);

            if (webSocketContext is null) throw new InvalidOperationException("webSocketContext error");

            byte[] socketKey = Convert.FromBase64String(webSocketContext.SecWebSocketKey);
            Guid socketGuid = new Guid(socketKey);

            NetLinkWebsocket.EncodingType encoding = NetLinkWebsocket.EncodingType.Binary;

            bool useTextEncoding = selectedSubProtocol == null &&
                                   webSocketContext.Headers.AllKeys.Contains("User-Agent");
            if (useTextEncoding)
            {
                encoding = NetLinkWebsocket.EncodingType.Text;
            }

            WebSocket webSocket = webSocketContext.WebSocket;
            link = new NetLinkWebsocket(webSocket, socketGuid, encoding, ResolveCertificate())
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
            lock (linksGate)
            {
                ActiveLinks.Add(link);
            }
            linkAdded = true;

            // Send the link guid to the connecting client
            await link.SendInternal(socketGuid, ct);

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
            Trace($"Websocket link error: {e.Message}");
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
        }
    }
}
