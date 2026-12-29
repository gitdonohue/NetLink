// SPDX-License-Identifier: MIT

using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Cryptography.X509Certificates;
using System.Security.Principal;

using static NetLink.Utilities;

//Note: This is windows-only, unless NO_WINDOWS_NAMEDPIPES_ACL is defined.
//      But that would mean you could not connect different users (admin/non-admin).
//      See https://github.com/dotnet/runtime/issues/26400

namespace NetLink;

public sealed class NetLinkNamedPipe : NetLinkSharedBase, INetLink
{
    public string TransportName => "NamedPipe";
    public bool TransportHandlesEncryption => false;

    public Guid Id => LinkGuid;

    public bool IsConnected => StreamIn?.IsConnected ?? false;
    public bool IsEncrypted => IsAuthenticated || AesKey != null || PublicKeyRsa != null;
    public bool IsVerified => PeerVerified;

	IReadOnlyDictionary<string, string> INetLink.Properties => Properties;

	public event EventHandler? OnConnected;
    public event EventHandler? OnDisconnected;

    private string ServerName { get; init; } = ".";
    private string ServerPipeName { get; init; } = "";

    private Guid LinkGuid { get; set; }

    public NetLinkNamedPipe(string server, string pipeName, X509Certificate2? certificate = null)
        : base(certificate)
    {
        ServerName = server;
        ServerPipeName = pipeName;
        ExpectedServerName = server == "." ? null : server;
        IsInitiator = true;
    }

    private PipeStream? StreamIn { get; set; }
    private PipeStream? StreamOut { get; set; }

    internal NetLinkNamedPipe(PipeStream inStream, PipeStream outStream, Guid id, X509Certificate2? certificate)
        : base(certificate)
    {
        StreamIn = inStream;
        StreamOut = outStream;
        LinkGuid = id;
    }

    public void Dispose()
    {
        var streamIn = StreamIn;
        StreamIn = null;
        streamIn?.Dispose();

        var streamOut = StreamOut;
        StreamOut = null;
        streamOut?.Dispose();
        CancelDisconnectedToken();
    }

    public override string ToString() => Id.ToString();

    public async Task ConnectAndProcess(CancellationToken ct)
    {
		ResetAtConnection();
		Trace($"connecting to {ServerPipeName}...");
        try
        {
            var guid_buffer = new byte[16];

            using NamedPipeClientStream primaryPipeClient = new NamedPipeClientStream(ServerName, ServerPipeName, PipeDirection.In, PipeOptions.Asynchronous);
            // Connect to the pipe or wait until the pipe is available.
            Trace($"Client Attempting to connect to primary pipe {ServerPipeName}...");
            while (!ct.IsCancellationRequested)
            {
                try
                {
                    //await primaryPipeClient.ConnectAsync(ct);
                    await primaryPipeClient.ConnectAsync(1000, ct);
                    break;
                }
                catch (TimeoutException)
                {
                    continue;
                }
                catch (OperationCanceledException)
                {
                    return;
                }
            }

            if (ct.IsCancellationRequested)
            {
                Trace("connection attempt cancelled.");
                return;
            }

            Trace("Client Connected to primary pipe.");

            int c = 0;
            while (c < guid_buffer.Length)
            {
                int read = await primaryPipeClient.ReadAsync(guid_buffer.AsMemory(c, guid_buffer.Length - c), ct);
                if (read == 0) throw new EndOfStreamException("The pipe disconnected while sending the link guid");
                c += read;
            }

            primaryPipeClient.Close();

            var linkGuid = new Guid(guid_buffer);
            LinkGuid = linkGuid;
            string linkPipeName = $"{ServerPipeName}:{linkGuid}";

            using NamedPipeClientStream linkPipeClientIn = new NamedPipeClientStream(ServerName, linkPipeName + ":MOSI", PipeDirection.In, PipeOptions.Asynchronous);
            using NamedPipeClientStream linkPipeClientOut = new NamedPipeClientStream(ServerName, linkPipeName + ":MISO", PipeDirection.Out, PipeOptions.Asynchronous);
            try
            {
                Trace($"Client Attempting to connect to link pipe {linkPipeName + ":MOSI"}...");
                await linkPipeClientIn.ConnectAsync(ct);
                Trace($"Client Attempting to connect to link pipe {linkPipeName + ":MISO"}...");
                await linkPipeClientOut.ConnectAsync(ct);
            }
            catch (UnauthorizedAccessException)
            {
                return;
            }
            catch (OperationCanceledException)
            {
                return;
            }
            Trace("Client Connected to link pipe.");
            StreamIn = linkPipeClientIn;
            StreamOut = linkPipeClientOut;
            PrepareClientHandshakeWait();
            _ = Task.Run(() => OnConnected?.Invoke(this, EventArgs.Empty));

            await Listen(ct);

            Trace("disconnected.");
            //IsConnected = false;
            //OnDisconnected?.Invoke(this, EventArgs.Empty);
            _ = Task.Run(() => OnDisconnected?.Invoke(this, EventArgs.Empty));
        }
        catch (TaskCanceledException)
        {
            Trace("connection attempt cancelled.");
            return;
        }
    }

    internal async Task Listen(CancellationToken ct)
    {
        if (StreamIn == null)
        {
            throw new InvalidOperationException("No pipe stream set.");
        }

        try
        {
            while (!ct.IsCancellationRequested)
            {
                PipeStream? inputStream = StreamIn;
                if (inputStream == null || !inputStream.IsConnected) break;

                byte[]? packet;
                try
                {
                    //Trace($"{Role} Waiting for ReceivePacket...");
                    packet = await ReceivePacket(inputStream, ct);
                }
                catch (OperationCanceledException)
                {
                    break;
                }
                catch (EndOfStreamException)
                {
                    break;
                }
                catch (IOException)
                {
                    break;
                }
                catch (ObjectDisposedException)
                {
                    break;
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
                        break;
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

    readonly SemaphoreSlim writeLock = new(1);

    private async Task<bool> WritePacket(Stream outputStream, ArraySegment<byte> data, CancellationToken ct)
    {
        //Trace($"{Role} Packet sending ({data.Count})...");
        using (await SemaphoreLock.AcquireLockAsync(writeLock, ct))
        {
            try
            {
                await outputStream.WriteAsync(BitConverter.GetBytes(data.Count), ct);
                await outputStream.WriteAsync(data, ct);
                return true;
            }
            catch (Exception e) when (e is IOException || e is ObjectDisposedException)
            {
                Trace($"{Role} Stream write failed.");
                return false;
            }
        }
    }

    private async Task<byte[]> ReceivePacket(PipeStream inputStream, CancellationToken ct)
    {
        MemoryStream ms = new();

        //Trace($"{Role} Packet waiting for read...");
        byte[] buffer = new byte[4];

        int headerOffset = 0;
        while (headerOffset < 4)
        {
            int readLength = await inputStream.ReadAsync(buffer.AsMemory(headerOffset, 4 - headerOffset), ct);
            if (readLength == 0)
            {
                throw new EndOfStreamException("Peer disconnected");
            }
            headerOffset += readLength;
        }

        int len = BitConverter.ToInt32(buffer, 0);
        if (len <= 0 || len > MaxWireMessageSize) throw new IOException($"Invalid packet length: {len}");
        //Trace($"{Role} Packet receiving ({len})...");
        buffer = new byte[len];
        int offset = 0;
        while (offset < len)
        {
            int readLen = await inputStream.ReadAsync(buffer.AsMemory(offset, len - offset), ct);
            if (readLen == 0)
            {
                throw new EndOfStreamException("Peer disconnected");
            }
            ms.Write(buffer, offset, readLen);
            offset += readLen;
        }

        //Trace($"{Role} Packet received ({len})");
        return ms.ToArray();
    }

    //private SemaphoreSlim sendSemaphore = new SemaphoreSlim(1); // Websockets can only have one SendAsync in flight at any given time.

    internal async Task<bool> SendInternal(ArraySegment<byte> data, CancellationToken ct)
    {
        if (StreamOut != null)
        {
            return await WritePacket(StreamOut, data, ct);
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
        if (IsConnected)
        {
            if (!await WaitForSendReadyAsync(ct))
            {
                return INetLink.CreateResponse(query, false,
                    ct.IsCancellationRequested ? "Cancelled" :
                    DisconnectedToken.IsCancellationRequested ? "Disconnected" : "Authentication required");
            }
            CancellationToken disconnectToken = DisconnectedToken;
            using CancellationTokenSource linkedCts = CancellationTokenSource.CreateLinkedTokenSource(disconnectToken, ct);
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

public sealed class NetLinkNamedPipeServer : INetLinkServer
{
    public NetLinkNamedPipeServer(string pipeName = @"NetLink\NetLink_NP") { PipeName = pipeName; }
    private string PipeName { get; init; }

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
    private readonly object linksGate = new();
    private readonly object certificateGate = new();
    private X509Certificate2? ephemeralCertificate;

    private X509Certificate2? ResolveCertificate() => Utilities.ResolveServerCertificate(
        Certificate,
        UseEphemeralSelfSignedCertificate,
        ref ephemeralCertificate,
        certificateGate,
        serverName: null);

    public void Dispose()
    {
        disposeTokenSource.Cancel();
    }

    private HashSet<INetLink> ActiveLinks { get; set; } = new();
    public IEnumerable<INetLink> GetLinks()
    {
        lock (linksGate)
        {
            return ActiveLinks.ToList();
        }
    }

    private NamedPipeServerStream CreatePipeServerStream(string pipeName, PipeDirection direction, 
        int maxNumberOfServerInstances = NamedPipeServerStream.MaxAllowedServerInstances, 
        PipeTransmissionMode transmissionMode = PipeTransmissionMode.Byte, 
        PipeOptions options = PipeOptions.None)
    {
#if NO_WINDOWS_NAMEDPIPES_ACL
        return new NamedPipeServerStream(pipeName, direction, maxNumberOfServerInstances, transmissionMode, options);
#else
#pragma warning disable CA1416 // Validate platform compatibility
        //
        // Windows-only. This is required if a non-admin process should be allowed to connect to an admin pipe.
        //
        // See https://github.com/dotnet/runtime/issues/26400
        PipeSecurity pipeSecurity = new PipeSecurity();
        pipeSecurity.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.WorldSid, null), PipeAccessRights.ReadWrite, AccessControlType.Allow));
        return NamedPipeServerStreamAcl.Create(pipeName, direction, maxNumberOfServerInstances, transmissionMode, options, 0, 0, pipeSecurity);
#pragma warning restore CA1416 // Validate platform compatibility
#endif
    }

    public async Task Run(CancellationToken ct)
    {
        using var linkedCts = CancellationTokenSource.CreateLinkedTokenSource(ct, disposeTokenSource.Token);
        CancellationToken token = linkedCts.Token;
        while (!token.IsCancellationRequested)
        {
            using var pipeServer = CreatePipeServerStream(PipeName, PipeDirection.Out, NamedPipeServerStream.MaxAllowedServerInstances, PipeTransmissionMode.Byte, PipeOptions.Asynchronous);
            Trace($"Server Waiting for client connection on named pipe: {PipeName}...");
            try
            {
                await pipeServer.WaitForConnectionAsync(token);
            }
            catch (OperationCanceledException)
            {
                return;
            }
            catch (ObjectDisposedException)
            {
                return;
            }
            Trace("Server received client connection.");

            // Create a new pipe for this client link
            Guid link_guid = Guid.NewGuid();
            string linkPipeName = $"{PipeName}:{link_guid}";

            NamedPipeServerStream linkPipeOutgoing = CreatePipeServerStream(linkPipeName + ":MOSI", PipeDirection.Out, options: PipeOptions.Asynchronous);
            NamedPipeServerStream linkPipeIncomming = CreatePipeServerStream(linkPipeName + ":MISO", PipeDirection.In, options: PipeOptions.Asynchronous);

            try
            {
                // Send new link guid to client on primary pipe
                await pipeServer.WriteAsync(link_guid.ToByteArray(), token);
            }
            catch (Exception e) when (e is IOException || e is ObjectDisposedException || e is OperationCanceledException)
            {
                Trace($"Server could not initialize client connection: {e.Message}");
                linkPipeOutgoing.Dispose();
                linkPipeIncomming.Dispose();
                if (token.IsCancellationRequested) return;
                continue;
            }

            _ = HandleClientAsync(linkPipeOutgoing, linkPipeIncomming, link_guid, linkPipeName, token);
        }
    }

    private async Task HandleClientAsync(
        NamedPipeServerStream linkPipeOutgoing,
        NamedPipeServerStream linkPipeIncomming,
        Guid linkGuid,
        string linkPipeName,
        CancellationToken ct)
    {
        NetLinkNamedPipe? link = null;
        bool linkAdded = false;
        bool linkEstablished = false;
        try
        {
            // Wait for client to connect on new pipe
            Trace($"Server Waiting for client connection to link named pipe: {linkPipeName}...");
            try
            {
                await linkPipeOutgoing.WaitForConnectionAsync(ct);
                await linkPipeIncomming.WaitForConnectionAsync(ct);
            }
            catch (IOException)
            {
                return;
            }
            catch (OperationCanceledException)
            {
                return;
            }
            catch (ObjectDisposedException)
            {
                return;
            }
            Trace("Server received client connection to link pipe.");

            link = new NetLinkNamedPipe(linkPipeIncomming, linkPipeOutgoing, linkGuid, ResolveCertificate())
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
            Trace($"Named pipe link error: {e.Message}");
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
            linkPipeOutgoing.Dispose();
            linkPipeIncomming.Dispose();
        }
    }
}
