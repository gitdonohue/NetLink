// SPDX-License-Identifier: MIT

using System.Collections.Concurrent;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.RegularExpressions;

namespace NetLink;

// Internal implementation for NetMessage
public sealed partial class NetMessage
{
    public override string ToString()
    {
        string jsonText = System.Text.Json.JsonSerializer.Serialize(this);

        // Replace passwords in logs
        var r = @"""password""\s{0,}\:\s{0,}""(?<password>[^""]+)""";
        jsonText = Regex.Replace(jsonText, r, "\"??????\"");

        if (jsonText.Length > MaxToStringLen) jsonText = jsonText.Substring(0, MaxToStringLen) + "...";

        return jsonText;
    }

    internal NetMessage(INetLink link) { Link = link; }
    internal NetMessage(INetLink link, string key, string val) { Link = link; Headers.Add(key, val); }

    [Flags] internal enum MessageFlags { None=0, Compressed=1, Signed=2, EncryptedRsa=4, EncryptedAes=8 }

    internal byte[] SerializeText(INetLink link)
    {
        // The browser/python example clients expect "Headers" to be a JSON-encoded string,
        // while the query metadata are regular JSON properties.
        var dict = new Dictionary<string, object?>();
        dict.Add("Headers", System.Text.Json.JsonSerializer.Serialize(this.Headers));
        if (Data.Length > 0) dict.TryAdd("Data", Convert.ToBase64String(Data));
        if (QueryId != Guid.Empty)
        {
            dict.TryAdd("QueryId", QueryId.ToString());
            dict.TryAdd("IsQueryResponse", IsQueryResponse);
        }
        if (!IsValid) dict.TryAdd("IsValid", false);
        return System.Text.Encoding.UTF8.GetBytes(System.Text.Json.JsonSerializer.Serialize(dict));
    }

    internal static NetMessage DeSerializeText(ArraySegment<byte> data, INetLink link)
    {
        var msg = new NetMessage(link);

        string txt = System.Text.Encoding.UTF8.GetString(data) ?? string.Empty;

        System.Text.Json.JsonDocument document;
        try
        {
            document = System.Text.Json.JsonDocument.Parse(txt);
        }
        catch (System.Text.Json.JsonException e)
        {
            throw new InvalidDataException($"Json data malformed: {txt}", e);
        }

        using (document)
        {
            var root = document.RootElement;
            if (root.ValueKind != System.Text.Json.JsonValueKind.Object)
            {
                throw new InvalidDataException($"Json data malformed: {txt}");
            }

            // "Headers" may be a JSON-encoded string (NetLink C# server/browser format)
            // or an inline object (messages sent by the browser/python clients).
            if (root.TryGetProperty("Headers", out var headersElement))
            {
                if (headersElement.ValueKind == System.Text.Json.JsonValueKind.String)
                {
                    string? headersJson = headersElement.GetString();
                    if (!string.IsNullOrEmpty(headersJson))
                    {
                        var headers = System.Text.Json.JsonSerializer.Deserialize<Dictionary<string, string>>(headersJson);
                        if (headers != null) msg.Headers = headers;
                    }
                }
                else if (headersElement.ValueKind == System.Text.Json.JsonValueKind.Object)
                {
                    var headers = System.Text.Json.JsonSerializer.Deserialize<Dictionary<string, string>>(headersElement.GetRawText());
                    if (headers != null) msg.Headers = headers;
                }
                else if (headersElement.ValueKind != System.Text.Json.JsonValueKind.Null)
                {
                    throw new InvalidDataException($"Json data malformed (Headers): {txt}");
                }
            }

            if (root.TryGetProperty("Data", out var dataElement))
            {
                if (dataElement.ValueKind == System.Text.Json.JsonValueKind.String)
                {
                    string? base64 = dataElement.GetString();
                    if (!string.IsNullOrEmpty(base64)) msg.Data = Convert.FromBase64String(base64);
                }
                else if (dataElement.ValueKind != System.Text.Json.JsonValueKind.Null)
                {
                    throw new InvalidDataException($"Json data malformed (Data): {txt}");
                }
            }

            if (root.TryGetProperty("QueryId", out var queryIdElement) &&
                queryIdElement.ValueKind == System.Text.Json.JsonValueKind.String)
            {
                string? queryId = queryIdElement.GetString();
                if (!string.IsNullOrEmpty(queryId)) msg.QueryId = Guid.Parse(queryId);
            }

            if (root.TryGetProperty("IsQueryResponse", out var isResponseElement))
            {
                if (isResponseElement.ValueKind == System.Text.Json.JsonValueKind.True) msg.IsQueryResponse = true;
                else if (isResponseElement.ValueKind == System.Text.Json.JsonValueKind.False) msg.IsQueryResponse = false;
                else if (isResponseElement.ValueKind == System.Text.Json.JsonValueKind.String &&
                         bool.TryParse(isResponseElement.GetString(), out bool parsed)) msg.IsQueryResponse = parsed;
            }

            if (root.TryGetProperty("IsValid", out var isValidElement))
            {
                if (isValidElement.ValueKind == System.Text.Json.JsonValueKind.True) msg.IsValid = true;
                else if (isValidElement.ValueKind == System.Text.Json.JsonValueKind.False) msg.IsValid = false;
                else if (isValidElement.ValueKind == System.Text.Json.JsonValueKind.String &&
                         bool.TryParse(isValidElement.GetString(), out bool parsed)) msg.IsValid = parsed;
            }
        }

        return msg;
    }

    private byte[] SerializeBinaryBase()
    {
        MemoryStream memoryStream = new();
        BinaryWriter binaryWriter = new(memoryStream);

        binaryWriter.Write7BitEncodedInt(Headers.Count);
        foreach (var kv in Headers)
        {
            binaryWriter.WriteUtf8String(kv.Key);
            binaryWriter.WriteUtf8String(kv.Value);
        }

        binaryWriter.Write7BitEncodedInt(Data.Length); 
        if (Data.Length > 0) binaryWriter.Write(Data);
        binaryWriter.Write(QueryId.ToByteArray());
        binaryWriter.Write(IsQueryResponse);
        binaryWriter.Write(IsValid);

        return memoryStream.ToArray();
    }

    private static NetMessage DeSerializeBinaryBase(ArraySegment<byte> data, INetLink link, int maxMessageSize)
    {
        NetMessage netMessage = new NetMessage(link);

        MemoryStream memorystream = new MemoryStream(data.Array!, data.Offset, data.Count);
        BinaryReader binaryReader = new(memorystream);

        int headersCount = binaryReader.Read7BitEncodedInt();
        if (headersCount < 0) throw new InvalidDataException($"Invalid header count: {headersCount}.");
        while (headersCount-->0)
        {
            string key = binaryReader.ReadUtf8String(maxMessageSize);
            string val = binaryReader.ReadUtf8String(maxMessageSize);
            netMessage.Headers.Add(key, val);
        }
        int dataLen = binaryReader.Read7BitEncodedInt();
        netMessage.Data = binaryReader.ReadBytesExactly(dataLen, maxMessageSize);
        netMessage.QueryId = new Guid(binaryReader.ReadBytesExactly(16, 16));
        netMessage.IsQueryResponse = binaryReader.ReadBoolean();
        netMessage.IsValid = binaryReader.ReadBoolean();

        return netMessage;
    }

    public byte[] InternalSerializeBinary(INetLink link)
    {
        NetLinkSharedBase linkb = (link as NetLinkSharedBase)!;
        RSA ? signingKey = null;
        RSA? encryptionKey = linkb.PublicKeyRsa;
        byte[]? aesKey = linkb.AesKey;

        byte[] baseMessageData = SerializeBinaryBase();

        MessageFlags flags = MessageFlags.None;
        if (linkb.AllowCompression) flags |= MessageFlags.Compressed; // TODO: Maybe skip compression below a certain size of message?
        if (signingKey != null) flags |= MessageFlags.Signed;
        
        if (aesKey != null) flags |= MessageFlags.EncryptedAes;
        else if (encryptionKey != null) flags |= MessageFlags.EncryptedRsa;

        // Don't compress below a minimal size
        if (baseMessageData.Length < 128)
        {
            flags &= ~MessageFlags.Compressed;
        }

        // Compression
        byte[] preCompressedData = baseMessageData;
        byte[] postCompressedData = preCompressedData;
        if (flags.HasFlag(MessageFlags.Compressed))
        {
            MemoryStream compressionStream = new MemoryStream();
            using (DeflateStream dstream = new DeflateStream(compressionStream, CompressionLevel.Fastest))
            {
                dstream.Write(preCompressedData, 0, preCompressedData.Length);
            }
            postCompressedData = compressionStream.ToArray();
        }

        // Sign
        byte[] preSignedData = postCompressedData;
        byte[] postSignedData = preSignedData;
        if (flags.HasFlag(MessageFlags.Signed))
        {
            byte[] signature = signingKey!.SignData(preSignedData, HashAlgorithmName.SHA1, RSASignaturePadding.Pkcs1);
            postSignedData = Combine(signature, preSignedData);
        }

        // Encrypt
        byte[] preEncryptedData = postSignedData;
        byte[] postEncryptedData = preEncryptedData;
        if (flags.HasFlag(MessageFlags.EncryptedAes) && aesKey != null)
        {
            byte[] iv = RandomNumberGenerator.GetBytes(16);
            postEncryptedData = Utilities.EncryptData(preEncryptedData, aesKey, iv);
        }
        else if (flags.HasFlag(MessageFlags.EncryptedRsa) && encryptionKey!=null)
        {
            postEncryptedData = Utilities.EncryptData(preEncryptedData, encryptionKey);
        }

        byte[] finalData = postEncryptedData;

        // Prepend with flags byte
        byte[] finalBuffer = new byte[finalData.Length+1];
        finalBuffer[0] = (byte)flags;
        finalData.CopyTo(finalBuffer, 1);
        return finalBuffer;
    }

    public static NetMessage InternalDeSerializeBinary(ArraySegment<byte> data, INetLink link)
    {
        if (data.Count < 1) throw new ArgumentException("NetMessage data too short.");

        NetLinkSharedBase linkb = (link as NetLinkSharedBase)!;
        if (data.Count > linkb.MaxIncomingMessageSize)
        {
            throw new InvalidDataException($"NetMessage data exceeded the {linkb.MaxIncomingMessageSize} byte limit.");
        }

        MessageFlags flags = (MessageFlags)data.ElementAt(0);

        ArraySegment<byte> rawData = new ArraySegment<byte>(data.Array!, data.Offset + 1, data.Count - 1);

        try
        {
            // Decryption
            ArraySegment<byte> encryptedData = rawData;
            ArraySegment<byte> decryptedData = encryptedData;
            if (flags.HasFlag(MessageFlags.EncryptedAes))
            {
                byte[]? aesKey = linkb.AesKey;

                // Give some time for AES key to arrive
                int maxDelay = 1000; // Roughly 10 seconds
                while (aesKey == null && maxDelay-- > 0)
                {
                    Thread.Sleep(10);
                    aesKey = linkb.AesKey;
                }

                if (aesKey == null) 
                { 
                    throw new ArgumentException("Message encrypted but no AES key provided."); 
                }
                decryptedData = Utilities.DecryptData(encryptedData, aesKey, linkb.MaxIncomingMessageSize);
            }    
            else if (flags.HasFlag(MessageFlags.EncryptedRsa))
            {
                RSA? decryptionKey = linkb.PrivateKeyRsa;
                if (decryptionKey == null) 
                { 
                    throw new ArgumentException("Message encrypted but no RSA key provided."); 
                }
                decryptedData = Utilities.DecryptData(encryptedData, decryptionKey, linkb.MaxIncomingMessageSize);
            }

            // Signing validation
            ArraySegment<byte> signedData = decryptedData;
            ArraySegment<byte> unsignedData = signedData;
            bool verified = false;
            if (flags.HasFlag(MessageFlags.Signed))
            {
                RSA? verificationKey = null;
                if (verificationKey == null) { throw new ArgumentException("Message signed but no key provided."); }

                int signatureLength = verificationKey.KeySize >> 3;
                if ((signatureLength << 3) != verificationKey.KeySize) { throw new ArgumentException("Signing key length must be a power of two."); }
                if (signedData.Count <= signatureLength) throw new InvalidDataException("Signed data malformed");
                var signature = new ArraySegment<byte>(signedData.Array!, 0, signatureLength);
                unsignedData = new ArraySegment<byte>(signedData.Array!, signatureLength, signedData.Count - signatureLength);
            
                verified = verificationKey!.VerifyData(unsignedData, signature, HashAlgorithmName.SHA1, RSASignaturePadding.Pkcs1);
                if (!verified)
                {
                    throw new ArgumentException("Data signature does not match the provided signature.");
                }
            }

            // Decompression
            ArraySegment<byte> compressedData = unsignedData;
            ArraySegment<byte> decompressedData = compressedData;
            if (flags.HasFlag(MessageFlags.Compressed))
            {
                MemoryStream input = new MemoryStream(compressedData.Array!, compressedData.Offset, compressedData.Count);
                MemoryStream decompressionStream = new MemoryStream();
                using (DeflateStream dstream = new DeflateStream(input, CompressionMode.Decompress))
                {
                    Utilities.CopyToBounded(dstream, decompressionStream, linkb.MaxIncomingMessageSize);
                }
                decompressedData = decompressionStream.ToArray();
            }

            ArraySegment<byte> baseMessageData = decompressedData;

            try
            {
                var msg = DeSerializeBinaryBase(baseMessageData, link, linkb.MaxIncomingMessageSize);

                msg.IsEncrypted = flags.HasFlag(MessageFlags.EncryptedRsa) || flags.HasFlag(MessageFlags.EncryptedAes) || link.TransportHandlesEncryption;
                msg.IsCompressed = flags.HasFlag(MessageFlags.Compressed);
                msg.IsVerified = verified;
                return msg;
            }
            catch (Exception e)
            {
                 throw new InvalidDataException($"Error deserializing net message(1): {e.Message}");
            }
        }
        catch (Exception e)
        {
            throw new InvalidDataException($"Error deserializing net message(2): {e.Message}");
        }
    }

    private static byte[] Combine(byte[] first, byte[] second)
    {
        byte[] bytes = new byte[first.Length + second.Length];
        Buffer.BlockCopy(first, 0, bytes, 0, first.Length);
        Buffer.BlockCopy(second, 0, bytes, first.Length, second.Length);
        return bytes;
    }
}

public abstract class NetLinkSharedBase
{
    public NetLinkSharedBase(X509Certificate2? cert)
    {
        Certificate = cert;
    }

    protected Dictionary<string, string> Properties = new();
    public void SetProperty(string key, string val) { Properties[key] = val; }

		public Func<INetLink, NetMessage, CancellationToken, Task>? CommandHandler { private get; set; }
    public Func<INetLink, NetMessage, CancellationToken, Task<NetMessage>>? QueryHandler { private get; set; }

    protected ConcurrentDictionary<Guid, SemaphoreSlim> PendingRequests = new();
    protected ConcurrentDictionary<Guid, NetMessage> PendingResponses = new();

    public X509Certificate2? Certificate { get; init; }
    internal bool AllowEncryption { get; init; } = true;
    internal bool AllowCompression { get; init; } = true;
    internal int MaxIncomingMessageSize { get; set; } = NetMessage.MaxMessageSize;

    internal bool IsInitiator { get; set; }
    internal bool IsClient { get; set; } = true;
    internal string Role => IsClient ? "Client" : "Server";

    private Guid? EncryptionRequestGuid;
    private CancellationTokenSource disconnectedTokenSource = new();

    protected CancellationToken DisconnectedToken => disconnectedTokenSource.Token;

    protected void CancelDisconnectedToken()
    {
        try
        {
            disconnectedTokenSource.Cancel();
        }
        catch (ObjectDisposedException)
        {
        }
    }

    internal RSA? PrivateKeyRsa;
    internal RSA? PublicKeyRsa;

    internal ICryptoTransform? AesEncoder => (AesKey != null) ? Utilities.GetAesEncryptor(INetLink, AesKey) : null;
    internal ICryptoTransform? AesDecoder => (AesKey != null) ? Utilities.GetAesDecryptor(INetLink, AesKey) : null;
    internal byte[]? AesKey;

    //private RSA? ValidationKey { get; set; }

    protected INetLink INetLink => (this as INetLink)!;

    [System.Diagnostics.Conditional("DEBUG")]
    internal void Trace(string msg) => Utilities.Trace(msg);

    internal void ResetAtConnection()
    {
        PendingResponses.Clear();
        foreach (var r in PendingRequests.Values) { r.Release(); }
        PendingRequests.Clear();

        if (disconnectedTokenSource.IsCancellationRequested)
        {
            var oldTokenSource = disconnectedTokenSource;
            disconnectedTokenSource = new CancellationTokenSource();
            oldTokenSource.Dispose();
        }

        PrivateKeyRsa = null;
        PublicKeyRsa = null;
        //ValidationKey = null;
        AesKey = null;
        EncryptionRequestGuid = null;
    }

    public async Task InternalOnLinkEstablished(CancellationToken ct)
    {
        IsClient = false;

        bool transportHandlesEncryption = false;
        if (this is INetLink netlink)
        {
            transportHandlesEncryption = netlink.TransportHandlesEncryption;
        }

        // Text-mode websockets carry no encryption flags; never negotiate encryption there.
        bool textOnlyTransport = this is NetLinkWebsocket websocketLink &&
                                 websocketLink.Encoding == NetLinkWebsocket.EncodingType.Text;

        if (AllowEncryption && !transportHandlesEncryption && !IsClient && !textOnlyTransport)
        {
            // Note: We are assuming that only the server initiates Encryption requests
            try
            {
                var serverCertificate = Certificate ?? Utilities.GetCertificate(INetLinkServer.DefaultServerCertificateName);
                if (Utilities.Verbose)
                {
                    if (serverCertificate != null) { Trace($"Server sending certificate: {serverCertificate.Issuer}"); }
                    else { Trace("Server does not have a certificate."); }
                }
                if (serverCertificate != null)
                {
                    await SendStartEncryption(serverCertificate, null, null, ct);
                }
            }
            catch (Exception e)
            {
                Trace($"Could not get certificate named {INetLinkServer.DefaultServerCertificateName}: {e.Message}");
            }
        }
    }

    protected async Task<bool> SendMessage(NetMessage command, CancellationToken ct)
    {
        try
        {
            return await SendMessageImpl(command, ct);
        }
        catch (OperationCanceledException)
        {
            return false;
        }
    }

    protected abstract Task<bool> SendMessageImpl(NetMessage command, CancellationToken ct);

    protected async Task SendStartEncryption(X509Certificate2? cert, byte[]? aesKey, NetMessage? query, CancellationToken ct)
    {
        RSA? pubKey = cert?.GetRSAPublicKey();
        if (query == null && pubKey == null)
        {
            // Never start an encryption handshake without an RSA public key to protect the AES key.
            Trace($"{Role} No RSA public key provided; skipping encryption handshake.");
            return;
        }

        NetMessage message = INetLink.CreateQuery("StartEncrypt");
        if (query != null)
        {
            //message.Headers.Add("command","AcceptEncrypt");
            message.QueryId = query.QueryId;
            message.IsQueryResponse = true;
        }

        if (aesKey != null)
        {
            message.Headers.Add("aesKey", Convert.ToBase64String(aesKey));
        }

        if (pubKey != null)
        {
            string pubKeyXml = pubKey.ToXmlString(includePrivateParameters: false);
            message.Data = System.Text.Encoding.UTF8.GetBytes(pubKeyXml);
        }
        else
        {
            Trace($"{Role} No RSA key provided.");
        }

        EncryptionRequestGuid = message.QueryId;
        await SendMessage(message, ct);
        if (ct.IsCancellationRequested) return;
        PrivateKeyRsa = cert?.GetRSAPrivateKey();
    }

    private void GetPublicKeyFromMessage(NetMessage msg)
    {
        if (msg.Data.Length > 0)
        {
            string pubKeyXml = System.Text.Encoding.UTF8.GetString(msg.Data);
            var pubRSA = RSA.Create();
            Trace($"{Role} {INetLink.Id} Received public Key{pubKeyXml}");
            pubRSA.FromXmlString(pubKeyXml);
            PublicKeyRsa = pubRSA;
        }
    }

    protected async Task HandleMessageReception(NetMessage msg, CancellationToken ct)
    {
        // Handle queries
        if (msg.QueryId != Guid.Empty)
        {
            if (msg.GetQuery() == "StartEncrypt" && !msg.IsQueryResponse)
            {
                if (this is NetLinkWebsocket textWebsocket &&
                    textWebsocket.Encoding == NetLinkWebsocket.EncodingType.Text)
                {
                    // Text-mode websockets cannot carry encrypted payloads.
                    return;
                }

                if (msg.Data.Length == 0)
                {
                    // A client must never respond with an AES key when the server did not provide an RSA key.
                    Trace($"{Role} Ignoring StartEncrypt request without a server RSA public key.");
                    return;
                }

                GetPublicKeyFromMessage(msg);

                // Client choses an AES encrytion key
                byte[] aesKey = Utilities.GenerateAesKey();

                // Note: We are assuming that only the client responds Encryption requests
                var clientCertificate = msg.Link.Certificate ?? Utilities.GetCertificate(INetLinkServer.DefaultClientCertificateName);
                if (Utilities.Verbose)
                {
                    if (clientCertificate != null) { Trace($"Client sending certificate: {clientCertificate.Issuer}"); }
                    else { Trace("Client does not have a certificate."); }
                }

                await SendStartEncryption(clientCertificate, aesKey, msg, ct);
                Trace($"{Role} AES key set: {Convert.ToBase64String(aesKey)}");
                AesKey = aesKey;
            }
            else if (msg.QueryId == EncryptionRequestGuid)
            {
                // Server receive ecryption query response
                GetPublicKeyFromMessage(msg);

                if (msg.Headers.TryGetValue("aesKey", out string? aesKeyStr))
                {
                    byte[] aesKey = Convert.FromBase64String(aesKeyStr);
                    Trace($"{Role} AES key set: {Convert.ToBase64String(aesKey)}");
                    AesKey = aesKey;
                }
                EncryptionRequestGuid = null;
            }
            else if (msg.IsQueryResponse)
            {
                Trace($"{Role} Query response received: {msg}");

                SemaphoreSlim? semaphore;
                int maxTries = 100;
                while (!PendingRequests.Remove(msg.QueryId, out semaphore))
                {
                    if (maxTries-- <= 0)
                    {
                        // The query was canceled or timed out before this response arrived.
                        Trace($"{Role} Discarding response for unknown query: {msg.QueryId}");
                        return;
                    }
                    await Task.Delay(1);
                }

                PendingResponses.TryAdd(msg.QueryId, msg);
                semaphore.Release();
            }
            else
            {
                Trace($"{Role} Query received: {msg}");

                if (QueryHandler != null)
                {
                    using CancellationTokenSource handlerCts = CancellationTokenSource.CreateLinkedTokenSource(ct, DisconnectedToken);
                    CancellationToken handlerToken = handlerCts.Token;
                    try
                    {
                        var response = await QueryHandler.Invoke(INetLink, msg, handlerToken);
                        if (response == null)
                        {
                            response = INetLink.CreateResponse(msg, false, "Query handler returned no response");
                        }
                        await SendMessage(response, handlerToken);
                    }
                    catch (OperationCanceledException) when (handlerToken.IsCancellationRequested)
                    {
                        Trace($"{Role} Response processing cancelled.");
                    }
                    catch (Exception e)
                    {
                        Trace($"{Role} Query handler failed: {e.Message}");
                        await SendMessage(INetLink.CreateResponse(msg, false, "Query handler error"), handlerToken);
                    }
                }
                else
                {
                    // Default response
                    var response = INetLink.CreateResponse(msg, true, string.Empty);
                    await SendMessage(response, ct);
                }
            }
        }
        else
        {
            Trace($"{Role} Command received: {msg}");

            if (msg.GetCommand() == "StartEncrypt")
            {

            }
            else if (CommandHandler != null)
            {
                using CancellationTokenSource handlerCts = CancellationTokenSource.CreateLinkedTokenSource(ct, DisconnectedToken);
                try
                {
                    await CommandHandler.Invoke(INetLink, msg, handlerCts.Token);
                }
                catch (OperationCanceledException)
                {
                    Trace($"{Role} Command processing cancelled.");
                }
                catch (Exception e)
                {
                    Trace($"{Role} Command handler failed: {e.Message}");
                }
            }
        }

    }

    protected NetMessage WaitResponse(NetMessage query, CancellationToken ct)
    {
        if (PendingResponses.Remove(query.QueryId, out var resp))
        {
            return resp;
        }
        else
        {
            return INetLink.CreateResponse(query, false, $"{Role} No response found");
        }
    }
}
