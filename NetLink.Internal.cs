// SPDX-License-Identifier: MIT

using System.Buffers.Binary;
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

    [Flags] internal enum MessageFlags { None=0, Compressed=1, Signed=2, EncryptedRsa=4, EncryptedAes=8, V2=16, V2Encrypted=32 }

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
        if (!linkb.SendingHandshake)
        {
            if (linkb.HasV2Keys)
            {
                return SerializeBinaryV2(linkb);
            }
            if (linkb.V2PlaintextMode)
            {
                return SerializeBinaryV2Plaintext(linkb);
            }
            if (linkb.V2SessionEstablished || linkb.SecurityMode == NetLinkSecurityMode.RequireV2)
            {
                throw new InvalidOperationException("V2 session is not available.");
            }
        }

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

    private byte[] SerializeBinaryV2(NetLinkSharedBase linkb)
    {
        byte[] key = linkb.V2SendKey ?? throw new InvalidOperationException("V2 send key is unavailable.");
        byte[] baseMessageData = SerializeBinaryBase();

        bool compress = linkb.AllowCompression && baseMessageData.Length >= 128;
        byte[] payload = baseMessageData;
        if (compress)
        {
            using MemoryStream compressionStream = new();
            using (DeflateStream dstream = new(compressionStream, CompressionLevel.Fastest, leaveOpen: true))
            {
                dstream.Write(baseMessageData, 0, baseMessageData.Length);
            }
            payload = compressionStream.ToArray();
        }

        byte flags = (byte)(MessageFlags.V2 | MessageFlags.V2Encrypted |
                            (compress ? MessageFlags.Compressed : MessageFlags.None));
        ulong sequence = linkb.NextV2SendSequence();
        byte[] header = new byte[9];
        header[0] = flags;
        BinaryPrimitives.WriteUInt64BigEndian(header.AsSpan(1), sequence);

        byte[] nonce = new byte[12];
        BinaryPrimitives.WriteUInt64BigEndian(nonce.AsSpan(4), sequence);
        byte[] encrypted = Utilities.EncryptAesGcm(key, nonce, payload, header);

        byte[] finalBuffer = new byte[header.Length + encrypted.Length];
        Buffer.BlockCopy(header, 0, finalBuffer, 0, header.Length);
        Buffer.BlockCopy(encrypted, 0, finalBuffer, header.Length, encrypted.Length);
        return finalBuffer;
    }

    private byte[] SerializeBinaryV2Plaintext(NetLinkSharedBase linkb)
    {
        byte[] baseMessageData = SerializeBinaryBase();
        bool compress = linkb.AllowCompression && baseMessageData.Length >= 128;
        byte[] payload = baseMessageData;
        if (compress)
        {
            using MemoryStream compressionStream = new();
            using (DeflateStream dstream = new(compressionStream, CompressionLevel.Fastest, leaveOpen: true))
            {
                dstream.Write(baseMessageData, 0, baseMessageData.Length);
            }
            payload = compressionStream.ToArray();
        }

        byte flags = (byte)(MessageFlags.V2 | (compress ? MessageFlags.Compressed : MessageFlags.None));
        ulong sequence = linkb.NextV2SendSequence();
        byte[] finalBuffer = new byte[9 + payload.Length];
        finalBuffer[0] = flags;
        BinaryPrimitives.WriteUInt64BigEndian(finalBuffer.AsSpan(1), sequence);
        Buffer.BlockCopy(payload, 0, finalBuffer, 9, payload.Length);
        return finalBuffer;
    }

    private static NetMessage DeSerializeBinaryV2(ArraySegment<byte> data, NetLinkSharedBase linkb)
    {
        MessageFlags flags = (MessageFlags)data[0];
        bool encrypted = flags.HasFlag(MessageFlags.V2Encrypted);
        bool compressed = flags.HasFlag(MessageFlags.Compressed);
        MessageFlags allowedFlags = MessageFlags.V2 | MessageFlags.V2Encrypted | MessageFlags.Compressed;
        if ((flags & ~allowedFlags) != 0)
        {
            throw new InvalidDataException("V2 message has invalid flags.");
        }
        if (data.Count < 1 + 8)
        {
            throw new InvalidDataException("V2 message is too short.");
        }
        if (encrypted && !linkb.HasV2Keys)
        {
            throw new InvalidDataException("V2 receive key is unavailable.");
        }
        if (!encrypted && !linkb.V2PlaintextMode)
        {
            throw new InvalidDataException("Plaintext V2 message received on an encrypted V2 session.");
        }

        byte[] header = new byte[9];
        Buffer.BlockCopy(data.Array!, data.Offset, header, 0, header.Length);
        ulong sequence = BinaryPrimitives.ReadUInt64BigEndian(header.AsSpan(1));
        if ((ulong)linkb.ExpectedV2ReceiveSequence != sequence)
        {
            throw new InvalidDataException("Unexpected V2 message sequence.");
        }

        byte[] plaintext;
        if (encrypted)
        {
            if (data.Count < 1 + 8 + 16)
            {
                throw new InvalidDataException("V2 message is too short.");
            }
            byte[] key = linkb.V2ReceiveKey!;
            byte[] nonce = new byte[12];
            BinaryPrimitives.WriteUInt64BigEndian(nonce.AsSpan(4), sequence);
            var ciphertext = new ArraySegment<byte>(data.Array!, data.Offset + header.Length, data.Count - header.Length);
            try
            {
                plaintext = Utilities.DecryptAesGcm(key, nonce, ciphertext, header, linkb.MaxIncomingMessageSize);
            }
            catch (CryptographicException e)
            {
                throw new InvalidDataException("V2 message authentication failed.", e);
            }
        }
        else
        {
            int payloadLength = data.Count - header.Length;
            if (payloadLength > linkb.MaxIncomingMessageSize)
            {
                throw new InvalidDataException($"Plaintext V2 message exceeded the {linkb.MaxIncomingMessageSize} byte limit.");
            }
            plaintext = new byte[payloadLength];
            Buffer.BlockCopy(data.Array!, data.Offset + header.Length, plaintext, 0, payloadLength);
        }
        linkb.CommitV2ReceiveSequence(sequence);

        byte[] baseData = plaintext;
        if (compressed)
        {
            using MemoryStream input = new(plaintext, writable: false);
            using MemoryStream output = new();
            using (DeflateStream dstream = new(input, CompressionMode.Decompress))
            {
                Utilities.CopyToBounded(dstream, output, linkb.MaxIncomingMessageSize);
            }
            baseData = output.ToArray();
        }

        NetMessage msg = DeSerializeBinaryBase(new ArraySegment<byte>(baseData), (INetLink)linkb, linkb.MaxIncomingMessageSize);
        msg.IsEncrypted = encrypted;
        msg.IsCompressed = compressed;
        msg.IsVerified = encrypted;
        msg.ProtocolVersion = 2;
        return msg;
    }

    public static NetMessage InternalDeSerializeBinary(ArraySegment<byte> data, INetLink link)
    {
        if (data.Count < 1) throw new ArgumentException("NetMessage data too short.");

        NetLinkSharedBase linkb = (link as NetLinkSharedBase)!;
        MessageFlags flags = (MessageFlags)data.ElementAt(0);
        if (data.Count > (flags.HasFlag(MessageFlags.V2) ? linkb.MaxWireMessageSize : linkb.MaxIncomingMessageSize))
        {
            throw new InvalidDataException($"NetMessage data exceeded the message size limit.");
        }
        if (flags.HasFlag(MessageFlags.V2))
        {
            try
            {
                return DeSerializeBinaryV2(data, linkb);
            }
            catch (InvalidDataException)
            {
                throw;
            }
            catch (Exception e)
            {
                throw new InvalidDataException($"Error deserializing V2 net message: {e.Message}", e);
            }
        }
        if (linkb.V2SessionEstablished)
        {
            throw new InvalidDataException("Legacy messages are not accepted after V2 negotiation.");
        }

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
    protected readonly SemaphoreSlim OutboundGate = new(1);

    public X509Certificate2? Certificate { get; init; }
    internal bool AllowEncryption { get; init; } = true;
    internal bool AllowCompression { get; init; } = true;
    internal int MaxIncomingMessageSize { get; set; } = NetMessage.MaxMessageSize;
    internal int MaxWireMessageSize => (int)Math.Min(int.MaxValue, (long)MaxIncomingMessageSize + 128);

    public NetLinkSecurityMode SecurityMode { get; set; } = NetLinkSecurityMode.RequireV2;
    public bool WaitForEncryptionHandshake { get; set; } = true;
    public bool AcceptAnyServerCertificate { get; set; }
    public X509Certificate2? TrustedServerCertificate { get; set; }
    public Func<X509Certificate2, bool>? ServerCertificateValidator { get; set; }
    public TimeSpan HandshakeTimeout { get; set; } = TimeSpan.FromSeconds(10);

    internal bool RequireClientCertificate { get; set; }
    internal X509Certificate2? TrustedClientCertificate { get; set; }
    internal Func<X509Certificate2, bool>? ClientCertificateValidator { get; set; }
    internal string? ExpectedServerName { get; set; }

    internal bool IsInitiator { get; set; }
    internal bool IsClient { get; set; } = true;
    internal string Role => IsClient ? "Client" : "Server";

    private Guid? EncryptionRequestGuid;
    private CancellationTokenSource disconnectedTokenSource = new();
    private CancellationTokenSource handshakeTimeoutTokenSource = new();
    private TaskCompletionSource<bool> handshakeCompletion = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private bool handshakeCompleted;
    private bool handshakeExpected;
    private int handshakeWatchdogStarted;
    private bool v2Authenticated;
    private bool peerVerified;
    private long v2SendSequence;
    private long v2ReceiveSequence;

    public bool IsAuthenticated => Volatile.Read(ref v2Authenticated);
    public int ProtocolVersion => V2SessionEstablished ? 2 : 1;
    internal bool PeerVerified => Volatile.Read(ref peerVerified);
    internal bool HasV2Keys => V2SendKey != null && V2ReceiveKey != null;
    internal bool V2SessionEstablished { get; private set; }
    internal bool V2PlaintextMode;
    internal bool V2HandshakeEncryptionOffered;
    internal byte[]? V2SendKey;
    internal byte[]? V2ReceiveKey;
    internal ECDiffieHellman? HandshakeEcdh;
    internal byte[]? V2ServerStartTranscript;
    internal byte[]? V2ServerNonce;
    internal bool V2RequestClientCertificate;

    protected CancellationToken DisconnectedToken => disconnectedTokenSource.Token;

    protected void CancelDisconnectedToken()
    {
        Volatile.Write(ref handshakeCompleted, false);
        Volatile.Write(ref handshakeExpected, false);
        handshakeCompletion.TrySetResult(false);
        try
        {
            handshakeTimeoutTokenSource.Cancel();
        }
        catch (ObjectDisposedException)
        {
        }
        try
        {
            disconnectedTokenSource.Cancel();
        }
        catch (ObjectDisposedException)
        {
        }
        ClearV2Session();
    }

    internal void AbortLink()
    {
        CancelDisconnectedToken();
        (this as IDisposable)?.Dispose();
    }

    internal void PrepareClientHandshakeWait()
    {
        if (WaitForEncryptionHandshake || SecurityMode == NetLinkSecurityMode.RequireV2)
        {
            Volatile.Write(ref handshakeExpected, true);
        }
        StartHandshakeWatchdog();
    }

    internal void StartHandshakeWatchdog()
    {
        if (!Volatile.Read(ref handshakeExpected) || Volatile.Read(ref handshakeCompleted)) return;
        if (SecurityMode != NetLinkSecurityMode.RequireV2 && !WaitForEncryptionHandshake) return;
        if (Interlocked.Exchange(ref handshakeWatchdogStarted, 1) != 0) return;

        CancellationToken token;
        try
        {
            token = handshakeTimeoutTokenSource.Token;
        }
        catch (ObjectDisposedException)
        {
            return;
        }

        TimeSpan timeout = HandshakeTimeout <= TimeSpan.Zero ? TimeSpan.FromMilliseconds(1) : HandshakeTimeout;
        _ = Task.Run(async () =>
        {
            try
            {
                await Task.Delay(timeout, token).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                return;
            }

            if (!Volatile.Read(ref handshakeCompleted))
            {
                Trace($"{Role} Handshake timed out.");
                AbortLink();
            }
        });
    }

    protected async Task<bool> WaitForSendReadyAsync(CancellationToken ct)
    {
        if (!INetLink.IsConnected) return false;
        bool needsWait = (SecurityMode == NetLinkSecurityMode.RequireV2 && !V2SessionEstablished) ||
                         (WaitForEncryptionHandshake &&
                          Volatile.Read(ref handshakeExpected) &&
                          !Volatile.Read(ref handshakeCompleted));
        if (!needsWait) return true;

        using CancellationTokenSource linkedCts =
            CancellationTokenSource.CreateLinkedTokenSource(ct, DisconnectedToken);
        try
        {
            await handshakeCompletion.Task.WaitAsync(linkedCts.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            return false;
        }
        return Volatile.Read(ref handshakeCompleted);
    }

    internal void InstallV2Session(byte[] sendKey, byte[] receiveKey, bool peerVerified)
    {
        if (sendKey.Length != 32 || receiveKey.Length != 32)
        {
            throw new ArgumentException("V2 traffic keys must be 256 bits.");
        }

        V2SendKey = sendKey;
        V2ReceiveKey = receiveKey;
        V2PlaintextMode = false;
        V2SessionEstablished = true;
        v2SendSequence = 0;
        v2ReceiveSequence = 0;
        Volatile.Write(ref this.peerVerified, peerVerified);
        Volatile.Write(ref v2Authenticated, true);
        CompleteV2Handshake();
    }

    internal void InstallV2PlaintextSession()
    {
        V2SendKey = null;
        V2ReceiveKey = null;
        V2PlaintextMode = true;
        V2SessionEstablished = true;
        v2SendSequence = 0;
        v2ReceiveSequence = 0;
        Volatile.Write(ref this.peerVerified, false);
        Volatile.Write(ref v2Authenticated, false);
        CompleteV2Handshake();
    }

    internal void CompleteLegacyHandshake()
    {
        CompleteV2Handshake();
    }

    private void CompleteV2Handshake()
    {
        Volatile.Write(ref handshakeCompleted, true);
        try
        {
            handshakeTimeoutTokenSource.Cancel();
        }
        catch (ObjectDisposedException)
        {
        }
        handshakeCompletion.TrySetResult(true);
    }

    internal ulong NextV2SendSequence()
    {
        long value = Interlocked.Increment(ref v2SendSequence);
        return (ulong)(value - 1);
    }

    internal long ExpectedV2ReceiveSequence => Volatile.Read(ref v2ReceiveSequence);

    internal void CommitV2ReceiveSequence(ulong sequence)
    {
        if ((ulong)ExpectedV2ReceiveSequence != sequence)
        {
            throw new InvalidDataException("Unexpected V2 message sequence.");
        }
        v2ReceiveSequence = (long)sequence + 1;
    }

    internal void ClearV2Session()
    {
        if (V2SendKey != null) CryptographicOperations.ZeroMemory(V2SendKey);
        if (V2ReceiveKey != null) CryptographicOperations.ZeroMemory(V2ReceiveKey);
        V2SendKey = null;
        V2ReceiveKey = null;
        V2PlaintextMode = false;
        V2HandshakeEncryptionOffered = false;
        v2SendSequence = 0;
        v2ReceiveSequence = 0;
        Volatile.Write(ref v2Authenticated, false);
        Volatile.Write(ref peerVerified, false);
        HandshakeEcdh?.Dispose();
        HandshakeEcdh = null;
        V2ServerStartTranscript = null;
        V2ServerNonce = null;
        V2RequestClientCertificate = false;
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

        try
        {
            handshakeTimeoutTokenSource.Cancel();
        }
        catch (ObjectDisposedException)
        {
        }
        handshakeTimeoutTokenSource.Dispose();
        handshakeTimeoutTokenSource = new CancellationTokenSource();
        handshakeCompletion.TrySetResult(false);
        handshakeCompletion = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        Volatile.Write(ref handshakeCompleted, false);
        Volatile.Write(ref handshakeExpected, false);
        Interlocked.Exchange(ref handshakeWatchdogStarted, 0);

        PrivateKeyRsa = null;
        PublicKeyRsa = null;
        //ValidationKey = null;
        AesKey = null;
        EncryptionRequestGuid = null;
        V2SessionEstablished = false;
        ClearV2Session();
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

        if (SecurityMode == NetLinkSecurityMode.RequireV2 && (transportHandlesEncryption || textOnlyTransport))
        {
            Trace($"{Role} RequireV2 is not available for this transport.");
            AbortLink();
            return;
        }

        if (!transportHandlesEncryption && !IsClient && !textOnlyTransport)
        {
            // Note: We are assuming that only the server initiates encryption requests
            try
            {
                X509Certificate2? serverCertificate = null;
                if (AllowEncryption)
                {
                    serverCertificate = Certificate ?? Utilities.GetCertificate(INetLinkServer.DefaultServerCertificateName);
                }
                if (Utilities.Verbose)
                {
                    if (serverCertificate != null) { Trace($"Server sending certificate: {serverCertificate.Issuer}"); }
                    else { Trace("Server does not have a certificate."); }
                }

                bool canEncryptV2 = AllowEncryption && serverCertificate != null && Utilities.CanSign(serverCertificate);
                if (SecurityMode == NetLinkSecurityMode.RequireV2)
                {
                    if (RequireClientCertificate && !canEncryptV2)
                    {
                        Trace($"{Role} RequireClientCertificate requires an encrypted V2 handshake.");
                        AbortLink();
                        return;
                    }
                    bool sent = await SendStartEncryptionCore(canEncryptV2 ? serverCertificate : null, null, null, ct);
                    if (!sent) AbortLink();
                }
                else if (serverCertificate != null)
                {
                    await SendStartEncryptionCore(serverCertificate, null, null, ct);
                }
            }
            catch (Exception e)
            {
                Trace($"Could not get certificate named {INetLinkServer.DefaultServerCertificateName}: {e.Message}");
                if (SecurityMode == NetLinkSecurityMode.RequireV2)
                {
                    if (RequireClientCertificate)
                    {
                        AbortLink();
                        return;
                    }
                    bool sent = await SendStartEncryptionCore(null, null, null, ct);
                    if (!sent) AbortLink();
                }
            }
        }

        StartHandshakeWatchdog();
    }

    internal bool SendingHandshake;

    protected async Task<bool> SendMessage(NetMessage command, CancellationToken ct)
    {
        if (!await WaitForSendReadyAsync(ct).ConfigureAwait(false)) return false;
        try
        {
            await OutboundGate.WaitAsync(ct).ConfigureAwait(false);
            try
            {
                SendingHandshake = false;
                return await SendMessageImpl(command, ct).ConfigureAwait(false);
            }
            finally
            {
                OutboundGate.Release();
            }
        }
        catch (OperationCanceledException)
        {
            return false;
        }
        catch (InvalidOperationException e)
        {
            Trace($"{Role} Send failed: {e.Message}");
            return false;
        }
    }

    protected async Task<bool> SendHandshakeMessage(NetMessage command, CancellationToken ct)
    {
        try
        {
            await OutboundGate.WaitAsync(ct).ConfigureAwait(false);
            try
            {
                SendingHandshake = true;
                return await SendMessageImpl(command, ct).ConfigureAwait(false);
            }
            finally
            {
                SendingHandshake = false;
                OutboundGate.Release();
            }
        }
        catch (OperationCanceledException)
        {
            return false;
        }
    }

    protected abstract Task<bool> SendMessageImpl(NetMessage command, CancellationToken ct);

    private const string ProtocolVersionHeader = "protocolVersion";
    private const string V2ProtocolVersion = "2";
    private const string V2EncryptionHeader = "v2Encryption";
    private const string ServerCertificateHeader = "serverCertificate";
    private const string ServerNonceHeader = "serverNonce";
    private const string ServerEphemeralKeyHeader = "serverEphemeralKey";
    private const string ServerSignatureHeader = "serverSignature";
    private const string RequestClientCertificateHeader = "requestClientCertificate";
    private const string ClientCertificateHeader = "clientCertificate";
    private const string ClientNonceHeader = "clientNonce";
    private const string ClientEphemeralKeyHeader = "clientEphemeralKey";
    private const string ClientSignatureHeader = "clientSignature";

    private static void WriteTranscriptBytes(BinaryWriter writer, byte[] bytes)
    {
        writer.Write(bytes.Length);
        writer.Write(bytes);
    }

    private static byte[] BuildServerHelloTranscript(
        Guid linkId,
        Guid queryId,
        byte[] certificateRaw,
        bool requestClientCertificate,
        byte[] serverNonce,
        byte[] serverEphemeralPublic)
    {
        using MemoryStream stream = new();
        using BinaryWriter writer = new(stream, System.Text.Encoding.UTF8, leaveOpen: true);
        byte[] label = System.Text.Encoding.UTF8.GetBytes("NetLink-V2-ServerHello");
        WriteTranscriptBytes(writer, label);
        writer.Write(2);
        writer.Write(linkId.ToByteArray());
        writer.Write(queryId.ToByteArray());
        WriteTranscriptBytes(writer, certificateRaw);
        writer.Write(requestClientCertificate);
        WriteTranscriptBytes(writer, serverNonce);
        WriteTranscriptBytes(writer, serverEphemeralPublic);
        writer.Flush();
        return stream.ToArray();
    }

    private static byte[] BuildClientHelloTranscript(
        byte[] serverTranscript,
        byte[] clientNonce,
        byte[] clientEphemeralPublic,
        byte[]? clientCertificateRaw)
    {
        using MemoryStream stream = new();
        using BinaryWriter writer = new(stream, System.Text.Encoding.UTF8, leaveOpen: true);
        byte[] label = System.Text.Encoding.UTF8.GetBytes("NetLink-V2-ClientHello");
        WriteTranscriptBytes(writer, label);
        WriteTranscriptBytes(writer, serverTranscript);
        WriteTranscriptBytes(writer, clientNonce);
        WriteTranscriptBytes(writer, clientEphemeralPublic);
        WriteTranscriptBytes(writer, clientCertificateRaw ?? Array.Empty<byte>());
        writer.Flush();
        return stream.ToArray();
    }

    private static (byte[] SendKey, byte[] ReceiveKey) DeriveV2Keys(
        byte[] sharedSecret,
        byte[] serverNonce,
        byte[] clientTranscript,
        bool isClient)
    {
        byte[] label = System.Text.Encoding.UTF8.GetBytes("NetLink-V2-Traffic-Keys");
        byte[] info = new byte[label.Length + clientTranscript.Length];
        Buffer.BlockCopy(label, 0, info, 0, label.Length);
        Buffer.BlockCopy(clientTranscript, 0, info, label.Length, clientTranscript.Length);
        byte[] derived = HKDF.DeriveKey(HashAlgorithmName.SHA256, sharedSecret, 64, serverNonce, info);
        byte[] clientToServer = derived.AsSpan(0, 32).ToArray();
        byte[] serverToClient = derived.AsSpan(32, 32).ToArray();
        return isClient
            ? (clientToServer, serverToClient)
            : (serverToClient, clientToServer);
    }

    private static bool TryGetBase64Header(NetMessage message, string name, out byte[] bytes)
    {
        bytes = Array.Empty<byte>();
        string value = message.GetHeader(name);
        if (string.IsNullOrEmpty(value)) return false;
        try
        {
            bytes = Convert.FromBase64String(value);
            return true;
        }
        catch (FormatException)
        {
            return false;
        }
    }

    protected async Task SendStartEncryption(X509Certificate2? cert, byte[]? aesKey, NetMessage? query, CancellationToken ct)
    {
        await SendStartEncryptionCore(cert, aesKey, query, ct);
    }

    private async Task<bool> SendStartEncryptionCore(X509Certificate2? cert, byte[]? aesKey, NetMessage? query, CancellationToken ct)
    {
        RSA? pubKey = cert?.GetRSAPublicKey();
        bool offerV2 = query == null &&
                       (SecurityMode == NetLinkSecurityMode.RequireV2 ||
                        (SecurityMode == NetLinkSecurityMode.Auto && cert != null && Utilities.CanSign(cert)));
        bool encryptedV2Offer = offerV2 && AllowEncryption && cert != null && Utilities.CanSign(cert);
        if (query == null && pubKey == null && !offerV2)
        {
            // Never start an encryption handshake without a suitable certificate.
            Trace($"{Role} No usable public key provided; skipping encryption handshake.");
            return false;
        }

        NetMessage message = INetLink.CreateQuery("StartEncrypt");
        if (query != null)
        {
            message.QueryId = query.QueryId;
            message.IsQueryResponse = true;
        }

        if (aesKey != null)
        {
            message.Headers.Add("aesKey", Convert.ToBase64String(aesKey));
        }

        if (pubKey != null && (!offerV2 || encryptedV2Offer || query != null))
        {
            string pubKeyXml = pubKey.ToXmlString(includePrivateParameters: false);
            message.Data = System.Text.Encoding.UTF8.GetBytes(pubKeyXml);
        }
        else
        {
            Trace($"{Role} No RSA key provided.");
        }

        if (offerV2)
        {
            V2HandshakeEncryptionOffered = encryptedV2Offer;
            message.Headers[ProtocolVersionHeader] = V2ProtocolVersion;
            message.Headers[V2EncryptionHeader] = encryptedV2Offer ? "1" : "0";

            if (encryptedV2Offer)
            {
                HandshakeEcdh?.Dispose();
                HandshakeEcdh = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
                byte[] ephemeralPublic = Utilities.ExportEcdhPublicKey(HandshakeEcdh);
                V2ServerNonce = RandomNumberGenerator.GetBytes(32);
                V2RequestClientCertificate = RequireClientCertificate;
                byte[] certificateRaw = cert!.RawData;
                byte[] transcript = BuildServerHelloTranscript(
                    INetLink.Id,
                    message.QueryId,
                    certificateRaw,
                    V2RequestClientCertificate,
                    V2ServerNonce,
                    ephemeralPublic);
                byte[] signature = Utilities.SignHandshakeTranscript(cert, transcript);
                V2ServerStartTranscript = transcript;

                message.Headers[ServerCertificateHeader] = Convert.ToBase64String(certificateRaw);
                message.Headers[ServerNonceHeader] = Convert.ToBase64String(V2ServerNonce);
                message.Headers[ServerEphemeralKeyHeader] = Convert.ToBase64String(ephemeralPublic);
                message.Headers[ServerSignatureHeader] = Convert.ToBase64String(signature);
                message.Headers[RequestClientCertificateHeader] = V2RequestClientCertificate ? "1" : "0";
            }
            else
            {
                HandshakeEcdh?.Dispose();
                HandshakeEcdh = null;
                V2ServerNonce = null;
                V2ServerStartTranscript = null;
                V2RequestClientCertificate = false;
            }
        }

        if (query == null)
        {
            EncryptionRequestGuid = message.QueryId;
            Volatile.Write(ref handshakeExpected, true);
        }
        bool sent = await SendHandshakeMessage(message, ct);
        if (ct.IsCancellationRequested) return false;
        PrivateKeyRsa = cert?.GetRSAPrivateKey();
        return sent;
    }

    private async Task ProcessV2ServerHello(NetMessage msg, CancellationToken ct)
    {
        try
        {
            bool encryptedOffer = msg.GetHeader(V2EncryptionHeader) == "1";
            if (!encryptedOffer)
            {
                NetMessage plaintextResponse = INetLink.CreateQuery("StartEncrypt");
                plaintextResponse.QueryId = msg.QueryId;
                plaintextResponse.IsQueryResponse = true;
                plaintextResponse.Headers[ProtocolVersionHeader] = V2ProtocolVersion;
                plaintextResponse.Headers[V2EncryptionHeader] = "0";
                if (!await SendHandshakeMessage(plaintextResponse, ct))
                {
                    Trace($"{Role} Failed to send unencrypted V2 response.");
                    AbortLink();
                    return;
                }
                InstallV2PlaintextSession();
                Trace($"{Role} V2 unencrypted session established.");
                return;
            }

            if (!TryGetBase64Header(msg, ServerCertificateHeader, out byte[] certRaw) ||
                !TryGetBase64Header(msg, ServerNonceHeader, out byte[] serverNonce) ||
                !TryGetBase64Header(msg, ServerEphemeralKeyHeader, out byte[] serverEphemeralPublic) ||
                !TryGetBase64Header(msg, ServerSignatureHeader, out byte[] serverSignature) ||
                serverNonce.Length != 32)
            {
                Trace($"{Role} Malformed V2 server hello.");
                AbortLink();
                return;
            }

            using X509Certificate2 serverCertificate = Utilities.LoadPublicCertificate(certRaw);
            if (!Utilities.ValidateCertificate(
                    serverCertificate,
                    TrustedServerCertificate,
                    ServerCertificateValidator,
                    ExpectedServerName,
                    validateHostname: true,
                    acceptAnyUntrusted: AcceptAnyServerCertificate))
            {
                Trace($"{Role} Server certificate validation failed.");
                AbortLink();
                return;
            }

            bool requestClientCertificate = msg.GetHeader(RequestClientCertificateHeader) == "1";
            byte[] serverTranscript = BuildServerHelloTranscript(
                INetLink.Id,
                msg.QueryId,
                certRaw,
                requestClientCertificate,
                serverNonce,
                serverEphemeralPublic);
            if (!Utilities.VerifyHandshakeSignature(serverCertificate, serverTranscript, serverSignature))
            {
                Trace($"{Role} Server handshake signature verification failed.");
                AbortLink();
                return;
            }

            X509Certificate2? clientCertificate = null;
            if (requestClientCertificate)
            {
                clientCertificate = Certificate ?? Utilities.GetCertificate(INetLinkServer.DefaultClientCertificateName);
                if (clientCertificate == null || !Utilities.CanSign(clientCertificate))
                {
                    Trace($"{Role} Server requested a client certificate but none is usable.");
                    AbortLink();
                    return;
                }
            }

            using ECDiffieHellman clientEcdh = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
            byte[] clientEphemeralPublic = Utilities.ExportEcdhPublicKey(clientEcdh);
            byte[] clientNonce = RandomNumberGenerator.GetBytes(32);
            byte[] clientCertificateRaw = clientCertificate?.RawData ?? Array.Empty<byte>();
            byte[] clientTranscript = BuildClientHelloTranscript(
                serverTranscript,
                clientNonce,
                clientEphemeralPublic,
                clientCertificateRaw);
            byte[]? clientSignature = clientCertificate != null
                ? Utilities.SignHandshakeTranscript(clientCertificate, clientTranscript)
                : null;

            byte[] sharedSecret;
            using (ECDiffieHellman serverPublic = Utilities.ImportEcdhPublicKey(serverEphemeralPublic))
            {
                sharedSecret = clientEcdh.DeriveKeyMaterial(serverPublic.PublicKey);
            }
            var keys = DeriveV2Keys(sharedSecret, serverNonce, clientTranscript, isClient: true);

            NetMessage response = INetLink.CreateQuery("StartEncrypt");
            response.QueryId = msg.QueryId;
            response.IsQueryResponse = true;
            response.Headers[ProtocolVersionHeader] = V2ProtocolVersion;
            response.Headers[V2EncryptionHeader] = "1";
            response.Headers[ClientNonceHeader] = Convert.ToBase64String(clientNonce);
            response.Headers[ClientEphemeralKeyHeader] = Convert.ToBase64String(clientEphemeralPublic);
            if (clientCertificateRaw.Length > 0)
            {
                response.Headers[ClientCertificateHeader] = Convert.ToBase64String(clientCertificateRaw);
            }
            if (clientSignature != null)
            {
                response.Headers[ClientSignatureHeader] = Convert.ToBase64String(clientSignature);
            }

            if (!await SendHandshakeMessage(response, ct))
            {
                Trace($"{Role} Failed to send V2 client hello response.");
                AbortLink();
                return;
            }

            InstallV2Session(keys.SendKey, keys.ReceiveKey, peerVerified: true);
            Trace($"{Role} V2 authenticated session established.");
        }
        catch (Exception e)
        {
            Trace($"{Role} V2 server hello processing failed: {e.Message}");
            AbortLink();
        }
    }

    private async Task ProcessV2ClientHelloResponse(NetMessage msg, CancellationToken ct)
    {
        try
        {
            if (!V2HandshakeEncryptionOffered)
            {
                if (msg.GetHeader(V2EncryptionHeader) == "1")
                {
                    Trace($"{Role} Client attempted to switch an unencrypted V2 offer to encryption.");
                    AbortLink();
                    return;
                }
                InstallV2PlaintextSession();
                V2HandshakeEncryptionOffered = false;
                Trace($"{Role} V2 unencrypted session established.");
                return;
            }

            if (msg.GetHeader(V2EncryptionHeader) != "1" ||
                HandshakeEcdh == null || V2ServerStartTranscript == null || V2ServerNonce == null ||
                !TryGetBase64Header(msg, ClientNonceHeader, out byte[] clientNonce) ||
                !TryGetBase64Header(msg, ClientEphemeralKeyHeader, out byte[] clientEphemeralPublic) ||
                clientNonce.Length != 32)
            {
                Trace($"{Role} Malformed V2 client hello response.");
                AbortLink();
                return;
            }

            X509Certificate2? clientCertificate = null;
            byte[]? clientCertificateRaw = null;
            if (TryGetBase64Header(msg, ClientCertificateHeader, out byte[] providedClientCertificateRaw))
            {
                clientCertificateRaw = providedClientCertificateRaw;
                clientCertificate = Utilities.LoadPublicCertificate(clientCertificateRaw);
            }

            if (V2RequestClientCertificate && clientCertificate == null)
            {
                Trace($"{Role} Required client certificate was not provided.");
                clientCertificate?.Dispose();
                AbortLink();
                return;
            }

            bool peerVerified = false;
            if (clientCertificate != null)
            {
                try
                {
                    if (!Utilities.ValidateCertificate(
                            clientCertificate,
                            TrustedClientCertificate,
                            ClientCertificateValidator,
                            hostname: null,
                            validateHostname: false))
                    {
                        Trace($"{Role} Client certificate validation failed.");
                        AbortLink();
                        return;
                    }

                    byte[] clientTranscript = BuildClientHelloTranscript(
                        V2ServerStartTranscript,
                        clientNonce,
                        clientEphemeralPublic,
                        clientCertificate.RawData);
                    if (!TryGetBase64Header(msg, ClientSignatureHeader, out byte[] clientSignature) ||
                        !Utilities.VerifyHandshakeSignature(clientCertificate, clientTranscript, clientSignature))
                    {
                        Trace($"{Role} Client handshake signature verification failed.");
                        AbortLink();
                        return;
                    }
                    peerVerified = true;
                }
                finally
                {
                    clientCertificate.Dispose();
                }
            }

            byte[] clientTranscriptForKey = BuildClientHelloTranscript(
                V2ServerStartTranscript,
                clientNonce,
                clientEphemeralPublic,
                clientCertificateRaw);

            byte[] sharedSecret;
            using (ECDiffieHellman clientPublic = Utilities.ImportEcdhPublicKey(clientEphemeralPublic))
            {
                sharedSecret = HandshakeEcdh.DeriveKeyMaterial(clientPublic.PublicKey);
            }
            var keys = DeriveV2Keys(sharedSecret, V2ServerNonce, clientTranscriptForKey, isClient: false);
            InstallV2Session(keys.SendKey, keys.ReceiveKey, peerVerified);
            HandshakeEcdh.Dispose();
            HandshakeEcdh = null;
            V2ServerStartTranscript = null;
            V2ServerNonce = null;
            V2RequestClientCertificate = false;
            V2HandshakeEncryptionOffered = false;
            Trace($"{Role} V2 authenticated session established.");
        }
        catch (Exception e)
        {
            Trace($"{Role} V2 client hello processing failed: {e.Message}");
            AbortLink();
        }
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

    protected async Task ProcessReceivedMessage(NetMessage message, CancellationToken ct)
    {
        try
        {
            await HandleMessageReception(message, ct);
        }
        catch (OperationCanceledException)
        {
        }
        catch (Exception e)
        {
            Trace($"{Role} Message handling failed: {e.Message}");
        }
    }

    protected async Task HandleMessageReception(NetMessage msg, CancellationToken ct)
    {
        bool requiresV2BeforeAuthentication =
            (SecurityMode == NetLinkSecurityMode.RequireV2 || (!IsClient && RequireClientCertificate)) &&
            !V2SessionEstablished;
        if (requiresV2BeforeAuthentication)
        {
            bool allowed = IsClient
                ? !msg.IsQueryResponse && msg.QueryId != Guid.Empty && msg.GetQuery() == "StartEncrypt"
                : msg.IsQueryResponse && msg.QueryId != Guid.Empty && msg.QueryId == EncryptionRequestGuid;
            if (!allowed)
            {
                Trace($"{Role} Rejected message before V2 authentication.");
                AbortLink();
                return;
            }
        }
        if (V2SessionEstablished && msg.GetQuery() == "StartEncrypt")
        {
            Trace($"{Role} Rejected handshake message on an established V2 link.");
            return;
        }

        // Handle queries
        if (msg.QueryId != Guid.Empty)
        {
            if (msg.GetQuery() == "StartEncrypt" && !msg.IsQueryResponse)
            {
                if (this is NetLinkWebsocket textWebsocket &&
                    textWebsocket.Encoding == NetLinkWebsocket.EncodingType.Text)
                {
                    // Text-mode websockets cannot carry encrypted payloads.
                    if (SecurityMode == NetLinkSecurityMode.RequireV2) AbortLink();
                    return;
                }

                bool offersV2 = msg.GetHeader(ProtocolVersionHeader) == V2ProtocolVersion;
                if (offersV2 && SecurityMode != NetLinkSecurityMode.Legacy)
                {
                    await ProcessV2ServerHello(msg, ct);
                    return;
                }

                if (SecurityMode == NetLinkSecurityMode.RequireV2)
                {
                    Trace($"{Role} Legacy StartEncrypt rejected in RequireV2 mode.");
                    AbortLink();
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
                CompleteLegacyHandshake();
            }
            else if (msg.QueryId == EncryptionRequestGuid)
            {
                // Server receive encryption query response
                if (msg.GetHeader(ProtocolVersionHeader) == V2ProtocolVersion)
                {
                    if (SecurityMode == NetLinkSecurityMode.Legacy)
                    {
                        AbortLink();
                        return;
                    }
                    await ProcessV2ClientHelloResponse(msg, ct);
                    EncryptionRequestGuid = null;
                    return;
                }

                if (SecurityMode == NetLinkSecurityMode.RequireV2 || RequireClientCertificate)
                {
                    Trace($"{Role} Legacy handshake response rejected.");
                    AbortLink();
                    return;
                }

                GetPublicKeyFromMessage(msg);

                if (msg.Headers.TryGetValue("aesKey", out string? aesKeyStr))
                {
                    byte[] aesKey = Convert.FromBase64String(aesKeyStr);
                    Trace($"{Role} AES key set: {Convert.ToBase64String(aesKey)}");
                    AesKey = aesKey;
                    CompleteLegacyHandshake();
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
