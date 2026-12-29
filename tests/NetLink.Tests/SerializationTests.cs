using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using NetLink.Tests.Infrastructure;
using Xunit;

namespace NetLink.Tests;

public class SerializationTests
{
    private static NetLinkSocket NewLink(Guid id, bool allowCompression = true)
    {
        // Serialization tests do not need a live connection; two fresh client links share
        // the same (empty) Id, which keeps AES IVs identical on both ends.
        _ = id;
        return new NetLinkSocket("127.0.0.1", 0)
        {
            AllowCompression = allowCompression,
            SecurityMode = NetLinkSecurityMode.Legacy
        };
    }

    private static byte[] Serialize(NetLinkSocket sender, NetMessage message) =>
        message.InternalSerializeBinary(sender);

    private static NetMessage Deserialize(NetLinkSocket receiver, byte[] bytes) =>
        NetMessage.InternalDeSerializeBinary(new ArraySegment<byte>(bytes), receiver);

    [Fact]
    public void Binary_RoundTrip_PreservesHeadersPayloadAndQueryMetadata()
    {
        var id = Guid.NewGuid();
        using var sender = NewLink(id);
        using var receiver = NewLink(id);

        var query = ((INetLink)sender).CreateQuery("calculate");
        query.AddHeader("alpha", "one");
        query.AddHeader("unicode", "héllo 🌍");
        query.Data = new byte[] { 0, 1, 2, 127, 128, 255 };

        byte[] queryBytes = Serialize(sender, query);
        Assert.Equal(0, queryBytes[0]); // no compression below threshold, no encryption
        var decodedQuery = Deserialize(receiver, queryBytes);

        Assert.Equal("calculate", decodedQuery.GetQuery());
        Assert.Equal("one", decodedQuery.GetHeader("alpha"));
        Assert.Equal("héllo 🌍", decodedQuery.GetHeader("unicode"));
        Assert.Equal(query.Data, decodedQuery.Data);
        Assert.Equal(query.QueryId, decodedQuery.QueryId);
        Assert.False(decodedQuery.IsQueryResponse);
        Assert.True(decodedQuery.IsValid);
        Assert.False(decodedQuery.IsCompressed);
        Assert.False(decodedQuery.IsEncrypted);
        Assert.Same(receiver, decodedQuery.Link);

        var response = ((INetLink)sender).CreateResponse(query, valid: false, "nope");
        response.AddHeader("detail", "bad input");
        response.Data = new byte[] { 9, 8, 7 };

        var decodedResponse = Deserialize(receiver, Serialize(sender, response));
        Assert.True(decodedResponse.IsQueryResponse);
        Assert.False(decodedResponse.IsValid);
        Assert.Equal("nope", decodedResponse.GetResponse());
        Assert.Equal("bad input", decodedResponse.GetHeader("detail"));
        Assert.Equal(response.Data, decodedResponse.Data);
        Assert.Equal(query.QueryId, decodedResponse.QueryId);
    }

    [Fact]
    public void Binary_RoundTrip_HandlesEmptyMessage()
    {
        var id = Guid.NewGuid();
        using var sender = NewLink(id);
        using var receiver = NewLink(id);

        var command = ((INetLink)sender).CreateCommand(string.Empty);
        var decoded = Deserialize(receiver, Serialize(sender, command));

        Assert.Empty(decoded.Data);
        Assert.Equal(Guid.Empty, decoded.QueryId);
        Assert.Equal(string.Empty, decoded.GetCommand());
        Assert.True(decoded.IsValid);
    }

    [Fact]
    public void Binary_LargeMessage_IsCompressedAndRoundTrips()
    {
        var id = Guid.NewGuid();
        using var sender = NewLink(id, allowCompression: true);
        using var receiver = NewLink(id, allowCompression: false);

        var message = ((INetLink)sender).CreateCommand("bulk");
        message.AddHeader("label", new string('x', 200));
        message.Data = TestData.Compressible(16 * 1024);

        byte[] bytes = Serialize(sender, message);
        Assert.True((bytes[0] & (byte)NetMessage.MessageFlags.Compressed) != 0);

        var decoded = Deserialize(receiver, bytes);
        Assert.True(decoded.IsCompressed);
        Assert.Equal("bulk", decoded.GetCommand());
        Assert.Equal(message.GetHeader("label"), decoded.GetHeader("label"));
        Assert.Equal(message.Data, decoded.Data);
    }

    [Fact]
    public void Binary_CompressionDisabled_LeavesPayloadUncompressed()
    {
        var id = Guid.NewGuid();
        using var sender = NewLink(id, allowCompression: false);
        using var receiver = NewLink(id, allowCompression: true);

        var message = ((INetLink)sender).CreateCommand("raw");
        message.AddHeader("label", new string('y', 200));
        message.Data = TestData.Compressible(8 * 1024);

        byte[] bytes = Serialize(sender, message);
        Assert.True((bytes[0] & (byte)NetMessage.MessageFlags.Compressed) == 0);

        var decoded = Deserialize(receiver, bytes);
        Assert.False(decoded.IsCompressed);
        Assert.Equal(message.Data, decoded.Data);
    }

    [Fact]
    public void Binary_WithAesEncryption_IsOpaqueOnTheWireAndRoundTrips()
    {
        var id = Guid.NewGuid();
        using var sender = NewLink(id, allowCompression: true);
        using var receiver = NewLink(id, allowCompression: true);
        var key = Utilities.GenerateAesKey();
        sender.AesKey = key;
        receiver.AesKey = (byte[])key.Clone();

        var message = ((INetLink)sender).CreateCommand("secret-command");
        message.AddHeader("token", "SUPER-SECRET-MARKER");
        message.Data = TestData.Compressible(2048);

        byte[] bytes = Serialize(sender, message);
        Assert.True((bytes[0] & (byte)NetMessage.MessageFlags.EncryptedAes) != 0);
        Assert.True((bytes[0] & (byte)NetMessage.MessageFlags.Compressed) != 0);
        Assert.False(TestData.ContainsSequence(bytes, Encoding.UTF8.GetBytes("SUPER-SECRET-MARKER")));
        Assert.False(TestData.ContainsSequence(bytes, Encoding.UTF8.GetBytes("secret-command")));

        var decoded = Deserialize(receiver, bytes);
        Assert.True(decoded.IsEncrypted);
        Assert.True(decoded.IsCompressed);
        Assert.Equal("secret-command", decoded.GetCommand());
        Assert.Equal("SUPER-SECRET-MARKER", decoded.GetHeader("token"));
        Assert.Equal(message.Data, decoded.Data);
    }

    [Fact]
    public void Binary_WithAesEncryption_UsesFreshIvForEveryMessage()
    {
        using var sender = NewLink(Guid.NewGuid());
        using var receiver = NewLink(Guid.NewGuid());
        var key = Utilities.GenerateAesKey();
        sender.AesKey = key;
        receiver.AesKey = (byte[])key.Clone();

        var message = ((INetLink)sender).CreateCommand("same-plaintext");
        message.Data = TestData.Random(512, seed: 99);

        byte[] first = Serialize(sender, message);
        byte[] second = Serialize(sender, message);

        Assert.NotEqual(first, second);
        Assert.Equal(message.Data, Deserialize(receiver, first).Data);
        Assert.Equal(message.Data, Deserialize(receiver, second).Data);
    }

    [Fact]
    public void Binary_WithRsaEncryption_IsOpaqueOnTheWireAndRoundTripsAcrossChunks()
    {
        var id = Guid.NewGuid();
        using var sender = NewLink(id);
        using var receiver = NewLink(id);
        using var rsa = RSA.Create(2048);

        sender.PublicKeyRsa = rsa;
        receiver.PrivateKeyRsa = rsa;

        var message = ((INetLink)sender).CreateQuery("rsa-query");
        message.AddHeader("token", "RSA-SECRET-MARKER");
        // 500 bytes forces multiple RSA/OAEP chunks for a 2048-bit key.
        message.Data = TestData.Random(500);

        byte[] bytes = Serialize(sender, message);
        Assert.True((bytes[0] & (byte)NetMessage.MessageFlags.EncryptedRsa) != 0);
        Assert.False(TestData.ContainsSequence(bytes, Encoding.UTF8.GetBytes("RSA-SECRET-MARKER")));

        var decoded = Deserialize(receiver, bytes);
        Assert.True(decoded.IsEncrypted);
        Assert.Equal("rsa-query", decoded.GetQuery());
        Assert.Equal("RSA-SECRET-MARKER", decoded.GetHeader("token"));
        Assert.Equal(message.Data, decoded.Data);
        Assert.Equal(message.QueryId, decoded.QueryId);
    }

    [Fact]
    public void Text_RoundTrip_PreservesHeadersPayloadQueryIdAndResponseFlag()
    {
        var id = Guid.NewGuid();
        using var sender = NewLink(id);
        using var receiver = NewLink(id);

        var query = ((INetLink)sender).CreateQuery("text-query");
        query.AddHeader("alpha", "one");
        query.Data = new byte[] { 0, 1, 2, 128, 255 };

        var decodedQuery = NetMessage.DeSerializeText(new ArraySegment<byte>(query.SerializeText(sender)), receiver);
        Assert.Equal("text-query", decodedQuery.GetQuery());
        Assert.Equal("one", decodedQuery.GetHeader("alpha"));
        Assert.Equal(query.Data, decodedQuery.Data);
        Assert.Equal(query.QueryId, decodedQuery.QueryId);
        Assert.False(decodedQuery.IsQueryResponse);

        var response = ((INetLink)sender).CreateResponse(query, valid: false, "text-fail");
        response.Data = Encoding.UTF8.GetBytes("response-payload");
        var decodedResponse = NetMessage.DeSerializeText(new ArraySegment<byte>(response.SerializeText(sender)), receiver);
        Assert.True(decodedResponse.IsQueryResponse);
        Assert.Equal("text-fail", decodedResponse.GetResponse());
        Assert.False(decodedResponse.IsValid);
        Assert.Equal(query.QueryId, decodedResponse.QueryId);
        Assert.Equal(response.Data, decodedResponse.Data);
    }

    [Fact]
    public void Text_Deserialize_AcceptsExternalClientFormatWithObjectHeaders()
    {
        using var receiver = NewLink(Guid.NewGuid());
        var queryId = Guid.NewGuid();
        string json = $$"""
            {
              "Headers": { "query": "from-js", "custom": "value" },
              "Data": "AQID",
              "QueryId": "{{queryId}}",
              "IsQueryResponse": false
            }
            """;

        var decoded = NetMessage.DeSerializeText(
            new ArraySegment<byte>(Encoding.UTF8.GetBytes(json)), receiver);

        Assert.Equal("from-js", decoded.GetQuery());
        Assert.Equal("value", decoded.GetHeader("custom"));
        Assert.Equal(new byte[] { 1, 2, 3 }, decoded.Data);
        Assert.Equal(queryId, decoded.QueryId);
        Assert.False(decoded.IsQueryResponse);
    }

    [Fact]
    public void Text_Serialize_WritesHeadersAsJsonStringForExternalClients()
    {
        using var sender = NewLink(Guid.NewGuid());
        var command = ((INetLink)sender).CreateCommand("browser-compatible");

        string json = Encoding.UTF8.GetString(command.SerializeText(sender));
        using var document = System.Text.Json.JsonDocument.Parse(json);
        var headersElement = document.RootElement.GetProperty("Headers");

        // JavaScript/Python example clients call JSON.parse(msg.Headers) / json.loads(msg['Headers']).
        Assert.Equal(System.Text.Json.JsonValueKind.String, headersElement.ValueKind);
        using var headers = System.Text.Json.JsonDocument.Parse(headersElement.GetString()!);
        Assert.Equal("browser-compatible", headers.RootElement.GetProperty("command").GetString());
        Assert.False(document.RootElement.TryGetProperty("IsQueryResponse", out _));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(2)]
    public void Binary_Deserialize_RejectsMalformedInput(byte flagsAndGarbage)
    {
        using var receiver = NewLink(Guid.NewGuid());
        byte[] malformed = flagsAndGarbage == 0
            ? new byte[] { 0, 0xFF, 0xFF, 0xFF }
            : new byte[] { flagsAndGarbage, 0xDE, 0xAD, 0xBE, 0xEF };

        Assert.Throws<InvalidDataException>(() =>
            NetMessage.InternalDeSerializeBinary(new ArraySegment<byte>(malformed), receiver));
    }

    [Fact]
    public void Binary_Deserialize_RejectsOversizedNestedDataLength()
    {
        using var receiver = NewLink(Guid.NewGuid());
        using var stream = new MemoryStream();
        using (var writer = new BinaryWriter(stream, Encoding.UTF8, leaveOpen: true))
        {
            writer.Write7BitEncodedInt(0);
            writer.Write7BitEncodedInt(int.MaxValue);
        }

        byte[] malformed = new byte[] { 0 }.Concat(stream.ToArray()).ToArray();
        Assert.Throws<InvalidDataException>(() =>
            NetMessage.InternalDeSerializeBinary(new ArraySegment<byte>(malformed), receiver));
    }

    [Fact]
    public void Binary_Deserialize_EnforcesDecompressedMessageLimit()
    {
        using var sender = NewLink(Guid.NewGuid());
        using var receiver = NewLink(Guid.NewGuid());
        receiver.MaxIncomingMessageSize = 1024;
        var message = ((INetLink)sender).CreateCommand("compression-bomb");
        message.Data = TestData.Compressible(4096);

        byte[] bytes = Serialize(sender, message);
        Assert.True(bytes.Length < receiver.MaxIncomingMessageSize);
        Assert.Throws<InvalidDataException>(() => Deserialize(receiver, bytes));
    }

    [Fact]
    public void Binary_Deserialize_RejectsOversizedAesPlaintextLength()
    {
        using var sender = NewLink(Guid.NewGuid());
        using var receiver = NewLink(Guid.NewGuid());
        var key = Utilities.GenerateAesKey();
        sender.AesKey = key;
        receiver.AesKey = (byte[])key.Clone();
        receiver.MaxIncomingMessageSize = 1024;
        var message = ((INetLink)sender).CreateCommand("aes-length");

        byte[] bytes = Serialize(sender, message);
        BitConverter.GetBytes(receiver.MaxIncomingMessageSize + 1).CopyTo(bytes, 17);

        Assert.Throws<InvalidDataException>(() => Deserialize(receiver, bytes));
    }

    [Fact]
    public void Binary_Deserialize_EmptyData_ThrowsArgumentException()
    {
        using var receiver = NewLink(Guid.NewGuid());
        Assert.Throws<ArgumentException>(() =>
            NetMessage.InternalDeSerializeBinary(new ArraySegment<byte>(Array.Empty<byte>()), receiver));
    }

    [Fact]
    public void Binary_Deserialize_RsaEncryptedWithoutPrivateKey_ThrowsInvalidDataException()
    {
        using var receiver = NewLink(Guid.NewGuid());
        byte[] encrypted = { (byte)NetMessage.MessageFlags.EncryptedRsa, 1, 2, 3 };

        var ex = Assert.Throws<InvalidDataException>(() =>
            NetMessage.InternalDeSerializeBinary(new ArraySegment<byte>(encrypted), receiver));
        Assert.Contains("no RSA key provided", ex.Message);
    }
}
