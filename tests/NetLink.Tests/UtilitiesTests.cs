using System.Security.Cryptography;
using System.Text;
using NetLink.Tests.Infrastructure;
using Xunit;

namespace NetLink.Tests;

public class UtilitiesTests
{
    [Fact]
    public void EnumerateChunks_SplitsDataIntoRequestedChunkSize()
    {
        var data = TestData.Random(250);
        var chunks = Utilities.EnumerateChunks(new ArraySegment<byte>(data), 100).ToList();

        Assert.Equal(3, chunks.Count);
        Assert.Equal(100, chunks[0].Count);
        Assert.Equal(100, chunks[1].Count);
        Assert.Equal(50, chunks[2].Count);
        Assert.Equal(data, chunks.SelectMany(c => Utilities.ToArray(c)).ToArray());
    }

    [Theory]
    [InlineData(0)]
    [InlineData(10)]
    [InlineData(100)]
    public void EnumerateChunks_SegmentAtMostAsLargeAsChunk_IsReturnedUnchanged(int length)
    {
        var data = TestData.Random(length);
        var segment = new ArraySegment<byte>(data);

        var chunks = Utilities.EnumerateChunks(segment, 100).ToList();

        var chunk = Assert.Single(chunks);
        Assert.Equal(segment, chunk);
    }

    [Fact]
    public void ToArray_CopiesOnlyTheSegmentRange()
    {
        byte[] source = { 1, 2, 3, 4, 5 };
        var segment = new ArraySegment<byte>(source, 1, 3);

        Assert.Equal(new byte[] { 2, 3, 4 }, Utilities.ToArray(segment));
    }

    [Theory]
    [InlineData("")]
    [InlineData("hello")]
    [InlineData("héllo 🌍")]
    [InlineData("a string long enough to require a multi-byte 7-bit encoded length prefix when repeated: 012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789")]
    public void Utf8StringBinaryExtensions_RoundTrip(string value)
    {
        using var stream = new MemoryStream();
        using (var writer = new BinaryWriter(stream, Encoding.UTF8, leaveOpen: true))
        {
            writer.WriteUtf8String(value);
        }

        stream.Position = 0;
        using var reader = new BinaryReader(stream);
        Assert.Equal(value, reader.ReadUtf8String());
    }

    [Fact]
    public async Task WithCancellationToken_ReturnsResultWhenTaskCompletesFirst()
    {
        using var cts = new CancellationTokenSource();
        Task<int> source = Task.FromResult(42);

        Assert.Equal(42, await source.WithCancellationToken(cts.Token));
    }

    [Fact]
    public async Task WithCancellationToken_PropagatesSourceException()
    {
        using var cts = new CancellationTokenSource();
        Task<int> source = Task.FromException<int>(new InvalidOperationException("boom"));

        var ex = await Assert.ThrowsAsync<InvalidOperationException>(
            () => source.WithCancellationToken(cts.Token));

        Assert.Equal("boom", ex.Message);
    }

    [Fact]
    public void ReadUtf8String_TruncatedData_ThrowsEndOfStreamException()
    {
        using var ms = new MemoryStream();
        using (var writer = new BinaryWriter(ms, Encoding.UTF8, leaveOpen: true))
        {
            writer.Write7BitEncodedInt(10);
            writer.Write(new byte[] { (byte)'a', (byte)'b' });
        }
        ms.Position = 0;
        using var reader = new BinaryReader(ms);

        Assert.Throws<EndOfStreamException>(() => reader.ReadUtf8String());
    }

    [Fact]
    public async Task WithCancellationToken_ReturnsDefaultWhenTokenIsCancelledFirst()
    {
        using var cts = new CancellationTokenSource();
        var never = new TaskCompletionSource<int>(TaskCreationOptions.RunContinuationsAsynchronously);
        Task<int> pending = never.Task.WithCancellationToken(cts.Token);

        cts.Cancel();

        Assert.Equal(0, await pending.WaitAsync(TimeSpan.FromSeconds(5)));
    }

    [Fact]
    public async Task SemaphoreLock_ReleasesSemaphoreWhenDisposed()
    {
        using var semaphore = new SemaphoreSlim(1, 1);

        using (await Utilities.SemaphoreLock.AcquireLockAsync(semaphore, CancellationToken.None))
        {
            Assert.Equal(0, semaphore.CurrentCount);
        }

        Assert.Equal(1, semaphore.CurrentCount);
        using (Utilities.SemaphoreLock.AcquireLock(semaphore))
        {
            Assert.Equal(0, semaphore.CurrentCount);
        }
        Assert.Equal(1, semaphore.CurrentCount);
    }

    [Fact]
    public async Task SemaphoreLock_AcquireLockAsync_ThrowsWhenCancelled()
    {
        using var semaphore = new SemaphoreSlim(0, 1);
        using var cts = new CancellationTokenSource(TimeSpan.FromMilliseconds(50));

        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => Utilities.SemaphoreLock.AcquireLockAsync(semaphore, cts.Token));
        Assert.Equal(0, semaphore.CurrentCount);
    }

    [Theory]
    [InlineData("127.0.0.1")]
    [InlineData("192.168.10.20")]
    public void GetServerAddress_ReturnsIpLiteralUnchanged(string literal)
    {
        Assert.Equal(literal, Utilities.GetServerAddress(literal).ToString());
    }

    [Fact]
    public void GetServerAddress_ResolvesLocalhostAndAuto()
    {
        Assert.NotNull(Utilities.GetServerAddress("localhost"));
        Assert.NotNull(Utilities.GetServerAddress("auto"));
    }

    [Fact]
    public void GenerateAesKey_ProducesDistinct16ByteKeys()
    {
        byte[] first = Utilities.GenerateAesKey();
        byte[] second = Utilities.GenerateAesKey();

        Assert.Equal(16, first.Length);
        Assert.Equal(16, second.Length);
        Assert.NotEqual(first, second);
    }

    [Fact]
    public void AesEncryptDecrypt_RoundTrips()
    {
        using var link = new NetLinkSocket("127.0.0.1", 0);
        byte[] key = Utilities.GenerateAesKey();
        byte[] plaintext = TestData.Random(1024);

        byte[] encrypted = Utilities.EncryptData(new ArraySegment<byte>(plaintext), Utilities.GetAesEncryptor(link, key));
        Assert.NotEqual(plaintext, encrypted);

        byte[] decrypted = Utilities.DecryptData(new ArraySegment<byte>(encrypted), Utilities.GetAesDecryptor(link, key));
        Assert.Equal(plaintext, decrypted);
    }

    [Fact]
    public void RsaEncryptDecrypt_RoundTripsAcrossMultipleBlocks()
    {
        using var rsa = RSA.Create(2048);
        byte[] plaintext = TestData.Random(1000);

        byte[] encrypted = Utilities.EncryptData(new ArraySegment<byte>(plaintext), rsa);
        Assert.NotEqual(plaintext, encrypted);

        byte[] decrypted = Utilities.DecryptData(new ArraySegment<byte>(encrypted), rsa);
        Assert.Equal(plaintext, decrypted);
    }
}
