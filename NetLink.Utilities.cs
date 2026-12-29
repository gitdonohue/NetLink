// SPDX-License-Identifier: MIT

using System.Net;

namespace NetLink;

public static partial class Utilities
{
    internal static bool Verbose => INetLink.Verbose;
    [System.Diagnostics.Conditional("DEBUG")] public static void Trace(string msg) { if (Verbose) Console.WriteLine(msg); System.Diagnostics.Debug.WriteLine(msg); }

    public static async Task<T?> WithCancellationToken<T>(this Task<T> source, CancellationToken cancellationToken)
    {
        var cancellationTask = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        using CancellationTokenRegistration registration =
            cancellationToken.Register(() => cancellationTask.TrySetCanceled(cancellationToken));

        _ = await Task.WhenAny(source, cancellationTask.Task);

        if (cancellationToken.IsCancellationRequested)
            return default;
        return await source;
    }

    public static byte[] ToArray(ArraySegment<byte> s) => new ReadOnlySpan<byte>(s.Array, s.Offset, s.Count).ToArray();

    public static IEnumerable<ArraySegment<byte>> EnumerateChunks(ArraySegment<byte> data, int chunkSize)
    {
        if (chunkSize <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(chunkSize), "Chunk size must be positive.");
        }

        if (data.Count <= chunkSize)
        {
            yield return data;
            yield break;
        }

        byte[] dataBuffer = data.Array!;
        int end = data.Offset + data.Count;
        int offset = data.Offset;
        while (offset < end)
        {
            int count = Math.Min(chunkSize, end - offset);
            yield return new ArraySegment<byte>(dataBuffer, offset, count);
            offset += count;
        }
    }

    public static IPAddress GetServerAddress(string serverName)
    {
        if (!IPAddress.TryParse(serverName, out var serverAddr)) // 1st try for server explicitly set as www.xxx.yyy.zzz
        {
            if (serverName == "auto")
            {
                string hostName = Dns.GetHostName();
                var machineIPs = Dns.GetHostEntry(hostName, System.Net.Sockets.AddressFamily.InterNetwork).AddressList;
                if (machineIPs == null) throw new InvalidOperationException($"Hostname {serverName} not valid.");
                serverAddr = machineIPs.First();
            }
            else
            {
                var localAddresses = Dns.GetHostEntry(serverName);
                if (localAddresses == null) throw new InvalidOperationException($"Hostname {serverName} not valid.");
                serverAddr = localAddresses.AddressList.First();
            }
        }
        return serverAddr;
    }

    internal static byte[] ReadBytesExactly(this BinaryReader reader, int count, int maxCount)
    {
        if (count < 0 || count > maxCount)
        {
            throw new InvalidDataException($"Invalid data length: {count}.");
        }
        if (reader.BaseStream.CanSeek && count > reader.BaseStream.Length - reader.BaseStream.Position)
        {
            throw new EndOfStreamException("Unexpected end of stream while reading data.");
        }

        byte[] buffer = reader.ReadBytes(count);
        if (buffer.Length != count)
        {
            throw new EndOfStreamException("Unexpected end of stream while reading data.");
        }
        return buffer;
    }

    internal static string ReadUtf8String(this BinaryReader reader, int? maxStringLength = null)
    {
        int len = reader.Read7BitEncodedInt();
        byte[] buffer = reader.ReadBytesExactly(len, maxStringLength ?? NetMessage.MaxMessageSize);
        return System.Text.Encoding.UTF8.GetString(buffer);
    }

    internal static void WriteUtf8String(this BinaryWriter writer, string s)
    {
        byte[] buffer = System.Text.Encoding.UTF8.GetBytes(s);
        writer.Write7BitEncodedInt(buffer.Length);
        writer.Write(buffer);
    }

    internal static void CopyToBounded(Stream source, Stream destination, int maxBytes)
    {
        byte[] buffer = new byte[81920];
        long total = 0;
        while (true)
        {
            int read = source.Read(buffer, 0, buffer.Length);
            if (read <= 0) return;
            if (total + read > maxBytes)
            {
                throw new InvalidDataException($"Decompressed message exceeded the {maxBytes} byte limit.");
            }
            destination.Write(buffer, 0, read);
            total += read;
        }
    }

    // Helper method to avoid having to use try finally blocks to lock the semaphore
    public sealed class SemaphoreLock : IDisposable
    {
        public bool Verbose { get; set; } = false;
        [System.Diagnostics.Conditional("DEBUG")] private void Trace(string msg) { if (Verbose) Utilities.Trace(msg); }

        public static IDisposable AcquireLock(SemaphoreSlim semaphore, CancellationToken ct = default)
        {
            var semaphoreAutoReleaseLock = new SemaphoreLock(semaphore);
            semaphoreAutoReleaseLock.Wait(ct);
            return semaphoreAutoReleaseLock;
        }

        public static async Task<IDisposable> AcquireLockAsync(SemaphoreSlim semaphore, CancellationToken ct, string debugName = "")
        {
            var semaphoreAutoReleaseLock = new SemaphoreLock(semaphore, debugName);
            await semaphoreAutoReleaseLock.WaitAsync(ct);
            if (ct.IsCancellationRequested)
            {
                // The semaphore was acquired before cancellation was observed; release it before throwing.
                semaphoreAutoReleaseLock.Dispose();
                throw new OperationCanceledException(ct);
            }
            return semaphoreAutoReleaseLock;
        }

        readonly SemaphoreSlim Semaphore;
        readonly bool WasBusy;
        readonly string Name = "";

        private SemaphoreLock(SemaphoreSlim semaphore, string? debugName = null)
        {
            Semaphore = semaphore;
            Name = debugName ?? string.Empty;
            WasBusy = semaphore.CurrentCount == 0;
            if (Verbose)
            {
                if (WasBusy) { Trace($"{Name} Semaphore busy..."); }
            }
        }

        private void Wait(CancellationToken ct)
        {
            Semaphore.Wait(ct);
            if (WasBusy) { Trace($"{Name} Semaphore wait complete."); }
        }

        private async Task WaitAsync(CancellationToken ct)
        {
            await Semaphore.WaitAsync(ct);
            if (WasBusy) { Trace($"{Name} Semaphore wait complete."); }
        }

        public void Dispose()
        {
            if (Verbose && WasBusy) Trace($"{Name} Semaphore Released.");
            Semaphore.Release();
        }
    }
}
