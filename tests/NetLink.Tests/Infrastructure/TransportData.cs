namespace NetLink.Tests.Infrastructure;

public static class TransportData
{
    public static IEnumerable<object[]> All => Available(
        TransportKind.Socket,
        TransportKind.NamedPipe,
        TransportKind.WebSocketBinary,
        TransportKind.WebSocketText);

    public static IEnumerable<object[]> Binary => Available(
        TransportKind.Socket,
        TransportKind.NamedPipe,
        TransportKind.WebSocketBinary);

    private static IEnumerable<object[]> Available(params TransportKind[] kinds)
    {
        foreach (var kind in kinds)
        {
            if (kind == TransportKind.NamedPipe && !OperatingSystem.IsWindows())
            {
                continue;
            }
            yield return new object[] { kind };
        }
    }
}
