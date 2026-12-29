namespace NetLink.Tests.Infrastructure;

public sealed record TransportEndpoint(TransportKind Kind, string Host, int Port, string PipeName)
{
    public static TransportEndpoint Allocate(TransportKind kind) => kind switch
    {
        TransportKind.Socket => new TransportEndpoint(kind, "127.0.0.1", PortPicker.GetFreePort(), string.Empty),
        TransportKind.NamedPipe => new TransportEndpoint(kind, ".", 0, $@"NetLinkTests\{Guid.NewGuid():N}"),
        TransportKind.WebSocketBinary or TransportKind.WebSocketText =>
            new TransportEndpoint(kind, "localhost", PortPicker.GetFreePort(), string.Empty),
        _ => throw new ArgumentOutOfRangeException(nameof(kind), kind, null)
    };

    public override string ToString() => Kind switch
    {
        TransportKind.NamedPipe => $"pipe:{PipeName}",
        _ => $"{Host}:{Port}"
    };
}
