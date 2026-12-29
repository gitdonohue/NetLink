namespace NetLink.Tests.Infrastructure;

public enum TransportKind
{
    Socket,
    NamedPipe,
    WebSocketBinary,
    WebSocketText
}

public static class TransportKindExtensions
{
    public static bool UsesHttpListener(this TransportKind kind) =>
        kind is TransportKind.WebSocketBinary or TransportKind.WebSocketText;

    public static bool UsesTextEncoding(this TransportKind kind) =>
        kind == TransportKind.WebSocketText;

    public static string ExpectedTransportName(this TransportKind kind) => kind switch
    {
        TransportKind.Socket => "Socket",
        TransportKind.NamedPipe => "NamedPipe",
        TransportKind.WebSocketBinary or TransportKind.WebSocketText => "WebSocket",
        _ => throw new ArgumentOutOfRangeException(nameof(kind), kind, null)
    };
}
