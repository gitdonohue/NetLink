using System.Net;
using System.Net.Sockets;

namespace NetLink.Tests.Infrastructure;

internal static class PortPicker
{
    private static readonly object Gate = new();
    private static readonly HashSet<int> HandedOut = new();

    /// <summary>
    /// Asks the OS for an unused loopback TCP port and remembers it so that parallel tests
    /// never receive the same port twice during a test run.
    /// </summary>
    public static int GetFreePort()
    {
        lock (Gate)
        {
            for (int attempt = 0; attempt < 100; attempt++)
            {
                var listener = new TcpListener(IPAddress.Loopback, 0);
                listener.Start();
                int port = ((IPEndPoint)listener.LocalEndpoint).Port;
                listener.Stop();
                if (HandedOut.Add(port))
                {
                    return port;
                }
            }
        }

        throw new InvalidOperationException("Unable to allocate a free TCP port.");
    }
}
