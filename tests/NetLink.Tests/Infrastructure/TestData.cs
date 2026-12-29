using System.Text;

namespace NetLink.Tests.Infrastructure;

internal static class TestData
{
    public static byte[] Random(int length, int seed = 12345)
    {
        var data = new byte[length];
        new Random(seed).NextBytes(data);
        return data;
    }

    public static byte[] Compressible(int length)
    {
        const string pattern = "NetLink test payload 0123456789 ";
        var data = new byte[length];
        var patternBytes = Encoding.UTF8.GetBytes(pattern);
        for (int i = 0; i < length; i++)
        {
            data[i] = patternBytes[i % patternBytes.Length];
        }
        return data;
    }

    public static bool ContainsSequence(byte[] haystack, byte[] needle)
    {
        if (needle.Length == 0)
        {
            return true;
        }

        for (int i = 0; i <= haystack.Length - needle.Length; i++)
        {
            bool match = true;
            for (int j = 0; j < needle.Length; j++)
            {
                if (haystack[i + j] != needle[j])
                {
                    match = false;
                    break;
                }
            }
            if (match)
            {
                return true;
            }
        }

        return false;
    }
}
