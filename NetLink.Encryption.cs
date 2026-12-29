// SPDX-License-Identifier: MIT

// To create a certificate which includes a private key:
// openssl req -x509 -newkey rsa:2048 -keyout key.pem -out cert.pem -sha256 -days 900 -nodes
// openssl pkcs12 -inkey key.pem -in cert.pem -export -out NetLinkServer.pfx
// Note: If you have Git installed, you can typically find openssl.exe here:
//       "c:\Program Files\Git\usr\bin\openssl.exe"
// Or
// https://certificatetools.com/

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace NetLink;

public static partial class Utilities
{
    internal static byte[] EncryptData(ArraySegment<byte> data, RSA encryptionKey)
    {
        MemoryStream memoryStream = new();
        BinaryWriter binaryWriter = new(memoryStream);
        int blockSize = encryptionKey.KeySize / 8 - 2 * 256 / 8 - 2;
        foreach (var chunk in EnumerateChunks(data, blockSize))
        {
            var chunkBuffer = ToArray(chunk);
            var outbuff = encryptionKey.Encrypt(chunkBuffer, RSAEncryptionPadding.OaepSHA256);
            binaryWriter.Write7BitEncodedInt(outbuff.Length);
            binaryWriter.Write(outbuff);
        }
        return memoryStream.ToArray();
    }

    internal static byte[] DecryptData(ArraySegment<byte> data, RSA decryptionKey, int? maxMessageSize = null)
    {
        int maxBytes = maxMessageSize ?? NetMessage.MaxMessageSize;
        MemoryStream memoryStream = new();
        BinaryWriter binaryWriter = new(memoryStream);
        BinaryReader binaryReader = new(new MemoryStream(data.Array!, data.Offset, data.Count));
        int expectedBlockLength = decryptionKey.KeySize / 8;

        while (binaryReader.BaseStream.Position < binaryReader.BaseStream.Length)
        {
            int blockLength = binaryReader.Read7BitEncodedInt();
            if (blockLength != expectedBlockLength)
            {
                throw new InvalidDataException($"Invalid RSA block length: {blockLength}.");
            }
            var e = binaryReader.ReadBytesExactly(blockLength, maxBytes);
            var d = decryptionKey.Decrypt(e, RSAEncryptionPadding.OaepSHA256);
            if (memoryStream.Length + d.Length > maxBytes)
            {
                throw new InvalidDataException($"Decrypted message exceeded the {maxBytes} byte limit.");
            }
            binaryWriter.Write(d);
        }

        return memoryStream.ToArray();
    }

    internal static byte[] EncryptData(ArraySegment<byte> data, byte[] key, byte[] iv)
    {
        using Aes aes = Aes.Create();
        aes.Key = key;
        aes.IV = iv;
        using ICryptoTransform encryptor = aes.CreateEncryptor();
        byte[] ciphertext = EncryptData(data, encryptor);
        byte[] encrypted = new byte[iv.Length + ciphertext.Length];
        Buffer.BlockCopy(iv, 0, encrypted, 0, iv.Length);
        Buffer.BlockCopy(ciphertext, 0, encrypted, iv.Length, ciphertext.Length);
        return encrypted;
    }

    internal static byte[] DecryptData(ArraySegment<byte> data, byte[] key, int? maxMessageSize = null)
    {
        if (data.Count < 16)
        {
            throw new ArgumentException("Encrypted data too short.");
        }

        byte[] iv = new byte[16];
        Buffer.BlockCopy(data.Array!, data.Offset, iv, 0, iv.Length);
        using Aes aes = Aes.Create();
        aes.Key = key;
        aes.IV = iv;
        using ICryptoTransform decryptor = aes.CreateDecryptor();
        var ciphertext = new ArraySegment<byte>(data.Array!, data.Offset + iv.Length, data.Count - iv.Length);
        return DecryptData(ciphertext, decryptor, maxMessageSize);
    }

    internal static byte[] EncryptData(ArraySegment<byte> data, ICryptoTransform encryptor)
    {
        MemoryStream memoryStream = new();
        BinaryWriter binaryWriter = new(memoryStream);
        binaryWriter.Write(data.Count); // write unencrypted length
        using (MemoryStream msEncrypt = new MemoryStream())
        {
            using CryptoStream csEncrypt = new CryptoStream(msEncrypt, encryptor, CryptoStreamMode.Write);
            using (BinaryWriter bw = new BinaryWriter(csEncrypt))
            {
                bw.Write(data);
            }

            var encryptedBuffer = msEncrypt.ToArray();
            binaryWriter.Write(encryptedBuffer);
        }
        binaryWriter.Flush();
        return memoryStream.ToArray();
    }

    internal static byte[] DecryptData(ArraySegment<byte> data, ICryptoTransform decryptor, int? maxMessageSize = null)
    {
        if (data.Count < 4) throw new InvalidDataException("Encrypted data too short.");

        int maxBytes = maxMessageSize ?? NetMessage.MaxMessageSize;
        BinaryReader binaryReader = new(new MemoryStream(data.Array!, data.Offset, 4));
        int decryptedLength = binaryReader.ReadInt32();
        if (decryptedLength < 0 || decryptedLength > maxBytes || decryptedLength > data.Count - 4)
        {
            throw new InvalidDataException($"Invalid decrypted data length: {decryptedLength}.");
        }

        using (MemoryStream msDecrypt = new MemoryStream(data.Array!, data.Offset +4, data.Count - 4))
        {
            using (CryptoStream csDecrypt = new CryptoStream(msDecrypt, decryptor, CryptoStreamMode.Read))
            {
                using (BinaryReader srDecrypt = new BinaryReader(csDecrypt))
                {
                    var buffer = new byte[decryptedLength];
                    int offset = 0;
                    int total = decryptedLength;
                    while (total > 0)
                    {
                        int n = srDecrypt.Read(buffer, offset, total);
                        if (n <= 0) throw new InvalidDataException("Decrypted data was truncated.");
                        total -= n;
                        offset += n;
                    }
                    return buffer;
                }
            }
        }
    }

    private static readonly Dictionary<string, X509Certificate2?> CertificateCache = new();
    private static readonly object CertificateCacheLock = new();
    public static X509Certificate2? GetCertificate(string certificateName)
    {
        lock (CertificateCacheLock)
        {
            // Retreive from cache
            if (CertificateCache.TryGetValue(certificateName, out X509Certificate2? cert)) { return cert; }

            var localStores = new List<StoreLocation>() { StoreLocation.LocalMachine, StoreLocation.CurrentUser };
            foreach (var storeLocation in localStores)
            {
                using var certificateStore = new X509Store(storeLocation);
                certificateStore.Open(OpenFlags.ReadOnly);
                cert = certificateStore.Certificates.LastOrDefault(x => x.Issuer == certificateName
                    || x.Issuer.Split(',').Any(x => x.Trim() == $"CN={certificateName}"));
                if (cert != null) break;
            }

            // Validate private key
            if (cert != null)
            {
                try
                {
                    using var privateKey = cert.GetRSAPrivateKey();
                    if (privateKey == null)
                    {
                        throw new ArgumentException($"The certificate does not contain a valid RSA private key (or not running with sufficient priviledges).");
                    }
                }
                catch (ArgumentException)
                {
                    throw;
                }
                catch (Exception)
                {
                    throw new ArgumentException($"The certificate does not contain a valid private key (or not running with sufficient priviledges).");
                }
            }

            CertificateCache.Add(certificateName, cert);
            return cert;
        }
    }

    internal static byte[] EncryptAesGcm(byte[] key, byte[] nonce, byte[] plaintext, byte[] associatedData)
    {
        byte[] output = new byte[plaintext.Length + 16];
        using AesGcm aesGcm = new(key, 16);
        aesGcm.Encrypt(
            nonce,
            plaintext,
            output.AsSpan(0, plaintext.Length),
            output.AsSpan(plaintext.Length, 16),
            associatedData);
        return output;
    }

    internal static byte[] DecryptAesGcm(
        byte[] key,
        byte[] nonce,
        ArraySegment<byte> ciphertextAndTag,
        byte[] associatedData,
        int maxPlaintextSize)
    {
        if (ciphertextAndTag.Count < 16)
        {
            throw new InvalidDataException("Encrypted V2 data is too short.");
        }
        int plaintextLength = ciphertextAndTag.Count - 16;
        if (plaintextLength > maxPlaintextSize)
        {
            throw new InvalidDataException($"Decrypted message exceeded the {maxPlaintextSize} byte limit.");
        }

        byte[] plaintext = new byte[plaintextLength];
        using AesGcm aesGcm = new(key, 16);
        aesGcm.Decrypt(
            nonce,
            ciphertextAndTag.AsSpan(0, plaintextLength),
            ciphertextAndTag.AsSpan(plaintextLength, 16),
            plaintext,
            associatedData);
        return plaintext;
    }

    internal static byte[] GenerateAesKey() => Guid.NewGuid().ToByteArray();

    internal static ICryptoTransform GetAesEncryptor(INetLink link, byte[] key)
    {
        try
        {
            Aes aesAlg = Aes.Create();
            aesAlg.Key = key;
            aesAlg.IV = link.Id.ToByteArray();
            ICryptoTransform encryptor = aesAlg.CreateEncryptor(aesAlg.Key, aesAlg.IV);
            return encryptor;
        }
        catch (Exception e)
        {
            Trace($"Error initializing AES: {e.Message}");
            throw;
        }
    }

    internal static ICryptoTransform GetAesDecryptor(INetLink link, byte[] key)
    {
        try
        {
            Aes aesAlg = Aes.Create();
            aesAlg.Key = key;
            aesAlg.IV = link.Id.ToByteArray();
            ICryptoTransform decryptor = aesAlg.CreateDecryptor(aesAlg.Key, aesAlg.IV);
            return decryptor;
        }
        catch (Exception e)
        {
            Trace($"Error initializing AES: {e.Message}");
            throw;
        }
    }
}
