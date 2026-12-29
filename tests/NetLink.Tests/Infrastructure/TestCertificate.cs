using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace NetLink.Tests.Infrastructure;

internal static class TestCertificate
{
    /// <summary>
    /// Creates a self-signed RSA certificate (with private key) usable by NetLink's
    /// XML-based key exchange, without touching the machine certificate store.
    /// </summary>
    public static X509Certificate2 Create(string commonName)
    {
        using var rsa = RSA.Create(2048);
        var request = new CertificateRequest(
            $"CN={commonName}",
            rsa,
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1);

        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, false));

        using var ephemeral = request.CreateSelfSigned(
            DateTimeOffset.UtcNow.AddDays(-1),
            DateTimeOffset.UtcNow.AddDays(30));

        // Round-trip through PKCS#12 so the returned certificate owns a usable private key.
        byte[] pfx = ephemeral.Export(X509ContentType.Pfx);
        return X509CertificateLoader.LoadPkcs12(pfx, password: null, X509KeyStorageFlags.Exportable | X509KeyStorageFlags.EphemeralKeySet);
    }

    /// <summary>
    /// Creates a self-signed ECDSA certificate (no RSA key). NetLink's encryption handshake
    /// relies on RSA, so this exercises the unsupported-certificate path.
    /// </summary>
    public static X509Certificate2 CreateEcdsa(string commonName)
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest(
            $"CN={commonName}",
            ecdsa,
            HashAlgorithmName.SHA256);

        using var ephemeral = request.CreateSelfSigned(
            DateTimeOffset.UtcNow.AddDays(-1),
            DateTimeOffset.UtcNow.AddDays(30));

        byte[] pfx = ephemeral.Export(X509ContentType.Pfx);
        return X509CertificateLoader.LoadPkcs12(pfx, password: null, X509KeyStorageFlags.Exportable | X509KeyStorageFlags.EphemeralKeySet);
    }
}
