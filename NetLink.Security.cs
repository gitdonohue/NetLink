// SPDX-License-Identifier: MIT

using System.Formats.Asn1;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace NetLink;

public static partial class Utilities
{
    internal static bool CanSign(X509Certificate2 certificate)
    {
        using RSA? rsa = certificate.GetRSAPrivateKey();
        if (rsa != null) return true;
        using ECDsa? ecdsa = certificate.GetECDsaPrivateKey();
        return ecdsa != null;
    }

    internal static byte[] SignHandshakeTranscript(X509Certificate2 certificate, byte[] transcript)
    {
        using RSA? rsa = certificate.GetRSAPrivateKey();
        if (rsa != null)
        {
            return rsa.SignData(transcript, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
        }

        using ECDsa? ecdsa = certificate.GetECDsaPrivateKey();
        if (ecdsa != null)
        {
            return ecdsa.SignData(transcript, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
        }

        throw new InvalidOperationException("Certificate does not contain a usable RSA or ECDSA private key.");
    }

    internal static bool VerifyHandshakeSignature(X509Certificate2 certificate, byte[] transcript, byte[] signature)
    {
        try
        {
            using RSA? rsa = certificate.GetRSAPublicKey();
            if (rsa != null)
            {
                return rsa.VerifyData(transcript, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
            }

            using ECDsa? ecdsa = certificate.GetECDsaPublicKey();
            if (ecdsa != null)
            {
                return ecdsa.VerifyData(transcript, signature, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
            }
        }
        catch (CryptographicException)
        {
            return false;
        }

        return false;
    }

    internal static byte[] ExportEcdhPublicKey(ECDiffieHellman ecdh) => ecdh.ExportSubjectPublicKeyInfo();

    internal static ECDiffieHellman ImportEcdhPublicKey(byte[] publicKey)
    {
        ECDiffieHellman ecdh = ECDiffieHellman.Create();
        ecdh.ImportSubjectPublicKeyInfo(publicKey, out _);
        return ecdh;
    }

    internal static X509Certificate2 LoadPublicCertificate(byte[] der)
    {
        return X509CertificateLoader.LoadCertificate(der);
    }

    internal static bool ValidateCertificate(
        X509Certificate2 certificate,
        X509Certificate2? pinnedCertificate,
        Func<X509Certificate2, bool>? validator,
        string? hostname,
        bool validateHostname,
        bool acceptAnyUntrusted = false)
    {
        if (pinnedCertificate != null)
        {
            byte[] expected = SHA256.HashData(pinnedCertificate.RawData);
            byte[] actual = SHA256.HashData(certificate.RawData);
            return CryptographicOperations.FixedTimeEquals(expected, actual);
        }

        if (validator != null)
        {
            try
            {
                return validator(certificate);
            }
            catch
            {
                return false;
            }
        }

        if (acceptAnyUntrusted)
        {
            return true;
        }

        try
        {
            using X509Chain chain = new();
            chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
            chain.ChainPolicy.VerificationFlags = X509VerificationFlags.NoFlag;
            if (!chain.Build(certificate)) return false;
        }
        catch (CryptographicException)
        {
            return false;
        }

        if (!validateHostname || string.IsNullOrWhiteSpace(hostname) || hostname == ".")
        {
            return true;
        }

        return MatchesHostname(certificate, hostname);
    }

    internal static X509Certificate2 CreateEphemeralSelfSignedCertificate(string? serverName)
    {
        using RSA rsa = RSA.Create(2048);
        CertificateRequest request = new(
            "CN=NetLinkEphemeralServer",
            rsa,
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, false));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(
            X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment,
            critical: false));

        SubjectAlternativeNameBuilder san = new();
        san.AddDnsName("localhost");
        string machineName = Dns.GetHostName();
        if (!string.IsNullOrWhiteSpace(machineName)) san.AddDnsName(machineName);
        if (!string.IsNullOrWhiteSpace(serverName) && serverName != "auto" && serverName != ".")
        {
            if (IPAddress.TryParse(serverName, out IPAddress? ip))
            {
                san.AddIpAddress(ip);
            }
            else
            {
                try { san.AddDnsName(serverName); }
                catch (ArgumentException) { }
            }
        }
        san.AddIpAddress(IPAddress.Loopback);
        request.CertificateExtensions.Add(san.Build());

        using X509Certificate2 ephemeral = request.CreateSelfSigned(
            DateTimeOffset.UtcNow.AddMinutes(-5),
            DateTimeOffset.UtcNow.AddYears(1));
        byte[] pfx = ephemeral.Export(X509ContentType.Pfx);
        return X509CertificateLoader.LoadPkcs12(
            pfx,
            password: null,
            X509KeyStorageFlags.Exportable | X509KeyStorageFlags.EphemeralKeySet);
    }

    internal static X509Certificate2? ResolveServerCertificate(
        X509Certificate2? configuredCertificate,
        bool useEphemeralSelfSignedCertificate,
        ref X509Certificate2? ephemeralCache,
        object gate,
        string? serverName)
    {
        if (configuredCertificate != null) return configuredCertificate;
        if (!useEphemeralSelfSignedCertificate) return null;
        lock (gate)
        {
            ephemeralCache ??= CreateEphemeralSelfSignedCertificate(serverName);
            return ephemeralCache;
        }
    }

    private static bool MatchesHostname(X509Certificate2 certificate, string hostname)
    {
        if (IPAddress.TryParse(hostname, out IPAddress? expectedIp))
        {
            bool hasIpSan = false;
            foreach (X509Extension extension in certificate.Extensions)
            {
                if (extension.Oid?.Value != "2.5.29.17") continue;
                AsnReader sequence = new AsnReader(extension.RawData, AsnEncodingRules.DER).ReadSequence();
                while (sequence.HasData)
                {
                    Asn1Tag tag = sequence.PeekTag();
                    if (tag.TagClass == TagClass.ContextSpecific && tag.TagValue == 7)
                    {
                        hasIpSan = true;
                        byte[] ipBytes = sequence.ReadOctetString(new Asn1Tag(TagClass.ContextSpecific, 7));
                        if (ipBytes.AsSpan().SequenceEqual(expectedIp.GetAddressBytes())) return true;
                    }
                    else
                    {
                        sequence.ReadEncodedValue();
                    }
                }
            }
            return !hasIpSan && IPAddress.TryParse(certificate.GetNameInfo(X509NameType.SimpleName, false), out IPAddress? subjectIp)
                && expectedIp.Equals(subjectIp);
        }

        string target = hostname.TrimEnd('.').ToLowerInvariant();
        bool hasDnsSan = false;
        foreach (X509Extension extension in certificate.Extensions)
        {
            if (extension.Oid?.Value != "2.5.29.17") continue;
            AsnReader sequence = new AsnReader(extension.RawData, AsnEncodingRules.DER).ReadSequence();
            while (sequence.HasData)
            {
                Asn1Tag tag = sequence.PeekTag();
                if (tag.TagClass == TagClass.ContextSpecific && tag.TagValue == 2)
                {
                    hasDnsSan = true;
                    string dnsName = sequence.ReadCharacterString(
                        UniversalTagNumber.IA5String,
                        new Asn1Tag(TagClass.ContextSpecific, 2));
                    if (MatchDnsPattern(dnsName, target)) return true;
                }
                else
                {
                    sequence.ReadEncodedValue();
                }
            }
        }

        if (hasDnsSan) return false;
        string commonName = certificate.GetNameInfo(X509NameType.SimpleName, false);
        return MatchDnsPattern(commonName, target);
    }

    private static bool MatchDnsPattern(string pattern, string target)
    {
        pattern = pattern.TrimEnd('.').ToLowerInvariant();
        if (pattern == target) return true;
        if (!pattern.StartsWith("*.", StringComparison.Ordinal)) return false;
        string suffix = pattern.Substring(1);
        if (!target.EndsWith(suffix, StringComparison.Ordinal)) return false;
        int prefixLength = target.Length - suffix.Length;
        return prefixLength > 0 && target.AsSpan(0, prefixLength).IndexOf('.') < 0;
    }
}
