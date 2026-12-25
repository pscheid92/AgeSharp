using System.Buffers.Binary;
using System.Text;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Security;

namespace Age.Tests;

/// <summary>SSH private keys built in place, for tests that need one but not a particular one.</summary>
internal static class SshKeys
{
    /// <summary>An unprotected OpenSSH Ed25519 private key, from an all-zero seed.</summary>
    public static string Ed25519Pem() =>
        OpenSshPem(Org.BouncyCastle.Crypto.Utilities.OpenSshPrivateKeyUtilities.EncodePrivateKey(new Ed25519PrivateKeyParameters(new byte[32])));

    /// <summary>An unprotected 2048-bit RSA private key in PKCS#1 PEM.</summary>
    public static string RsaPem()
    {
        using var rsa = System.Security.Cryptography.RSA.Create(2048);
        return rsa.ExportRSAPrivateKeyPem();
    }

    /// <summary>An unprotected 2048-bit RSA private key in PKCS#8 PEM.</summary>
    public static string RsaPkcs8Pem()
    {
        using var rsa = System.Security.Cryptography.RSA.Create(2048);
        return rsa.ExportPkcs8PrivateKeyPem();
    }

    /// <summary>A new RSA key pair, of 2048 bits unless asked otherwise.</summary>
    public static RsaPrivateCrtKeyParameters NewRsaKey(int bits = 2048, long exponent = 65537)
    {
        var generator = new RsaKeyPairGenerator();
        generator.Init(new RsaKeyGenerationParameters(Org.BouncyCastle.Math.BigInteger.ValueOf(exponent), new SecureRandom(), bits, 64));
        return (RsaPrivateCrtKeyParameters)generator.GenerateKeyPair().Private;
    }

    /// <summary>
    /// An odd number of exactly <paramref name="bits"/> bits with no prime factor below 1000:
    /// as large as a test needs, found at once, and one BouncyCastle accepts as an RSA modulus
    /// or prime (it refuses a modulus with a small factor). It is not prime.
    /// </summary>
    public static Org.BouncyCastle.Math.BigInteger NoSmallFactors(int bits)
    {
        var smallPrimes = Enumerable.Range(3, 997).Where(n => Enumerable.Range(2, n - 2).All(d => n % d != 0));
        var product = smallPrimes.Aggregate(Org.BouncyCastle.Math.BigInteger.One, (p, n) => p.Multiply(Org.BouncyCastle.Math.BigInteger.ValueOf(n)));

        var candidate = Org.BouncyCastle.Math.BigInteger.One.ShiftLeft(bits - 1).Add(Org.BouncyCastle.Math.BigInteger.One);
        while (!candidate.Gcd(product).Equals(Org.BouncyCastle.Math.BigInteger.One))
            candidate = candidate.Add(Org.BouncyCastle.Math.BigInteger.Two);

        return candidate;
    }

    /// <summary>A prime of 2048 bits: the modulus of RFC 3526's group 14.</summary>
    public static Org.BouncyCastle.Math.BigInteger Prime2048 => Org.BouncyCastle.Crypto.Agreement.DHStandardGroups.rfc3526_2048.P;

    /// <summary>The <c>authorized_keys</c> line of an RSA key.</summary>
    public static string RsaAuthorizedKey(RsaKeyParameters key, string comment = "test") =>
        $"ssh-rsa {Convert.ToBase64String(RsaPublicWire(key))} {comment}";

    /// <summary>
    /// An unprotected RSA private key in OpenSSH's own format, <c>openssh-key-v1</c>, as
    /// ssh-keygen writes it (PROTOCOL.key).
    /// </summary>
    /// <remarks>
    /// Written here because BouncyCastle cannot: its <c>EncodePrivateKey</c> writes PKCS#1 DER
    /// for an RSA key, which neither OpenSSH nor go-age reads under this label.
    /// <see cref="SshKeysTests"/> checks that ssh-keygen reads what this writes.
    /// </remarks>
    public static string RsaOpenSshPem(RsaPrivateCrtKeyParameters key, string comment = "test")
    {
        var checkValue = new byte[4];
        System.Security.Cryptography.RandomNumberGenerator.Fill(checkValue);

        var section = new MemoryStream();
        section.Write(checkValue);
        section.Write(checkValue);
        WriteString(section, "ssh-rsa"u8);
        WriteMpint(section, key.Modulus);
        WriteMpint(section, key.PublicExponent);
        WriteMpint(section, key.Exponent);
        WriteMpint(section, key.QInv);
        WriteMpint(section, key.P);
        WriteMpint(section, key.Q);
        WriteString(section, Encoding.UTF8.GetBytes(comment));

        // Padded to the cipher's block size, 8 for "none", with 1, 2, 3...
        for (byte pad = 1; section.Length % 8 != 0; pad++)
            section.WriteByte(pad);

        var blob = new MemoryStream();
        blob.Write("openssh-key-v1\0"u8);
        WriteString(blob, "none"u8);
        WriteString(blob, "none"u8);
        WriteString(blob, []);
        WriteUInt32(blob, 1);
        WriteString(blob, RsaPublicWire(key));
        WriteString(blob, section.ToArray());

        return OpenSshPem(blob.ToArray());
    }

    /// <summary>A blob under the OpenSSH label, wrapped at 70 characters as ssh-keygen wraps it.</summary>
    public static string OpenSshPem(byte[] blob)
    {
        var b64 = Convert.ToBase64String(blob);
        var pem = new StringBuilder("-----BEGIN OPENSSH PRIVATE KEY-----\n");

        for (var i = 0; i < b64.Length; i += 70)
            pem.Append(b64.AsSpan(i, Math.Min(70, b64.Length - i))).Append('\n');

        return pem.Append("-----END OPENSSH PRIVATE KEY-----\n").ToString();
    }

    private static byte[] RsaPublicWire(RsaKeyParameters key)
    {
        var wire = new MemoryStream();
        WriteString(wire, "ssh-rsa"u8);
        // A private key's Exponent is d; its public exponent has a name of its own.
        WriteMpint(wire, key is RsaPrivateCrtKeyParameters crt ? crt.PublicExponent : key.Exponent);
        WriteMpint(wire, key.Modulus);
        return wire.ToArray();
    }

    // An mpint (RFC 4251): two's complement, big-endian, with no more bytes than it needs.
    private static void WriteMpint(Stream stream, Org.BouncyCastle.Math.BigInteger value) =>
        WriteString(stream, value.SignValue == 0 ? [] : value.ToByteArray());

    private static void WriteString(Stream stream, ReadOnlySpan<byte> value)
    {
        WriteUInt32(stream, (uint)value.Length);
        stream.Write(value);
    }

    private static void WriteUInt32(Stream stream, uint value)
    {
        Span<byte> bytes = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(bytes, value);
        stream.Write(bytes);
    }
}
