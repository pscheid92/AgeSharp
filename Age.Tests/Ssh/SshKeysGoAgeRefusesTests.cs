using AgeSharp;
using Org.BouncyCastle.Asn1.Pkcs;
using Org.BouncyCastle.Crypto.Parameters;
using Xunit;
using BigInteger = Org.BouncyCastle.Math.BigInteger;

namespace Age.Tests.Ssh;

/// <summary>
/// SSH private keys that OpenSSH and go-age refuse are refused here too. BouncyCastle and SSH.NET,
/// which read the keys for AgeSharp, let each of these through; the review of 2026-11-30 found
/// them (S9).
/// </summary>
/// <remarks>
/// Each case is checked twice: AgeSharp refuses the key, and so does go-age, when the <c>age</c>
/// CLI is on PATH. That second half keeps the first honest: a rule go-age does not have would
/// show up as a key go-age reads.
/// </remarks>
public class SshKeysGoAgeRefusesTests
{
    public static TheoryData<string, string> KeysGoAgeRefuses()
    {
        var rsa = SshKeys.NewRsaKey();
        var data = new TheoryData<string, string>
        {
            // x/crypto ssh: "ssh: private key unexpected length"; ssh-keygen -y: "invalid format".
            { "an ssh-ed25519 private key field of 32 bytes", Ed25519WithPrivateField(32) },
            { "an ssh-ed25519 private key field of 65 bytes", Ed25519WithPrivateField(65) },

            // x/crypto ssh: "ssh: invalid openssh private key format". BouncyCastle writes an
            // RSA key this way, and reads it back.
            { "PKCS#1 DER under the OpenSSH label", SshKeys.OpenSshPem(Pkcs1(rsa)) },

            // crypto/rsa: "public exponent too large", through x509.ParsePKCS1PrivateKey.
            { "PKCS#1 with a 33-bit exponent", Pkcs1Pem(SshKeys.NewRsaKey(exponent: (1L << 32) + 15)) },

            // crypto/rsa: "invalid CRT exponent" and "invalid CRT coefficient", since Go 1.24.
            { "PKCS#1 with a wrong d mod p-1", Pkcs1Pem(rsa, dp: rsa.DP.Subtract(BigInteger.Two)) },
            { "PKCS#1 with a wrong d mod q-1", Pkcs1Pem(rsa, dq: rsa.DQ.Subtract(BigInteger.Two)) },
            { "PKCS#1 with a wrong q^-1 mod p", Pkcs1Pem(rsa, qInv: rsa.QInv.Add(BigInteger.One).Mod(rsa.P)) },
            { "PKCS#1 with d mod p-1 not below p-1", Pkcs1Pem(rsa, dp: rsa.DP.Add(rsa.P.Subtract(BigInteger.One))) },

            // x/crypto ssh: "ssh: rsa prime too large", in its OpenSSH key parser: primes of at
            // most 8192 bits, so a hostile key cannot make the CRT values costly to compute.
            { "an OpenSSH key with a prime over 8192 bits", SshKeys.RsaOpenSshPem(WithAPrimeOver8192Bits()) },

            // ParsePKCS8PrivateKey reads the PKCS#1 inside with ParsePKCS1PrivateKey.
            { "PKCS#8 with a wrong d mod p-1", Pkcs8Pem(rsa, dp: rsa.DP.Subtract(BigInteger.Two)) },
        };

        return data;
    }

    [Theory]
    [MemberData(nameof(KeysGoAgeRefuses))]
    public void AKeyGoAgeRefuses_IsRefused(string what, string pem)
    {
        Assert.NotEmpty(what);

        Assert.Throws<FormatException>(() => SshIdentity.Parse(pem));
    }

    [SkippableTheory]
    [MemberData(nameof(KeysGoAgeRefuses))]
    public void Interop_AKeyRefusedHere_IsRefusedByGoAge(string what, string pem)
    {
        Skip.IfNot(AgeCli.Available, "age CLI not found on PATH");
        Assert.NotEmpty(what);

        // A file for someone else: a key go-age reads gets as far as "no identity matched",
        // and one it refuses does not get that far.
        var ciphertext = AgeCli.Encrypt("x"u8.ToArray(), armored: false, X25519Identity.Generate().Recipient.ToString());

        var ex = Assert.Throws<InvalidOperationException>(() => AgeCli.Decrypt(pem, ciphertext));

        Assert.DoesNotContain("no identity matched", ex.Message, StringComparison.OrdinalIgnoreCase);
    }

    // The keys ssh-keygen writes, and the ones they are refused beside, are still read: the
    // rules above take away only what go-age refuses.
    [Fact]
    public void TheSameKeysWrittenRight_AreRead()
    {
        var rsa = SshKeys.NewRsaKey();

        Assert.IsType<SshEd25519Identity>(SshIdentity.Parse(Ed25519WithPrivateField(64)));
        Assert.IsType<SshRsaIdentity>(SshIdentity.Parse(SshKeys.RsaOpenSshPem(rsa)));
        Assert.IsType<SshRsaIdentity>(SshIdentity.Parse(Pkcs1Pem(rsa)));
        Assert.IsType<SshRsaIdentity>(SshIdentity.Parse(Pkcs1Pem(SshKeys.NewRsaKey(exponent: int.MaxValue))));
    }

    // An OpenSSH key file states q^-1 mod p and no other CRT value, and Go and OpenSSH ignore
    // it, so a wrong one does not stop the key from being read.
    [Fact]
    public void AnOpenSshKeysWrongCrtCoefficient_IsIgnored_AsGoIgnoresIt()
    {
        var rsa = SshKeys.NewRsaKey();
        var wrong = new RsaPrivateCrtKeyParameters(rsa.Modulus, rsa.PublicExponent, rsa.Exponent, rsa.P, rsa.Q,
            rsa.DP, rsa.DQ, rsa.QInv.Add(BigInteger.One).Mod(rsa.P));

        using var identity = Assert.IsType<SshRsaIdentity>(SshIdentity.Parse(SshKeys.RsaOpenSshPem(wrong)));
        var ciphertext = new Recipients(Recipients.ParseOne(SshKeys.RsaAuthorizedKey(rsa))).Encrypt("x"u8.ToArray());

        Assert.Equal("x"u8.ToArray(), new Identities(identity).Decrypt(ciphertext));
    }

    // The 33-bit exponent is refused only where Go refuses it: an OpenSSH key file has the ssh
    // package's 24-bit limit, and a PKCS#1 key crypto/rsa's 31-bit one.
    [Fact]
    public void ThePkcs1ExponentLimit_Is31Bits()
    {
        var ex = Assert.Throws<FormatException>(() => SshIdentity.Parse(Pkcs1Pem(SshKeys.NewRsaKey(exponent: (1L << 31) + 11))));

        Assert.Contains("public exponent too large", ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void AnOpenSshKeyWithAPrimeOver8192Bits_SaysSo()
    {
        var ex = Assert.Throws<FormatException>(() => SshIdentity.Parse(SshKeys.RsaOpenSshPem(WithAPrimeOver8192Bits())));

        Assert.Contains("prime too large", ex.Message, StringComparison.Ordinal);
    }

    // The limit is checked before anything else of the private numbers, so they need not be
    // sound: p is 8200 bits and q one of 512, which keeps the modulus under 16384 bits.
    private static RsaPrivateCrtKeyParameters WithAPrimeOver8192Bits()
    {
        var p = SshKeys.NoSmallFactors(8200);
        var q = SshKeys.NewRsaKey(1024).P;

        return new RsaPrivateCrtKeyParameters(p.Multiply(q), BigInteger.ValueOf(65537), BigInteger.One, p, q,
            BigInteger.One, BigInteger.One, BigInteger.One);
    }

    private static string Ed25519WithPrivateField(int length)
    {
        var seed = new byte[32];
        seed[0] = 7;
        var publicKey = new Ed25519PrivateKeyParameters(seed).GeneratePublicKey().GetEncoded();
        byte[] privateField = [.. seed, .. publicKey, 0];

        var publicWire = Concat(Str("ssh-ed25519"u8), Str(publicKey));
        var section = Concat(U32(7), U32(7), Str("ssh-ed25519"u8), Str(publicKey), Str(privateField[..length]), Str("k"u8));

        for (byte pad = 1; section.Length % 8 != 0; pad++)
            section = [.. section, pad];

        return SshKeys.OpenSshPem(Concat("openssh-key-v1\0"u8.ToArray(), Str("none"u8), Str("none"u8), Str([]), U32(1), Str(publicWire), Str(section)));
    }

    private static byte[] Pkcs1(RsaPrivateCrtKeyParameters key, BigInteger? dp = null, BigInteger? dq = null, BigInteger? qInv = null) =>
        new RsaPrivateKeyStructure(key.Modulus, key.PublicExponent, key.Exponent, key.P, key.Q,
            dp ?? key.DP, dq ?? key.DQ, qInv ?? key.QInv).GetEncoded();

    private static string Pkcs1Pem(RsaPrivateCrtKeyParameters key, BigInteger? dp = null, BigInteger? dq = null, BigInteger? qInv = null) =>
        $"-----BEGIN RSA PRIVATE KEY-----\n{Convert.ToBase64String(Pkcs1(key, dp, dq, qInv), Base64FormattingOptions.InsertLineBreaks).Replace("\r\n", "\n")}\n-----END RSA PRIVATE KEY-----\n";

    private static string Pkcs8Pem(RsaPrivateCrtKeyParameters key, BigInteger dp)
    {
        var info = new PrivateKeyInfo(
            new Org.BouncyCastle.Asn1.X509.AlgorithmIdentifier(PkcsObjectIdentifiers.RsaEncryption, Org.BouncyCastle.Asn1.DerNull.Instance),
            new RsaPrivateKeyStructure(key.Modulus, key.PublicExponent, key.Exponent, key.P, key.Q, dp, key.DQ, key.QInv));

        return $"-----BEGIN PRIVATE KEY-----\n{Convert.ToBase64String(info.GetEncoded(), Base64FormattingOptions.InsertLineBreaks).Replace("\r\n", "\n")}\n-----END PRIVATE KEY-----\n";
    }

    private static byte[] U32(uint v) => [(byte)(v >> 24), (byte)(v >> 16), (byte)(v >> 8), (byte)v];
    private static byte[] Str(ReadOnlySpan<byte> s) => Concat(U32((uint)s.Length), s.ToArray());
    private static byte[] Concat(params byte[][] parts) => [.. parts.SelectMany(p => p)];
}
