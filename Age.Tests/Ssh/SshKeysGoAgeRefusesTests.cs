using System.Security.Cryptography;
using AgeSharp;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.EdEC;
using Org.BouncyCastle.Asn1.Gnu;
using Org.BouncyCastle.Asn1.Pkcs;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto.Parameters;
using Xunit;
using BigInteger = Org.BouncyCastle.Math.BigInteger;

namespace Age.Tests.Ssh;

/// <summary>
/// SSH private keys that go-age refuses are refused here too, though BouncyCastle or SSH.NET reads
/// most of them; the review of 2026-11-30 found the first (S9).
/// </summary>
/// <remarks>
/// Each case is checked twice: AgeSharp refuses the key, and so does go-age, when the <c>age</c>
/// CLI is on PATH. That second half keeps the first honest: a rule go-age does not have would
/// show up as a key go-age reads.
/// </remarks>
public class SshKeysGoAgeRefusesTests
{
    private const string WrongCrtValues = "invalid ssh-rsa private key: its CRT values do not belong to it";
    private const string PrimeTooLarge = "invalid ssh-rsa private key: prime too large";
    private const string PartsOfDifferentKeys = "invalid ssh-rsa private key: its parts do not belong together";
    private const string PrimesTooClose = "invalid ssh-rsa private key: its primes are too close to each other";
    private const string PrivateExponentTooSmall = "invalid ssh-rsa private key: its private exponent is too small";
    private const string AnotherType = "unsupported SSH key type: only ssh-ed25519 and ssh-rsa keys work with age";
    internal const string NoPemBlock =
        "invalid PEM: a key file's -----BEGIN and -----END lines must each stand on a line of their own and name the same label, with only base64 between them";

    // By name, so that a test keeps its name from run to run: the keys are new each time.
    private static readonly Dictionary<string, (string Key, string Error)> Keys = NewKeysGoAgeRefuses();

    public static TheoryData<string> KeysGoAgeRefuses => [.. Keys.Keys];

    private static Dictionary<string, (string Key, string Error)> NewKeysGoAgeRefuses()
    {
        var rsa = SshKeys.NewRsaKey();

        return new()
        {
            // x/crypto ssh: "ssh: invalid openssh private key format". BouncyCastle writes an
            // RSA key this way, and reads it back.
            ["PKCS#1 DER under the OpenSSH label"] = (SshKeys.OpenSshPem(Pkcs1(rsa)), "invalid OpenSSH private key: not in the openssh-key-v1 format"),

            // crypto/rsa: "public exponent too large", through x509.ParsePKCS1PrivateKey.
            ["PKCS#1 with a 33-bit exponent"] = (Pkcs1Pem(SshKeys.NewRsaKey(exponent: (1L << 32) + 15)), "invalid ssh-rsa key: public exponent too large"),

            // crypto/rsa: "invalid CRT exponent" and "invalid CRT coefficient", since Go 1.24.
            ["PKCS#1 with a wrong d mod p-1"] = (Pkcs1Pem(rsa, dp: rsa.DP.Subtract(BigInteger.Two)), WrongCrtValues),
            ["PKCS#1 with a wrong d mod q-1"] = (Pkcs1Pem(rsa, dq: rsa.DQ.Subtract(BigInteger.Two)), WrongCrtValues),
            ["PKCS#1 with a wrong q^-1 mod p"] = (Pkcs1Pem(rsa, qInv: rsa.QInv.Add(BigInteger.One).Mod(rsa.P)), WrongCrtValues),
            ["PKCS#1 with d mod p-1 not below p-1"] = (Pkcs1Pem(rsa, dp: rsa.DP.Add(rsa.P.Subtract(BigInteger.One))), WrongCrtValues),
            ["PKCS#1 with q^-1 mod p not below p"] = (Pkcs1Pem(rsa, qInv: rsa.QInv.Add(rsa.P)), WrongCrtValues),

            // x/crypto ssh: "ssh: rsa prime too large", in its OpenSSH key parser: primes of at
            // most 8192 bits, so a hostile key cannot make the CRT values costly to compute.
            ["an OpenSSH key with a first prime over 8192 bits"] = (SshKeys.RsaOpenSshPem(WithPrimesOf(8193, 512)), PrimeTooLarge),
            ["an OpenSSH key with a second prime over 8192 bits"] = (SshKeys.RsaOpenSshPem(WithPrimesOf(512, 8193)), PrimeTooLarge),
            ["an OpenSSH key with primes of 8192 bits, but another key's exponent"] = (SshKeys.RsaOpenSshPem(WithPrimesOf(8192, 8192)), PartsOfDifferentKeys),

            // Go: "modulus must be > 1", said of the primes. BouncyCastle asks only that they are positive.
            ["PKCS#1 with a first prime of 1"] = (Pkcs1Pem(WithAPrimeOf1(first: true)), PartsOfDifferentKeys),
            ["PKCS#1 with a second prime of 1"] = (Pkcs1Pem(WithAPrimeOf1(first: false)), PartsOfDifferentKeys),

            // Go: "input overflows the modulus size". The exponent does what the key's own does.
            ["PKCS#1 with a private exponent that is not below the modulus"] = (Pkcs1Pem(WithALargerPrivateExponent(rsa)), PartsOfDifferentKeys),

            // "|p - q| too small" and "d too small": the public key can be enough to compute the private one.
            ["PKCS#1 with primes that differ by 10 bits"] = (Pkcs1Pem(WithPrimesBelow2To110(21, 533)), PrimesTooClose),
            ["PKCS#1 with the same primes the other way round"] = (Pkcs1Pem(WithPrimesBelow2To110(533, 21)), PrimesTooClose),
            ["an OpenSSH key with primes that differ by 10 bits"] = (SshKeys.RsaOpenSshPem(WithPrimesBelow2To110(21, 533)), PrimesTooClose),
            ["PKCS#1 with a private exponent of 11 bits"] = (Pkcs1Pem(WithPrivateExponent(2039)), PrivateExponentTooSmall),
            ["an OpenSSH key with a private exponent of 11 bits"] = (SshKeys.RsaOpenSshPem(WithPrivateExponent(2039)), PrivateExponentTooSmall),

            // ParsePKCS8PrivateKey reads the PKCS#1 inside with ParsePKCS1PrivateKey.
            ["PKCS#8 with a wrong d mod p-1"] = (Pkcs8Pem(PkcsObjectIdentifiers.RsaEncryption, Pkcs1(rsa, dp: rsa.DP.Subtract(BigInteger.Two))), WrongCrtValues),

            // ParsePKCS8PrivateKey: "unknown algorithm". It knows an RSA and an Ed25519 key by one name each.
            ["PKCS#8 for RSA-PSS only"] = (Pkcs8Pem(PkcsObjectIdentifiers.IdRsassaPss, Pkcs1(rsa)), AnotherType),
            ["PKCS#8 for RSA-OAEP only"] = (Pkcs8Pem(PkcsObjectIdentifiers.IdRsaesOaep, Pkcs1(rsa)), AnotherType),
            ["PKCS#8 with X.509's old name for RSA"] = (Pkcs8Pem(X509ObjectIdentifiers.IdEARsa, Pkcs1(rsa)), AnotherType),
            ["PKCS#8 with GNU's name for Ed25519"] = (Pkcs8Pem(GnuObjectIdentifiers.Ed25519, Ed25519), AnotherType),

            // "invalid Ed25519 private key parameters": RFC 8410 has none.
            ["PKCS#8 with parameters for Ed25519"] = (Pkcs8Pem(EdECObjectIdentifiers.id_Ed25519, Ed25519, DerNull.Instance),
                "invalid PEM private key: an Ed25519 key in PKCS#8 has no parameters"),

            // "invalid Ed25519 private key length: 31", "integer too large" and "trailing data".
            ["PKCS#8 with 31 bytes for Ed25519"] = (Pkcs8Pem(EdECObjectIdentifiers.id_Ed25519, new DerOctetString(new byte[31]).GetEncoded()),
                "invalid PEM private key: an Ed25519 key of 31 bytes, not 32"),
            ["PKCS#8 with a version of more than 64 bits"] = (Pem("PRIVATE KEY",
                new DerSequence(new DerInteger(BigInteger.One.ShiftLeft(64)), new AlgorithmIdentifier(EdECObjectIdentifiers.id_Ed25519), new DerOctetString(Ed25519)).GetEncoded()),
                "invalid PEM private key: not a PKCS#8 key in DER"),
            ["PKCS#1 with a byte after it"] = (Pem("RSA PRIVATE KEY", [.. Pkcs1(rsa), 0]), "invalid PEM private key: not a PKCS#1 key in DER"),

            // encoding/asn1: "indefinite length found (not DER)" and "superfluous leading zeros in length".
            ["PKCS#8 in BER"] = (Pem("PRIVATE KEY", new BerSequence(DerInteger.Zero, new AlgorithmIdentifier(EdECObjectIdentifiers.id_Ed25519), new DerOctetString(Ed25519)).GetEncoded()),
                "invalid PEM private key: not a PKCS#8 key in DER"),
            ["PKCS#1 in BER"] = (Pem("RSA PRIVATE KEY", [0x30, 0x83, 0, .. Pkcs1(rsa)[2..]]), "invalid PEM private key: not a PKCS#1 key in DER"),

            // encoding/pem finds no block in these: "ssh: no key found".
            ["a space before the dashes that end the BEGIN line"] = (Ed25519Pem.Replace(Begin, "-----BEGIN PRIVATE KEY -----"), NoPemBlock),
            ["no space after BEGIN"] = (Ed25519Pem.Replace(Begin, "-----BEGINPRIVATE KEY-----"), NoPemBlock),
            ["four dashes at the end of the BEGIN line"] = (Ed25519Pem.Replace(Begin, Begin[..^1]), NoPemBlock),
            ["base64 on the BEGIN line"] = (Ed25519Pem.Replace($"{Begin}\n", Begin), NoPemBlock),
            ["a form feed in the base64"] = (Ed25519Pem.Replace($"{Begin}\n", $"{Begin}\n\f"), NoPemBlock),
            ["a space before the END line"] = (Ed25519Pem.Replace(End, $" {End}"), NoPemBlock),
            ["a longer label in the END line"] = (Ed25519Pem.Replace(End, "-----END PRIVATE KEYS-----"), NoPemBlock),
            ["a word after the END line"] = (Ed25519Pem.Replace(End, $"{End} x"), NoPemBlock),
            ["a key that lost its line breaks"] = (SshKeys.Ed25519Pem().Replace('\n', ' '), NoPemBlock),
            ["a CR at the end of the file"] = (Ed25519Pem.TrimEnd('\n') + '\r', NoPemBlock),

            // A block with nothing in it is a block, and so the only one read.
            ["an empty block before the key"] = ($"{Begin}\n{End}\n{Ed25519Pem}", "invalid PEM private key: not a PKCS#8 key in DER"),

            // x/crypto ssh, encryptedBlock: the header alone makes it a protected key, and one without its public key.
            ["an OpenSSH key with a header that says it is encrypted"] = (SshKeys.Ed25519Pem().Replace("KEY-----\nb3", "KEY-----\nProc-Type: 4,ENCRYPTED\n\nb3"),
                "the SSH key is passphrase-protected in the legacy PEM format, which does not store its public key; parse it with its .pub file "
                + "(SshIdentity.Parse(pemText, publicKey, passphrase)), or convert it to the OpenSSH format with ssh-keygen -p"),
        };
    }

    [Theory]
    [MemberData(nameof(KeysGoAgeRefuses))]
    public void AKeyGoAgeRefuses_IsRefused(string what)
    {
        var (key, error) = Keys[what];

        var ex = Assert.Throws<FormatException>(() => SshIdentity.Parse(key));

        Assert.Equal(error, ex.Message);
    }

    [SkippableTheory]
    [MemberData(nameof(KeysGoAgeRefuses))]
    public void Interop_AKeyRefusedHere_IsRefusedByGoAge(string what)
    {
        Skip.IfNot(AgeCli.Available, "age CLI not found on PATH");

        // A file for someone else: a key go-age reads gets as far as "no identity matched",
        // and one it refuses does not get that far.
        var ciphertext = AgeCli.Encrypt("x"u8.ToArray(), armored: false, X25519Identity.Generate().Recipient.ToString());

        var ex = Assert.Throws<InvalidOperationException>(() => AgeCli.Decrypt(Keys[what].Key, ciphertext));

        Assert.DoesNotContain("no identity matched", ex.Message, StringComparison.OrdinalIgnoreCase);
    }

    // The keys ssh-keygen writes, and the ones they are refused beside, are still read: the
    // rules above take away only what go-age refuses.
    [Fact]
    public void TheSameKeysWrittenRight_AreRead()
    {
        var rsa = SshKeys.NewRsaKey();

        Assert.IsType<SshRsaIdentity>(SshIdentity.Parse(SshKeys.RsaOpenSshPem(rsa)));
        Assert.IsType<SshRsaIdentity>(SshIdentity.Parse(Pkcs1Pem(rsa)));
        Assert.IsType<SshRsaIdentity>(SshIdentity.Parse(Pkcs1Pem(SshKeys.NewRsaKey(exponent: int.MaxValue))));
        Assert.IsType<SshRsaIdentity>(SshIdentity.Parse(Pkcs8Pem(PkcsObjectIdentifiers.RsaEncryption, Pkcs1(rsa), DerNull.Instance)));
        Assert.IsType<SshEd25519Identity>(SshIdentity.Parse(Ed25519Pem));
    }

    // Keys that differ from refused ones by a bit.
    private static readonly Dictionary<string, RsaPrivateCrtKeyParameters> WithinTheLimits = new()
    {
        ["primes that differ by 11 bits"] = WithPrimesBelow2To110(21, 1121),
        ["the same primes the other way round"] = WithPrimesBelow2To110(1121, 21),
        ["a private exponent of 12 bits"] = WithPrivateExponent(2053),
    };

    public static TheoryData<string> KeysWithinTheLimits => [.. WithinTheLimits.Keys];

    [Theory]
    [MemberData(nameof(KeysWithinTheLimits))]
    public void AKeyJustWithinGoAgesLimits_IsRead(string what)
    {
        Assert.IsType<SshRsaIdentity>(SshIdentity.Parse(Pkcs1Pem(WithinTheLimits[what])));
        Assert.IsType<SshRsaIdentity>(SshIdentity.Parse(SshKeys.RsaOpenSshPem(WithinTheLimits[what])));
    }

    [SkippableTheory]
    [MemberData(nameof(KeysWithinTheLimits))]
    public void Interop_AKeyJustWithinTheLimits_IsReadByGoAge(string what)
    {
        Skip.IfNot(AgeCli.Available, "age CLI not found on PATH");
        var ciphertext = AgeCli.Encrypt("x"u8.ToArray(), armored: false, X25519Identity.Generate().Recipient.ToString());

        var ex = Assert.Throws<InvalidOperationException>(() => AgeCli.Decrypt(Pkcs1Pem(WithinTheLimits[what]), ciphertext));

        Assert.Contains("no identity matched", ex.Message, StringComparison.OrdinalIgnoreCase);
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

    // The limit is checked before anything else of the private numbers, so they need not be sound.
    private static RsaPrivateCrtKeyParameters WithPrimesOf(int pBits, int qBits)
    {
        var p = SshKeys.NoSmallFactors(pBits);
        var q = SshKeys.NoSmallFactors(qBits);

        return new RsaPrivateCrtKeyParameters(p.Multiply(q), BigInteger.ValueOf(65537), BigInteger.One, p, q,
            BigInteger.One, BigInteger.One, BigInteger.One);
    }

    // The rest fits as well as it can: the modulus is the other prime, and the private exponent is for it.
    private static RsaPrivateCrtKeyParameters WithAPrimeOf1(bool first)
    {
        var (one, n, e) = (BigInteger.One, SshKeys.NoSmallFactors(2048), BigInteger.ValueOf(65537));

        return new RsaPrivateCrtKeyParameters(n, e, e.ModInverse(n.Subtract(one)), first ? one : n, first ? n : one, one, one, one);
    }

    // Go's limits go by the size of n. Here it has 220 bits, so the primes must differ by more than 10.
    private static RsaPrivateCrtKeyParameters WithPrimesBelow2To110(int first, int second) =>
        SshKeys.RsaKey(BigInteger.Two.Pow(110).Subtract(BigInteger.ValueOf(first)), BigInteger.Two.Pow(110).Subtract(BigInteger.ValueOf(second)));

    // And here 22, so the private exponent must have more than 11. The public one is what goes with it.
    private static RsaPrivateCrtKeyParameters WithPrivateExponent(int d) =>
        SshKeys.RsaKey(BigInteger.ValueOf(1151), BigInteger.ValueOf(1933), BigInteger.ValueOf(d).ModInverse(BigInteger.ValueOf(1150 * 1932)));

    private static RsaPrivateCrtKeyParameters WithALargerPrivateExponent(RsaPrivateCrtKeyParameters key) =>
        new(key.Modulus, key.PublicExponent, key.Exponent.Add(key.P.Subtract(BigInteger.One).Multiply(key.Q.Subtract(BigInteger.One))),
            key.P, key.Q, key.DP, key.DQ, key.QInv);

    private static byte[] Pkcs1(RsaPrivateCrtKeyParameters key, BigInteger? dp = null, BigInteger? dq = null, BigInteger? qInv = null) =>
        new RsaPrivateKeyStructure(key.Modulus, key.PublicExponent, key.Exponent, key.P, key.Q,
            dp ?? key.DP, dq ?? key.DQ, qInv ?? key.QInv).GetEncoded();

    private static string Pkcs1Pem(RsaPrivateCrtKeyParameters key, BigInteger? dp = null, BigInteger? dq = null, BigInteger? qInv = null) =>
        Pem("RSA PRIVATE KEY", Pkcs1(key, dp, dq, qInv));

    private static string Pkcs8Pem(DerObjectIdentifier algorithm, byte[] key, Asn1Encodable? parameters = null) =>
        Pem("PRIVATE KEY", new DerSequence(DerInteger.Zero, new AlgorithmIdentifier(algorithm, parameters), new DerOctetString(key)).GetEncoded());

    private static string Pem(string label, byte[] content) => PemEncoding.WriteString(label, content) + "\n";

    private const string Begin = "-----BEGIN PRIVATE KEY-----";
    private const string End = "-----END PRIVATE KEY-----";

    // What PKCS#8 holds for an Ed25519 key: its seed, as an octet string of its own.
    private static byte[] Ed25519 => new DerOctetString(new byte[32]).GetEncoded();
    private static string Ed25519Pem => Pkcs8Pem(EdECObjectIdentifiers.id_Ed25519, Ed25519);
}
