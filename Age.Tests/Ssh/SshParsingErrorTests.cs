using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using AgeSharp;
using AgeSharp.Ssh.Keys;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.Pkcs;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Asn1.X9;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Utilities;
using Org.BouncyCastle.OpenSsl;
using Org.BouncyCastle.Security;
using Xunit;

namespace Age.Tests.Ssh;

/// <summary>
/// SSH key parsing reports every malformed input as <see cref="FormatException"/>, as documented.
/// Other exception types leaked out of BouncyCastle and out of casts that trusted the
/// authorized_keys type field, past callers that handle FormatException.
/// </summary>
public class SshParsingErrorTests
{
    private static readonly byte[] Ed25519Wire = OpenSshPublicKeyUtilities.EncodePublicKey(
        new Ed25519PrivateKeyParameters(new SecureRandom()).GeneratePublicKey());

    private static readonly AsymmetricCipherKeyPair Rsa1024 = GenerateRsa(1024);
    private static readonly AsymmetricCipherKeyPair Rsa2048 = GenerateRsa(2048);

    // The cases with new keys in them go by name, so that a test keeps its name from run to run.
    private static readonly Dictionary<string, (string Line, string Error)> MalformedLines = new()
    {
        ["ed25519 type, rsa key"] = ($"ssh-ed25519 {Wire(Rsa2048)}", "authorized_keys line says ssh-ed25519, but its key data is ssh-rsa"),
        ["rsa type, ed25519 key"] = ($"ssh-rsa {Convert.ToBase64String(Ed25519Wire)}", "authorized_keys line says ssh-rsa, but its key data is ssh-ed25519"),
        ["ed25519 type, ecdsa key"] = ($"ssh-ed25519 {Wire(EcdsaP256())}", "authorized_keys line says ssh-ed25519, but its key data is another key type"),
        ["rsa under 2048 bits"] = ($"ssh-rsa {Wire(Rsa1024)}", "RSA key must be at least 2048 bits, got 1024"),
        ["garbage key data"] = ("ssh-ed25519 AAAA", "invalid ssh-ed25519 public key: "),
        ["truncated key data"] = ($"ssh-ed25519 {Convert.ToBase64String(Ed25519Wire[..^10])}", "invalid ssh-ed25519 public key: "),
        ["key data cut off in its type"] = ($"ssh-ed25519 {Convert.ToBase64String(Ed25519Wire[..10])}", "invalid ssh-ed25519 public key: "),
        ["key data that is not base64"] = ("ssh-ed25519 !!!!", "invalid base64 in authorized_keys line"),
        ["ed25519 key data with two numbers, as rsa has"] = ($"ssh-ed25519 {Convert.ToBase64String([.. Field("ssh-ed25519"u8.ToArray()), .. Field([2]), .. Field([1])])}", "invalid ssh-ed25519 public key: "),
        ["dsa key without its numbers"] = ($"ssh-dss {Convert.ToBase64String(Field("ssh-dss"u8.ToArray()))}", "unsupported SSH key type: \"ssh-dss\""),
        ["dsa key cut off in a number"] = ($"ssh-dss {Convert.ToBase64String([.. Field("ssh-dss"u8.ToArray()), 0, 0, 0, 9, 1])}", "unsupported SSH key type: \"ssh-dss\""),
    };

    public static TheoryData<string> MalformedPublicKeys => [.. MalformedLines.Keys];

    [Theory]
    [MemberData(nameof(MalformedPublicKeys))]
    public void ParseSshRecipient_Malformed_ThrowsFormatException(string why)
    {
        var (line, error) = MalformedLines[why];

        var ex = Assert.Throws<FormatException>(() => Recipients.ParseOne(line));

        Assert.StartsWith(error, ex.Message, StringComparison.Ordinal);
    }

    // Refused for its type, before BouncyCastle checks the numbers: that takes seconds when they
    // are large, and here finds a y that is not in the group.
    [Theory]
    [InlineData("ssh-rsa")]
    [InlineData("ssh-ed25519")]
    public void ParseSshRecipient_DsaKeyUnderAnotherType_IsRefusedForItsType(string type)
    {
        int[] pqgy = [7, 3, 2, 3];
        byte[] wire = [.. Field("ssh-dss"u8.ToArray()), .. pqgy.SelectMany(number => Field(Mpint(number)))];

        var ex = Assert.Throws<FormatException>(() => Recipients.ParseOne($"{type} {Convert.ToBase64String(wire)}"));

        Assert.Equal($"authorized_keys line says {type}, but its key data is another key type", ex.Message);
    }

    [Theory]
    [InlineData("")]
    [InlineData("# a comment")]
    [InlineData("ssh-ed25519")]
    public void ParseSshRecipient_WithoutAKeyLine_SaysSo(string text)
    {
        var ex = Assert.Throws<FormatException>(() => SshEd25519Recipient.Parse(text));

        Assert.Equal("invalid authorized_keys line: expected a key type and a key", ex.Message);
    }

    [Fact]
    public void RsaRecipientParse_UnderMinimumSize_ThrowsFormatException() =>
        Assert.Throws<FormatException>(() => AgeSharp.SshRsaRecipient.Parse($"ssh-rsa {Wire(Rsa1024)}"));

    [Fact]
    public void Ed25519RecipientParse_RsaKeyData_ThrowsFormatException() =>
        Assert.Throws<FormatException>(() => AgeSharp.SshEd25519Recipient.Parse($"ssh-ed25519 {Wire(Rsa2048)}"));

    private static readonly Dictionary<string, (string Pem, string Error)> ProtectedPems = new()
    {
        ["openssh"] = (PassphraseProtectedOpenSsh(),
            "the SSH key is passphrase-protected; parse it with a passphrase source (SshIdentity.Parse(pemText, passphrase))"),
        ["pkcs#1 pem"] = (EncryptedPem(new MiscPemGenerator(Rsa1024.Private, "AES-128-CBC", "pw".ToCharArray(), new SecureRandom())),
            "the SSH key is passphrase-protected in the legacy PEM format, which does not store its public key; parse it with its .pub file "
            + "(SshIdentity.Parse(pemText, publicKey, passphrase)), or convert it to the OpenSSH format with ssh-keygen -p"),
        ["pkcs#8 pem"] = (EncryptedPem(new Pkcs8Generator(Rsa1024.Private, Pkcs8Generator.PbeWithShaAnd3KeyTripleDesCbc) { Password = "pw".ToCharArray() }),
            "passphrase-protected SSH keys in encrypted PKCS#8 are not supported; convert the key to the OpenSSH format with ssh-keygen -p"),
    };

    public static TheoryData<string> PassphraseProtectedKeys => [.. ProtectedPems.Keys];

    [Theory]
    [MemberData(nameof(PassphraseProtectedKeys))]
    public void ParseSshIdentity_PassphraseProtected_SaysSo(string format)
    {
        var (pem, error) = ProtectedPems[format];

        var ex = Assert.Throws<FormatException>(() => SshIdentity.Parse(pem));

        Assert.Equal(error, ex.Message);
    }

    // What the library says for itself. After a colon and a space, BouncyCastle has the word.
    private const string InvalidOpenSshKey = "invalid OpenSSH private key: ";
    private const string IncorrectExponent = "invalid ssh-rsa key: incorrect public exponent";
    private const string PartsOfDifferentKeys = "invalid ssh-rsa private key: its parts do not belong together";
    private const string AnotherType = "unsupported SSH key type: only ssh-ed25519 and ssh-rsa keys work with age";
    private const string NoPrivateKey = "PEM does not contain a private key";

    private static readonly Dictionary<string, (string Pem, string Error)> MalformedPems = new()
    {
        ["no PEM block"] = ("not a key file", "no PEM block: a key file's -----BEGIN line must start at the beginning of a line"),
        ["pkcs#1 body not a key"] = ("-----BEGIN RSA PRIVATE KEY-----\nAAAA\n-----END RSA PRIVATE KEY-----\n", "invalid PEM private key: "),
        ["pkcs#8 body not a key"] = ("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n", "invalid PEM private key: "),
        ["pkcs#1 of version 1, for more than two primes"] = (Pem("RSA PRIVATE KEY", Pkcs1(version: 1)), "invalid PEM private key: not an RSA key of two primes"),
        ["pkcs#1 with a number too many"] = (Pem("RSA PRIVATE KEY", Pkcs1(version: 0, DerInteger.One)), "invalid PEM private key: not a PKCS#1 key in DER"),
        ["pkcs#8 label over a pkcs#1 key"] = (Pem("PRIVATE KEY", Org.BouncyCastle.Pkcs.PrivateKeyInfoFactory.CreatePrivateKeyInfo(Rsa2048.Private).ParsePrivateKey().GetEncoded()), "invalid PEM private key: "),
        ["openssh body not a key"] = (Pem("OPENSSH PRIVATE KEY", "openssh-key-v1\0 not really"u8.ToArray()), InvalidOpenSshKey),
        ["openssh body truncated"] = (Pem("OPENSSH PRIVATE KEY", "openssh-key-v1\0"u8.ToArray()), InvalidOpenSshKey),
        ["openssh without an end"] = ("-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n", "invalid PEM: "),
        ["a public key"] = (Pem("PUBLIC KEY", Org.BouncyCastle.X509.SubjectPublicKeyInfoFactory.CreateSubjectPublicKeyInfo(Rsa2048.Public).GetEncoded()),
            NoPrivateKey),
        ["a key of another type"] = (Pem("PRIVATE KEY", Org.BouncyCastle.Pkcs.PrivateKeyInfoFactory.CreatePrivateKeyInfo(new X25519PrivateKeyParameters(new byte[32])).GetEncoded()),
            AnotherType),
        // Refused before anything else in them is read, so there is no key in these. BouncyCastle would
        // check a DSA key's numbers, public or private, and a curve that the file brings: seconds for a few kB.
        ["dsa"] = (Pem("DSA PRIVATE KEY", NoKey), AnotherType),
        ["dsa, passphrase-protected"] = ("-----BEGIN DSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00\n\nAQID\n-----END DSA PRIVATE KEY-----\n", AnotherType),
        ["dsa in pkcs#8"] = (Pkcs8KeyOfType(X9ObjectIdentifiers.IdDsa), AnotherType),
        ["dsa in openssh"] = (OpenSshKeyOfType("ssh-dss"), AnotherType),
        ["ecdsa"] = (Pem("EC PRIVATE KEY", NoKey), AnotherType),
        ["ecdsa in pkcs#8"] = (Pkcs8KeyOfType(X9ObjectIdentifiers.IdECPublicKey), AnotherType),
        ["ecdsa in openssh"] = (OpenSshKeyOfType("ecdsa-sha2-nistp256"), AnotherType),
        ["a public key of an unknown type"] = (Pem("PUBLIC KEY", new SubjectPublicKeyInfo(new AlgorithmIdentifier(new DerObjectIdentifier("1.2.3")), NoKey).GetEncoded()), NoPrivateKey),
    };

    private static byte[] NoKey => [1, 2, 3];

    // Rsa2048's PKCS#1 with another version, and with more after its numbers.
    private static byte[] Pkcs1(int version, params Asn1Encodable[] more)
    {
        var numbers = (Asn1Sequence)Org.BouncyCastle.Pkcs.PrivateKeyInfoFactory.CreatePrivateKeyInfo(Rsa2048.Private).ParsePrivateKey();
        Asn1Encodable[] changed = [DerInteger.ValueOf(version), .. numbers.Skip(1), .. more];
        return new DerSequence(changed).GetEncoded();
    }

    private static string Pkcs8KeyOfType(DerObjectIdentifier algorithm) =>
        Pem("PRIVATE KEY", new PrivateKeyInfo(new AlgorithmIdentifier(algorithm), new DerOctetString(NoKey)).GetEncoded());

    private static string OpenSshKeyOfType(string type)
    {
        var (before, publicKey, section) = OpenSshParts("ed25519_plain");
        return Pem("OPENSSH PRIVATE KEY", [.. before, .. Field(publicKey), .. Field([.. section[..8], .. Field(Encoding.ASCII.GetBytes(type)), .. NoKey])]);
    }

    public static TheoryData<string> MalformedPrivateKeys => [.. MalformedPems.Keys];

    [Theory]
    [MemberData(nameof(MalformedPrivateKeys))]
    public void ParseSshIdentity_Malformed_ThrowsFormatException(string why)
    {
        var (pem, error) = MalformedPems[why];

        var ex = Assert.Throws<FormatException>(() => SshIdentity.Parse(pem));

        Assert.StartsWith(error, ex.Message, StringComparison.Ordinal);
    }

    // No key of another type gets this far today: a file with one is refused before the key is read.
    [Fact]
    public void Describe_KeyOfAnotherType_ThrowsFormatException()
    {
        var ex = Assert.Throws<FormatException>(() => SshKeyParser.Describe(new X25519PrivateKeyParameters(new byte[32])));

        Assert.Equal(AnotherType, ex.Message);
    }

    // Cut anywhere, the file is refused, and so is a whole file whose private section is cut: of
    // that, only the last byte isn't needed, which is padding.
    [Fact]
    public void ParseSshIdentity_OpenSshKeyCutOff_ThrowsFormatException()
    {
        var (before, publicKey, section) = OpenSshParts("ed25519_plain");
        byte[] whole = [.. before, .. Field(publicKey), .. Field(section)];

        for (var length = 0; length < whole.Length; length++)
            Assert.Throws<FormatException>(() => SshIdentity.Parse(Pem("OPENSSH PRIVATE KEY", whole[..length])));

        for (var length = 0; length < section.Length - 1; length++)
            Assert.Throws<FormatException>(() => SshIdentity.Parse(Pem("OPENSSH PRIVATE KEY", [.. before, .. Field(publicKey), .. Field(section[..length])])));
    }

    // The fields of an RSA private key, in the order the OpenSSH format states them.
    private const int N = 0, E = 1, D = 2, Iqmp = 3, P = 4, Q = 5;

    // BouncyCastle refuses the key, and SSH.NET is asked. On macOS it reads the key, so the error is the
    // library's own. On Linux and Windows the system refuses it there too, so it is BouncyCastle's.
    private static string ReadBySshNet(string error) => OperatingSystem.IsMacOS() ? error : InvalidOpenSshKey;

    public static TheoryData<string, Func<System.Numerics.BigInteger[], System.Numerics.BigInteger[]>, string> ImpossibleRsaKeys => new()
    {
        { "even public exponent", key => With(key, E, key[E] + 1), IncorrectExponent },
        { "public exponent 0", key => With(key, E, 0), ReadBySshNet(IncorrectExponent) },
        { "public exponent 1", key => With(key, E, 1), IncorrectExponent },
        { "private exponent 0", key => With(key, D, 0), PartsOfDifferentKeys },
        { "private exponent of another key", key => With(key, D, key[D] + 2), PartsOfDifferentKeys },
        { "private exponent for the first prime only", key => With(key, D, key[D] + key[P] - 1), PartsOfDifferentKeys },
        { "private exponent for the second prime only", key => With(key, D, key[D] + key[Q] - 1), PartsOfDifferentKeys },
        { "even modulus", key => With(key, N, key[N] + 1), InvalidOpenSshKey },
        { "modulus 0", key => With(key, N, 0), InvalidOpenSshKey },
        { "modulus of another key", key => With(key, N, key[N] + 2), ReadBySshNet(PartsOfDifferentKeys) },
        { "prime 0", key => With(key, P, 0), InvalidOpenSshKey },
        { "prime 1", key => With(key, P, 1), InvalidOpenSshKey },
        { "prime 2", key => With(key, P, 2), InvalidOpenSshKey },
        { "negative prime", key => With(key, P, -key[P]), InvalidOpenSshKey },
        { "second prime 1", key => With(key, Q, 1), InvalidOpenSshKey },
        { "a prime of another key", key => With(key, Q, key[Q] + 2), PartsOfDifferentKeys },
        { "the same prime twice", key => With(key, Q, key[P]), PartsOfDifferentKeys },
        { "the square of a prime", key => [key[P] * key[P], key[E], Inverse(key[E], key[P] - 1), key[Iqmp], key[P], key[P]], "invalid ssh-rsa private key: Numbers not relatively prime" },
        // Consistent keys Go's ssh package still refuses (x/crypto ssh/keys.go): with a public
        // exponent of 1, RSA leaves the padded file key as it is, readable without the key.
        { "public exponent 1, private exponent 1", key => [key[N], 1, 1, key[Iqmp], key[P], key[Q]], IncorrectExponent },
        { "public exponent over 24 bits", key => WithPublicExponentOver24Bits(key), "invalid ssh-rsa key: public exponent too large" },
        { "nothing at all", key => [0, 0, 0, 0, 0, 0], InvalidOpenSshKey },
    };

    /// <summary>
    /// An RSA key file states its numbers one by one, and BouncyCastle reads whatever is there:
    /// it fails on some of these with errors of its own (an even exponent, a division by zero)
    /// and accepts others, to fail only when it decrypts. OpenSSH and Go refuse them all.
    /// </summary>
    [Theory]
    [MemberData(nameof(ImpossibleRsaKeys))]
    public void ParseSshIdentity_RsaKeyThatCannotBeOne_ThrowsFormatException(string why, Func<System.Numerics.BigInteger[], System.Numerics.BigInteger[]> change, string error)
    {
        _ = why;
        var ex = Assert.Throws<FormatException>(() => SshIdentity.Parse(RsaKey(change)));

        Assert.StartsWith(error, ex.Message, StringComparison.Ordinal);
    }

    // SSH.NET is asked about a key BouncyCastle cannot read. Where it hands RSA keys to the platform
    // at once (Linux, Windows), the platform refuses these, and SSH.NET reads nothing.
    [Theory]
    [MemberData(nameof(ImpossibleRsaKeys))]
    public void SshNet_RsaKeyThatCannotBeOne_IsRefusedToo(string why, Func<System.Numerics.BigInteger[], System.Numerics.BigInteger[]> change, string error)
    {
        _ = (why, error);
        var blob = Convert.FromBase64String(string.Concat(RsaKey(change).Split('\n').Where(line => !line.StartsWith("-----"))));

        try
        {
            Assert.Null(SshNetKeys.ReadUnprotectedOpenSsh(blob));
        }
        catch (FormatException ex)
        {
            Assert.StartsWith("invalid ssh-rsa ", ex.Message, StringComparison.Ordinal);
        }
    }

    public static TheoryData<string, Func<System.Numerics.BigInteger[], System.Numerics.BigInteger[]>> RsaKeysWithStaleCrtValues => new()
    {
        { "a wrong CRT coefficient", key => With(key, Iqmp, key[Iqmp] + 1) },
        { "the primes in the other order", key => [key[N], key[E], key[D], key[Iqmp], key[Q], key[P]] },
    };

    /// <summary>
    /// The CRT coefficient is redundant: it follows from the primes. Go and OpenSSH compute their
    /// own and ignore the file's, so a key that states it wrongly still works for them — where
    /// BouncyCastle, trusting it, detects a faulty decryption and throws.
    /// </summary>
    [Theory]
    [MemberData(nameof(RsaKeysWithStaleCrtValues))]
    public void ParseSshIdentity_RsaKeyWithAStaleCrtValue_StillDecrypts(string why, Func<System.Numerics.BigInteger[], System.Numerics.BigInteger[]> change)
    {
        _ = why;
        var recipient = ((AgeSharp.SshRsaIdentity)SshIdentity.Parse(SshFixture("rsa_plain"))).Recipient;
        using var encrypted = new MemoryStream();
        new Recipients(recipient).Encrypt(new MemoryStream("plaintext"u8.ToArray()), encrypted);
        encrypted.Position = 0;
        using var decrypted = new MemoryStream();

        new Identities(SshIdentity.Parse(RsaKey(change))).Decrypt(encrypted, decrypted);

        Assert.Equal("plaintext"u8.ToArray(), decrypted.ToArray());
    }

    // The smallest odd exponent of 25 bits that has an inverse, with its private exponent.
    private static System.Numerics.BigInteger[] WithPublicExponentOver24Bits(System.Numerics.BigInteger[] key)
    {
        var phi = (key[P] - 1) * (key[Q] - 1);
        var e = (System.Numerics.BigInteger.One << 24) + 1;
        while (System.Numerics.BigInteger.GreatestCommonDivisor(e, phi) != 1)
            e += 2;

        return [key[N], e, Inverse(e, phi), key[Iqmp], key[P], key[Q]];
    }

    private static System.Numerics.BigInteger Inverse(System.Numerics.BigInteger value, System.Numerics.BigInteger modulus) =>
        System.Numerics.BigInteger.Parse(new Org.BouncyCastle.Math.BigInteger(value.ToString()).ModInverse(new Org.BouncyCastle.Math.BigInteger(modulus.ToString())).ToString());

    // Go limits the public exponent to 24 bits for public keys and OpenSSH-format private keys
    // only; PKCS#1 and PKCS#8 keys go through its x509 package, which does not. openssl made
    // this one with an exponent of 2^25 + 1, and go-age decrypts with it.
    [Fact]
    public void ParseSshIdentity_Pkcs8RsaKeyWithAnExponentOver24Bits_Works()
    {
        var identity = (AgeSharp.SshRsaIdentity)SshIdentity.Parse(SshFixture("rsa_pkcs8_large_exponent"));
        using var encrypted = new MemoryStream();
        new Recipients(identity.Recipient).Encrypt(new MemoryStream("plaintext"u8.ToArray()), encrypted);
        encrypted.Position = 0;
        using var decrypted = new MemoryStream();

        new Identities(identity).Decrypt(encrypted, decrypted);

        Assert.Equal("plaintext"u8.ToArray(), decrypted.ToArray());
    }

    public static TheoryData<string, uint, string> ForbiddenRsaPublicExponents => new()
    {
        { "exponent 1", 1, "incorrect public exponent" },
        { "exponent even", 65538, "incorrect public exponent" },
        { "exponent over 24 bits", (1u << 24) + 1, "public exponent too large" },
    };

    /// <summary>
    /// The public exponents Go's ssh package refuses in a public key, refused in a recipient too.
    /// The line is built by hand: BouncyCastle would not encode some of these.
    /// </summary>
    [Theory]
    [MemberData(nameof(ForbiddenRsaPublicExponents))]
    public void ParseSshRecipient_RsaWithAForbiddenExponent_ThrowsFormatException(string why, uint exponent, string message)
    {
        _ = why;
        var modulus = ((RsaKeyParameters)Rsa2048.Public).Modulus;

        var ex = Assert.Throws<FormatException>(() => Recipients.ParseOne(RsaPublicKey(modulus, exponent)));

        // Go's words, not BouncyCastle's ("RSA publicExponent is even"), which got there first once.
        Assert.Contains(message, ex.Message);
    }

    // The smallest and the largest exponent Go's ssh package reads.
    [Theory]
    [InlineData(3)]
    [InlineData((1 << 24) - 1)]
    public void ParseSshRecipient_RsaWithAnExponentAtTheLimit_IsRead(uint exponent) =>
        Assert.IsType<SshRsaRecipient>(Recipients.ParseOne(RsaPublicKey(((RsaKeyParameters)Rsa2048.Public).Modulus, exponent)));

    // x/crypto ssh, parseRSA: "ssh: rsa modulus too large" past 16384 bits, the largest key
    // ssh-keygen makes. Both sides of the line, so the limit is neither off nor off by one.
    [Theory]
    [InlineData(16384, true)]
    [InlineData(16385, false)]
    public void ParseSshRecipient_RsaModulusSize_IsLimitedTo16384Bits(int bits, bool accepted)
    {
        var line = RsaPublicKeyWithAModulusOf(bits);

        if (accepted)
            Assert.IsType<SshRsaRecipient>(Recipients.ParseOne(line));
        else
            Assert.Contains("modulus too large", Assert.Throws<FormatException>(() => Recipients.ParseOne(line)).Message);
    }

    [SkippableTheory]
    [InlineData(16384, true)]
    [InlineData(16385, false)]
    public void Interop_RsaModulusSize_IsLimitedTo16384BitsInGoAgeToo(int bits, bool accepted)
    {
        Skip.IfNot(AgeCli.Available, "age CLI not found on PATH");
        var line = RsaPublicKeyWithAModulusOf(bits);

        if (accepted)
            Assert.NotEmpty(AgeCli.Encrypt("x"u8.ToArray(), armored: false, line));
        else
            Assert.Throws<InvalidOperationException>(() => AgeCli.Encrypt("x"u8.ToArray(), armored: false, line));
    }

    private static string RsaPublicKeyWithAModulusOf(int bits) => RsaPublicKey(SshKeys.NoSmallFactors(bits));

    private static string RsaPublicKey(Org.BouncyCastle.Math.BigInteger modulus, uint exponent = 65537)
    {
        byte[] wire = [.. Field("ssh-rsa"u8.ToArray()), .. Field(Mpint(exponent)), .. Field(modulus.ToByteArray())];
        return $"ssh-rsa {Convert.ToBase64String(wire)}";
    }

    // BouncyCastle tests an RSA modulus for being prime whenever it builds a key, which takes ten
    // seconds at 16384 bits. go-age has no such test and reads this key, so AgeSharp does too.
    [Fact]
    public void ParseSshRecipient_RsaModulusThatIsPrime_IsRead() =>
        Assert.IsType<SshRsaRecipient>(Recipients.ParseOne(RsaPublicKey(SshKeys.Prime2048)));

    private static readonly Dictionary<string, string> RsaPems = new()
    {
        { "openssh", SshFixture("rsa_plain") },
        { "openssh, read by SSH.NET", SshFixture("rsa_plain_leading_zeros") },
        { "pkcs#1", SshKeys.RsaPem() },
        { "pkcs#8", SshFixture("rsa_pkcs8_large_exponent") },
    };

    public static TheoryData<string> RsaPrivateKeys => [.. RsaPems.Keys];

    // The modulus of a private key is p times q, never prime, so only the time shows the test:
    // reading the key, recipient and all, takes a fraction of what testing it once does.
    [Theory]
    [MemberData(nameof(RsaPrivateKeys))]
    public void ParseSshIdentity_Rsa_DoesNotTestTheModulusForBeingPrime(string format)
    {
        var pem = RsaPems[format];
        var modulus = ((RsaPrivateCrtKeyParameters)SshKeyParser.ParsePrivateKey(pem).privateKey).Modulus;
        var testing = Fastest(() => Org.BouncyCastle.Math.Primes.EnhancedMRProbablePrimeTest(modulus, new SecureRandom(), 1));

        var reading = Fastest(() => ((SshRsaIdentity)SshIdentity.Parse(pem)).Recipient);

        Assert.True(reading < testing / 2, $"read in {reading.TotalMilliseconds:F1} ms, where one test takes {testing.TotalMilliseconds:F1} ms");
    }

    // An OpenSSH file with an Ed25519 key, whose public key is a DSA one. go-age goes by the private key
    // and reads it. BouncyCastle also reads the public key, and raises its y to the power of q. The key
    // is read either way, so only the time shows it.
    [Fact]
    public void ParseSshIdentity_NextToADsaPublicKey_IsReadWithoutCheckingThatOne()
    {
        var number = Org.BouncyCastle.Math.BigInteger.One.ShiftLeft(3072).Subtract(Org.BouncyCastle.Math.BigInteger.One);
        var (two, three) = (Org.BouncyCastle.Math.BigInteger.Two, Org.BouncyCastle.Math.BigInteger.Three);
        byte[] dsa = [.. Field("ssh-dss"u8.ToArray()), .. new[] { number, number, two, three }.SelectMany(n => Field(n.ToByteArray()))];
        var (before, _, section) = OpenSshParts("ed25519_plain");
        var pem = Pem("OPENSSH PRIVATE KEY", [.. before, .. Field(dsa), .. Field(section)]);
        var checking = Fastest(() => three.ModPow(number, number));

        var reading = Fastest(() => SshIdentity.Parse(pem));

        Assert.Equal(SshIdentity.Parse(SshFixture("ed25519_plain")).Recipient.ToString(), SshIdentity.Parse(pem).Recipient.ToString());
        Assert.True(reading < checking / 2, $"read in {reading.TotalMilliseconds:F1} ms, where checking the other key takes {checking.TotalMilliseconds:F1} ms");
    }

    private static TimeSpan Fastest(Func<object> act) => Enumerable.Range(0, 5).Min(_ =>
    {
        var clock = System.Diagnostics.Stopwatch.StartNew();
        act();
        return clock.Elapsed;
    });

    // BouncyCastle is the application's too: the keys it builds itself are tested as before, and its
    // DSA keys (here with y = 2, which is 1 to the power of q = 3, modulo p = 7) are not refused.
    [Fact]
    public void ParseSshRecipient_LeavesTheTestOnForTheApplication()
    {
        Recipients.ParseOne(RsaPublicKey(SshKeys.Prime2048));
        Assert.Throws<FormatException>(() => Recipients.ParseOne(RsaPublicKeyWithAModulusOf(16385)));

        Assert.Throws<ArgumentException>(() => new RsaKeyParameters(false, SshKeys.Prime2048, Org.BouncyCastle.Math.BigInteger.ValueOf(65537)));
        _ = new DsaPublicKeyParameters(Org.BouncyCastle.Math.BigInteger.Two, new DsaParameters(
            Org.BouncyCastle.Math.BigInteger.ValueOf(7), Org.BouncyCastle.Math.BigInteger.Three, Org.BouncyCastle.Math.BigInteger.Two));
    }

    // PKCS#1 and PKCS#8 keys, which BouncyCastle's PEM reader turns into key parameters itself.
    [Theory]
    [InlineData("RSA PRIVATE KEY")]
    [InlineData("PRIVATE KEY")]
    public void ParseSshIdentity_PemRsaWithAnEvenExponent_SaysSo(string pemType)
    {
        var key = (RsaPrivateCrtKeyParameters)Rsa1024.Private;
        var rsa = new Org.BouncyCastle.Asn1.Pkcs.RsaPrivateKeyStructure(
            key.Modulus, Org.BouncyCastle.Math.BigInteger.ValueOf(65538), key.Exponent,
            key.P, key.Q, key.DP, key.DQ, key.QInv);
        var der = pemType == "PRIVATE KEY"
            ? new Org.BouncyCastle.Asn1.Pkcs.PrivateKeyInfo(
                new Org.BouncyCastle.Asn1.X509.AlgorithmIdentifier(Org.BouncyCastle.Asn1.Pkcs.PkcsObjectIdentifiers.RsaEncryption, Org.BouncyCastle.Asn1.DerNull.Instance),
                rsa).GetDerEncoded()
            : rsa.GetDerEncoded();
        var pem = $"-----BEGIN {pemType}-----\n{Convert.ToBase64String(der, Base64FormattingOptions.InsertLineBreaks)}\n-----END {pemType}-----\n";

        var ex = Assert.Throws<FormatException>(() => SshIdentity.Parse(pem));

        Assert.Contains("incorrect public exponent", ex.Message);
    }

    // The modulus must be p·q, in PKCS#1 as in an OpenSSH key.
    [Fact]
    public void ParseSshIdentity_Pkcs1RsaWithAnotherModulus_SaysItsPartsDoNotBelongTogether()
    {
        var key = (RsaPrivateCrtKeyParameters)Rsa1024.Private;
        var der = new Org.BouncyCastle.Asn1.Pkcs.RsaPrivateKeyStructure(
            key.Modulus.Add(Org.BouncyCastle.Math.BigInteger.One), key.PublicExponent, key.Exponent,
            key.P, key.Q, key.DP, key.DQ, key.QInv).GetDerEncoded();
        var pem = $"-----BEGIN RSA PRIVATE KEY-----\n{Convert.ToBase64String(der, Base64FormattingOptions.InsertLineBreaks)}\n-----END RSA PRIVATE KEY-----\n";

        var ex = Assert.Throws<FormatException>(() => SshIdentity.Parse(pem));

        Assert.Equal(PartsOfDifferentKeys, ex.Message);
    }

    // An ssh-rsa key cut off in a length field or in the number after it, or with an empty
    // exponent, is refused as BouncyCastle reports it.
    [Theory]
    [InlineData(new byte[] { 0, 0 })]
    [InlineData(new byte[] { 0, 0, 0, 9, 1 })]
    [InlineData(new byte[] { 0, 0, 0, 0, 0, 0, 0, 1, 1 })]
    public void ParseSshRecipient_RsaCutOff_KeepsBouncyCastlesError(byte[] after)
    {
        byte[] wire = [.. Field("ssh-rsa"u8.ToArray()), .. after];

        var ex = Assert.Throws<FormatException>(() => Recipients.ParseOne($"ssh-rsa {Convert.ToBase64String(wire)}"));

        Assert.StartsWith("invalid ssh-rsa public key", ex.Message);
    }

    // In a private key, an exponent RSA cannot have is refused in Go's words as well.
    [Theory]
    [InlineData(2)]
    [InlineData(65538)]
    [InlineData(1)]
    public void ParseSshIdentity_RsaWithAForbiddenExponent_SaysSo(int exponent)
    {
        var ex = Assert.Throws<FormatException>(() => SshIdentity.Parse(RsaKey(key => With(key, E, exponent))));

        Assert.Contains("incorrect public exponent", ex.Message);
    }

    private static System.Numerics.BigInteger[] With(System.Numerics.BigInteger[] key, int field, System.Numerics.BigInteger value)
    {
        var changed = (System.Numerics.BigInteger[])key.Clone();
        changed[field] = value;
        return changed;
    }

    /// <summary>
    /// The unprotected rsa_plain fixture, written by ssh-keygen, with the numbers of its private
    /// key changed. The private section is: two check numbers, the key type, n, e, d, iqmp, p,
    /// q and the comment, then padding to 8 bytes.
    /// </summary>
    private static string RsaKey(Func<System.Numerics.BigInteger[], System.Numerics.BigInteger[]> change)
    {
        var (beforeTheKeys, publicKey, section) = OpenSshParts("rsa_plain");

        var position = 8;
        var keyType = ReadField(section, ref position);
        var numbers = new System.Numerics.BigInteger[6];
        for (var i = 0; i < numbers.Length; i++)
            numbers[i] = new System.Numerics.BigInteger(ReadField(section, ref position), isUnsigned: false, isBigEndian: true);
        var comment = ReadField(section, ref position);

        byte[] changed = [.. section[..8], .. Field(keyType), .. change(numbers).SelectMany(number => Field(Mpint(number))), .. Field(comment)];
        byte[] padding = [.. Enumerable.Range(1, (8 - changed.Length % 8) % 8).Select(i => (byte)i)];

        return Pem("OPENSSH PRIVATE KEY", [.. beforeTheKeys, .. Field(publicKey), .. Field([.. changed, .. padding])]);
    }

    // An unprotected OpenSSH key file: the magic, the cipher, the KDF, its options and the key
    // count, then the public key, then the private section.
    private static (byte[] BeforeTheKeys, byte[] PublicKey, byte[] Section) OpenSshParts(string fixture)
    {
        var blob = Convert.FromBase64String(string.Concat(SshFixture(fixture).Split('\n').Where(line => !line.StartsWith("-----"))));

        var offset = "openssh-key-v1\0".Length;
        for (var field = 0; field < 3; field++)
            ReadField(blob, ref offset);
        offset += 4;

        return (blob[..offset], ReadField(blob, ref offset), ReadField(blob, ref offset));
    }

    private static string SshFixture(string name) =>
        File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "TestData", "EncryptedSsh", name));

    private static byte[] ReadField(byte[] from, ref int offset)
    {
        var length = (int)BinaryPrimitives.ReadUInt32BigEndian(from.AsSpan(offset));
        var field = from.AsSpan(offset + 4, length).ToArray();
        offset += 4 + length;
        return field;
    }

    private static byte[] Field(byte[] value)
    {
        var field = new byte[4 + value.Length];
        BinaryPrimitives.WriteUInt32BigEndian(field, (uint)value.Length);
        value.CopyTo(field, 4);
        return field;
    }

    // An SSH mpint: big-endian two's complement in as few bytes as it takes, and none for zero.
    private static byte[] Mpint(System.Numerics.BigInteger value) =>
        value.IsZero ? [] : value.ToByteArray(isUnsigned: false, isBigEndian: true);

    private static AsymmetricCipherKeyPair GenerateRsa(int bits)
    {
        var generator = new RsaKeyPairGenerator();
        generator.Init(new KeyGenerationParameters(new SecureRandom(), bits));
        return generator.GenerateKeyPair();
    }

    private static AsymmetricCipherKeyPair EcdsaP256()
    {
        var generator = new ECKeyPairGenerator();
        generator.Init(new ECKeyGenerationParameters(
            Org.BouncyCastle.Asn1.Sec.SecObjectIdentifiers.SecP256r1, new SecureRandom()));
        return generator.GenerateKeyPair();
    }

    private static string Wire(AsymmetricCipherKeyPair pair) =>
        Convert.ToBase64String(OpenSshPublicKeyUtilities.EncodePublicKey(pair.Public));

    private static string EncryptedPem(Org.BouncyCastle.Utilities.IO.Pem.PemObjectGenerator generator)
    {
        using var text = new StringWriter();
        new PemWriter(text).WriteObject(generator);
        return text.ToString();
    }

    /// <summary>
    /// The openssh-key-v1 layout ssh-keygen -N writes: the cipher and KDF are named up front, so
    /// the key reads as passphrase-protected before its encrypted section is ever looked at.
    /// </summary>
    private static string PassphraseProtectedOpenSsh()
    {
        using var blob = new MemoryStream();
        blob.Write("openssh-key-v1\0"u8);
        WriteString(blob, "aes256-ctr"u8);
        WriteString(blob, "bcrypt"u8);
        WriteString(blob, RandomNumberGenerator.GetBytes(24));
        WriteUInt32(blob, 1);
        WriteString(blob, Ed25519Wire);
        WriteString(blob, RandomNumberGenerator.GetBytes(160));
        return Pem("OPENSSH PRIVATE KEY", blob.ToArray());

        static void WriteString(Stream s, ReadOnlySpan<byte> value)
        {
            WriteUInt32(s, (uint)value.Length);
            s.Write(value);
        }

        static void WriteUInt32(Stream s, uint value)
        {
            Span<byte> be = stackalloc byte[4];
            BinaryPrimitives.WriteUInt32BigEndian(be, value);
            s.Write(be);
        }
    }

    private static string Pem(string label, byte[] body)
    {
        var sb = new StringBuilder().Append($"-----BEGIN {label}-----\n");
        var b64 = Convert.ToBase64String(body);
        for (var i = 0; i < b64.Length; i += 70)
            sb.Append(b64.AsSpan(i, Math.Min(70, b64.Length - i))).Append('\n');
        return sb.Append($"-----END {label}-----\n").ToString();
    }
}
