using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using AgeSharp;
using AgeSharp.Crypto.Encodings;
using Xunit;

namespace Age.Tests.Interop;

/// <summary>
/// AgeSharp's key parsers accept exactly what go-age's library accepts. Each parser is paired
/// with the go-age function it follows, both are given the same inputs (fixed keys in many
/// shapes, and junk), and every input one accepts and the other refuses is a failure, unless
/// <see cref="KnownDifferences"/> names it with its reason.
/// </summary>
/// <remarks>
/// <para>
/// go-age's answers come from <c>tools/go-age-oracle</c>, which only calls go-age's functions.
/// The pairing (which go-age function, and which of its facts, stands for which AgeSharp
/// parser) is the table in <see cref="Pairs"/>, and nowhere else.
/// </para>
/// <para>
/// <c>Recipients.ParseOne</c>, <c>Identities.ParseOne</c>, and <c>Recipients.Parse</c> and
/// <c>Identities.Parse</c> on SSH, tagged or plugin lines are not compared: they follow go-age's
/// <c>age</c> command, whose parsing is not part of its library (plugin recipients only for a
/// caller that allows plugins). The file parsers are compared on files of native keys (X25519 and
/// ML-KEM-768-X25519), comments, blank lines and junk.
/// </para>
/// </remarks>
public class GoAgeParsingTests
{
    // Fixed keys, so a failure names the same input every run: from the C2SP vectors, the tagv2
    // vectors and the SSH fixtures.
    private const string X25519Identity = "AGE-SECRET-KEY-1EGTZVFFV20835NWYV6270LXYVK2VKNX2MMDKWYKLMGR48UAWX40Q2P2LM0";
    private const string HybridIdentity = "AGE-SECRET-KEY-PQ-1HZLGZUPT4ETPKDEV8HSGFDCYZ4E522W0A7PU2LHT8EH9W6YLNC3SW78XKG";

    private static string TestData(params string[] path) =>
        File.ReadAllText(Path.Combine([AppContext.BaseDirectory, "TestData", .. path]));

    private static string TagV2Recipient(string stanzaType) =>
        JsonDocument.Parse(TestData("Hpke", "c2sp-tagv2-vectors.json")).RootElement.GetProperty("vectors").EnumerateArray()
            .First(v => v.GetProperty("stanzaType").GetString() == stanzaType).GetProperty("recipient").GetString()!;

    private static Dictionary<string, string> Keys()
    {
        using var x25519 = AgeSharp.X25519Identity.Parse(X25519Identity);
        using var hybrid = MlKem768X25519Identity.Parse(HybridIdentity);

        return new()
        {
            ["x25519-identity"] = X25519Identity,
            ["x25519-recipient"] = x25519.Recipient.ToString(),
            ["hybrid-identity"] = HybridIdentity,
            ["hybrid-recipient"] = hybrid.Recipient.ToString(),
            ["tag-recipient"] = TagV2Recipient("p256tagv2"),
            ["tagpq-recipient"] = TagV2Recipient("mlkem768p256tagv2"),
            ["ssh-ed25519-public"] = TestData("EncryptedSsh", "ed25519_plain.pub").TrimEnd('\n'),
            ["ssh-rsa-public"] = TestData("EncryptedSsh", "rsa_plain.pub").TrimEnd('\n'),
            ["ssh-ed25519-public-bare"] = string.Join(' ', TestData("EncryptedSsh", "ed25519_plain.pub").Split(' ').Take(2)),
            ["ssh-ed25519-private"] = TestData("EncryptedSsh", "ed25519_plain"),
            ["ssh-rsa-private"] = TestData("EncryptedSsh", "rsa_plain"),
            ["ssh-ed25519-protected"] = TestData("EncryptedSsh", "ed25519_aes256ctr"),
            ["ssh-rsa-legacy-pem"] = TestData("EncryptedSsh", "rsa_legacy_pem"),
            ["plugin-recipient"] = Bech32.Encode("age1example", [1, 2, 3]),
            ["plugin-identity"] = Bech32.Encode("age-plugin-example-", [1, 2, 3]).ToUpperInvariant(),
        };
    }

    private static readonly (string Name, Func<string, string> Shape)[] Shapes =
    [
        ("as-is", k => k),
        ("trailing-lf", k => k + "\n"),
        ("trailing-crlf", k => k + "\r\n"),
        ("trailing-cr", k => k + "\r"),
        ("trailing-cr-crlf", k => k + "\r\r\n"),
        ("cr-and-more-after", k => k + "\rmore\r"),
        ("leading-cr", k => "\r" + k),
        ("two-trailing-lf", k => k + "\n\n"),
        ("leading-lf", k => "\n" + k),
        ("leading-space", k => " " + k),
        ("trailing-space", k => k + " "),
        ("leading-tab", k => "\t" + k),
        ("uppercase", k => k.ToUpperInvariant()),
        ("lowercase", k => k.ToLowerInvariant()),
        ("comment-line-before", k => "# a comment\n" + k),
        ("junk-line-before", k => "some text\n" + k),
        ("comment-line-after", k => k + "\n# a comment"),
        ("twice-on-two-lines", k => k + "\n" + k),
        ("word-after", k => k + " comment"),
        ("age-plugin-after", k => k + " me@age-plugin-host"),
        ("secret-key-after", k => k + " AGE-SECRET-KEY-backup"),
        ("begin-after", k => k + " -----BEGIN"),
        ("hash-after", k => k + " # comment"),
        ("options-before", k => "restrict " + k),
        ("options-and-a-tab-before", k => "restrict\t" + k),
        ("quoted-options-before", k => "command=\"echo a b\",no-pty " + k),
        ("escaped-quote-options-before", k => "command=\"echo \\\"a b\\\"\" " + k),
        ("leading-quote-options-before", k => "\"a b\" " + k),
        ("tab-separated", k => k.IndexOf(' ') is var i and >= 0 ? k[..i] + "\t" + k[(i + 1)..] : k),
        ("no-break-space-after-the-first-space", k => k.IndexOf(' ') is var i and >= 0 ? k.Insert(i + 1, "\u00a0") : k),
    ];

    // An ECDSA key, which go-age reads as a key and then refuses, and AgeSharp refuses.
    private const string EcdsaPublicKey =
        "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBAGNCr3jcNBqBbqdjMZgY4Cq2h3U57ZctLMjBMtLLPm9QcS0DeOlIQr3ENe1eaRbRPs1SKa1gNejlHyAla5fRIQ= test";

    // ssh-keygen -s ca -I id -n me user.pub
    private const string Certificate =
        "AAAAIHNzaC1lZDI1NTE5LWNlcnQtdjAxQG9wZW5zc2guY29tAAAAILa5cTnflk5tNMWw8iVMwDuWDkpJETuxGWKPbJFV0fNiAAAAIM9UGP0LfP9Zt0hpaD1nZX0vEGP1COK3UjmBUxVyHjjdAAAAAAAAAAAAAAABAAAAAmlkAAAABgAAAAJtZQAAAAAAAAAA//////////8AAAAAAAAAggAAABVwZXJtaXQtWDExLWZvcndhcmRpbmcAAAAAAAAAF3Blcm1pdC1hZ2VudC1mb3J3YXJkaW5nAAAAAAAAABZwZXJtaXQtcG9ydC1mb3J3YXJkaW5nAAAAAAAAAApwZXJtaXQtcHR5AAAAAAAAAA5wZXJtaXQtdXNlci1yYwAAAAAAAAAAAAAAMwAAAAtzc2gtZWQyNTUxOQAAACCOPchr+6TMkKii+UZD3gC6LaYWf8oWXJz2cqdRA+kZFwAAAFMAAAALc3NoLWVkMjU1MTkAAABAOOqRhBdDAqLO7gupZTpEl4/IGXh0f6qJ0LfPM8DZnPnHlwoxR7qXuSfsTsHwcUDMnQu6ntJtD+WBkRnx+oB1Bg==";

    // Keys x/crypto reads and age does not work with: whole, which go-age refuses for their type, and
    // with something wrong, which makes them no key, so that go-age reads the next line.
    private static IEnumerable<(string Name, string Line)> CertificatesAndSecurityKeys()
    {
        const string certificate = "ssh-ed25519-cert-v01@openssh.com", ed25519 = "sk-ssh-ed25519@openssh.com", ecdsa = "sk-ecdsa-sha2-nistp256@openssh.com";
        var point = Convert.FromBase64String(EcdsaPublicKey.Split(' ')[1])[^65..];

        (string Type, byte[] Key)[] keys =
        [
            (certificate, Convert.FromBase64String(Certificate)),
            (ed25519, [.. Field(Encoding.ASCII.GetBytes(ed25519)), .. Field(new byte[32]), .. Field("ssh:"u8.ToArray())]),
            (ecdsa, [.. Field(Encoding.ASCII.GetBytes(ecdsa)), .. Field("nistp256"u8.ToArray()), .. Field(point), .. Field("ssh:"u8.ToArray())]),
            CertificateFor("sk-ssh-ed25519", [.. Field(new byte[32]), .. Field("ssh:"u8.ToArray())]),
            CertificateFor("sk-ecdsa-sha2-nistp256", [.. Field("nistp256"u8.ToArray()), .. Field(point), .. Field("ssh:"u8.ToArray())]),
            Ecdsa("nistp384", ECCurve.NamedCurves.nistP384),
            Ecdsa("nistp521", ECCurve.NamedCurves.nistP521),
        ];

        foreach (var (type, key) in keys)
        {
            yield return (type, $"{type} {Convert.ToBase64String(key)}");
            yield return ($"{type} after options", $"no-pty {type} {Convert.ToBase64String(key)}");
            yield return ($"{type}, truncated", $"{type} {Convert.ToBase64String(key[..^3])}");
            yield return ($"{type}, with a byte after it", $"{type} {Convert.ToBase64String([.. key, 0])}");
            yield return ($"{type}, its type only", $"{type} {Convert.ToBase64String(Field(Encoding.ASCII.GetBytes(type)))}");
            yield return ($"{type} over ssh-ed25519 key data", $"{type} AAAAC3NzaC1lZDI1NTE5AAAAIGJQGjgPbMDwrhAEaWNKLdSIHAxiKJDtMCmLj7Zeg844");
        }

        // Its type and its length, 36 bytes; a nonce and a key of 36 each; and then half of its serial number.
        yield return ("certificate cut off in its serial number", $"{certificate} {Convert.ToBase64String(keys[0].Key[..(3 * 36 + 4)])}");
        yield return ("sk-ssh-ed25519 key of 31 bytes", $"{ed25519} {Convert.ToBase64String([.. Field(Encoding.ASCII.GetBytes(ed25519)), .. Field(new byte[31]), .. Field("ssh:"u8.ToArray())])}");
        yield return ("sk-ecdsa key that is no point", $"{ecdsa} {Convert.ToBase64String([.. Field(Encoding.ASCII.GetBytes(ecdsa)), .. Field("nistp256"u8.ToArray()), .. Field([4, .. new byte[64]]), .. Field("ssh:"u8.ToArray())])}");
        yield return ("sk-ecdsa key on another curve", $"{ecdsa} {Convert.ToBase64String([.. Field(Encoding.ASCII.GetBytes(ecdsa)), .. Field("nistp384"u8.ToArray()), .. Field(point), .. Field("ssh:"u8.ToArray())])}");
    }

    // The certificate above, its key replaced: the type, the nonce and the key take 36 bytes each.
    private static (string Type, byte[] Key) CertificateFor(string keyType, byte[] keyFields)
    {
        var type = $"{keyType}-cert-v01@openssh.com";
        var certificate = Convert.FromBase64String(Certificate);
        return (type, [.. Field(Encoding.ASCII.GetBytes(type)), .. certificate[36..72], .. keyFields, .. certificate[108..]]);
    }

    private static (string Type, byte[] Key) Ecdsa(string name, ECCurve curve)
    {
        using var key = ECDsa.Create(curve);
        var point = key.ExportParameters(false).Q;
        return ($"ecdsa-sha2-{name}", [.. Field(Encoding.ASCII.GetBytes($"ecdsa-sha2-{name}")), .. Field(Encoding.ASCII.GetBytes(name)), .. Field([4, .. point.X!, .. point.Y!])]);
    }

    // An ECDSA key whose data names another curve than its type.
    private static string EcdsaKeyNaming(string curve)
    {
        var key = Convert.FromBase64String(EcdsaPublicKey.Split(' ')[1]);
        return $"ecdsa-sha2-nistp256 {Convert.ToBase64String([.. key[..(4 + 19)], .. Field(Encoding.ASCII.GetBytes(curve)), .. key[(4 + 19 + 4 + 8)..]])}";
    }

    /// <summary>Inputs that mix keys, for the rules about which line is read.</summary>
    private static IEnumerable<(string Name, string Input)> Mixed()
    {
        var keys = Keys();
        yield return ("ecdsa key", EcdsaPublicKey);
        yield return ("ecdsa key, then ssh-ed25519 key", $"{EcdsaPublicKey}\n{keys["ssh-ed25519-public"]}");
        yield return ("ecdsa key naming no curve, then ssh-ed25519 key", $"{EcdsaKeyNaming("nIstp256")}\n{keys["ssh-ed25519-public"]}");
        yield return ("ecdsa key naming another curve, then ssh-ed25519 key", $"{EcdsaKeyNaming("nistp384")}\n{keys["ssh-ed25519-public"]}");
        yield return ("ecdsa key naming its curve, then ssh-ed25519 key", $"{EcdsaKeyNaming("nistp256")}\n{keys["ssh-ed25519-public"]}");
        yield return ("age identity line, then ssh-ed25519 key", $"{X25519Identity} x\n{keys["ssh-ed25519-public"]}");
        yield return ("broken ssh-ed25519 key with an age-plugin comment", "ssh-ed25519 AAAAbroken me@age-plugin-host");
        yield return ("unmatched quote in options", $"command=\"x {keys["ssh-ed25519-public"]}");
        yield return ("private key after a public key line", $"{keys["ssh-ed25519-public"]}\n{keys["ssh-ed25519-private"]}");
        yield return ("ssh-rsa key with a prime modulus", RsaLine(65537, SshKeys.Prime2048.ToByteArray()));

        // Numbers with more zeros before them than they need, and a modulus that no key generator makes.
        var modulus2048 = SshKeys.NoSmallFactors(2048);
        yield return ("ssh-rsa key with a zero before its exponent", RsaLine([0, 1, 0, 1], modulus2048.ToByteArray()));
        yield return ("ssh-rsa key with two zeros before its modulus", RsaLine([1, 0, 1], [0, .. modulus2048.ToByteArray()]));
        yield return ("ssh-rsa key with a modulus that 3 divides", RsaLine(65537, SshKeys.NoSmallFactors(2047).Multiply(Org.BouncyCastle.Math.BigInteger.Three).ToByteArray()));

        // Keys that are refused, alone and before a good key: whether the refusal ends the
        // search or the next line is read is go-age's to say.
        var good = keys["ssh-ed25519-public"];
        var ed25519Wire = Convert.FromBase64String(good.Split(' ')[1]);
        (string Name, string Line)[] refused =
        [
            ("truncated ssh-ed25519 key", $"ssh-ed25519 {Convert.ToBase64String(ed25519Wire[..^10])}"),
            ("truncated ecdsa key", $"ecdsa-sha2-nistp256 {Convert.ToBase64String(Convert.FromBase64String(EcdsaPublicKey.Split(' ')[1])[..^10])}"),
            ("ssh-rsa key with an even exponent", RsaLine(65538, modulus2048.ToByteArray())),
            ("ssh-rsa key with an exponent over 24 bits", RsaLine((1 << 24) + 1, modulus2048.ToByteArray())),
            ("ssh-rsa key with a byte after it", RsaLine([1, 0, 1], modulus2048.ToByteArray(), 0)),
            ("ssh-rsa key of 16385 bits", RsaLine(65537, SshKeys.NoSmallFactors(16385).ToByteArray())),
            ("ssh-rsa key of 1024 bits", RsaLine(65537, SshKeys.NoSmallFactors(1024).ToByteArray())),
            ("ssh-dss stub", "ssh-dss AAAAB3NzaC1kc3MAAAAA"),
            ("ssh-rsa type over ssh-ed25519 key data", $"ssh-rsa {good.Split(' ')[1]}"),
            (EvenModulus, RsaLine(65537, modulus2048.Add(Org.BouncyCastle.Math.BigInteger.One).ToByteArray())),
            (NegativeModulus, RsaLine(65537, modulus2048.Negate().ToByteArray())),
            // 2 is no y of a point on the curve, and 33 bytes are one too many.
            ("ssh-ed25519 key that is no point", $"ssh-ed25519 {Convert.ToBase64String([.. ed25519Wire[..^32], 2, .. new byte[31]])}"),
            ("ssh-ed25519 key of 33 bytes", $"ssh-ed25519 {Convert.ToBase64String([.. ed25519Wire[..^33], 33, .. ed25519Wire[^32..], 0])}"),
            ("ssh-ed25519 key with a byte after it", $"ssh-ed25519 {Convert.ToBase64String([.. ed25519Wire, 0])}"),
        ];

        foreach (var (name, line) in refused.Concat(DsaKeys()).Concat(CertificatesAndSecurityKeys()))
        {
            yield return (name, line);
            yield return ($"{name}, then ssh-ed25519 key", $"{line}\n{good}");
        }

        foreach (var file in PrivateKeyFiles(keys))
            yield return file;
    }

    // Private keys of types age does not read, and what go-age goes by for the types it does: the private
    // key in an OpenSSH file, whatever public key is next to it, and in PEM the exact label.
    private static IEnumerable<(string Name, string Input)> PrivateKeyFiles(Dictionary<string, string> keys)
    {
        System.Numerics.BigInteger[] dsaNumbers = [(System.Numerics.BigInteger.One << 1024) - 1, System.Numerics.BigInteger.One << 159, 2, 3];
        var dsaWire = Convert.FromBase64String(DsaLine(dsaNumbers).Split(' ')[1]);
        var dsaDer = new AsnWriter(AsnEncodingRules.DER);

        using (dsaDer.PushSequence())
            foreach (var number in (System.Numerics.BigInteger[])[0, .. dsaNumbers, 1])
                dsaDer.WriteInteger(number);

        yield return ("dsa private key", PemEncoding.WriteString("DSA PRIVATE KEY", dsaDer.Encode()));
        yield return ("dsa private key in openssh format", OpenSshFile(keys, "ssh-ed25519", dsaWire, privateSection: Field([.. new byte[8], .. dsaWire])));
        yield return ("ssh-ed25519 private key next to an ssh-dss public key", OpenSshFile(keys, "ssh-ed25519", dsaWire));
        yield return ("ssh-rsa private key next to an ssh-dss public key", OpenSshFile(keys, "ssh-rsa", dsaWire));

        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        yield return ("ecdsa private key", ecdsa.ExportECPrivateKeyPem());
        yield return ("ecdsa private key in pkcs#8", ecdsa.ExportPkcs8PrivateKeyPem());

        // Every format, in every shape that pem.Decode has a say in.
        (string Name, string File)[] files =
            [("openssh", keys["ssh-ed25519-private"]), ("protected openssh", keys["ssh-ed25519-protected"]), ("pkcs#1", RsaPkcs1), ("pkcs#8", RsaPkcs8)];

        foreach (var (name, file) in files)
            foreach (var (shape, apply) in PemShapes)
                yield return ($"{name} private key, {shape}", apply(file));

        yield return ("ssh-rsa private key in pkcs#1", RsaPkcs1);
        yield return ("ssh-rsa private key in pkcs#1, two spaces in its label", RsaPkcs1.Replace("RSA PRIVATE", "RSA  PRIVATE"));

        // The version is the first number: after the sequence's tag and length, four bytes, and its own, two.
        var version1 = Convert.FromBase64String(RsaPkcs1[PemEncoding.Find(RsaPkcs1).Base64Data]);
        version1[6] = 1;
        yield return (Pkcs1Version1, PemEncoding.WriteString("RSA PRIVATE KEY", version1));
    }

    private static readonly (string Name, Func<string, string> Shape)[] PemShapes =
    [
        ("space before the dashes of its label", k => k.Replace("KEY-----", "KEY -----")),
        ("indented end line", k => k.Replace("\n-----END", "\n -----END")),
        ("on one line", k => k.Replace('\n', ' ')),
        ("form feed in its base64", k => k.Insert(k.IndexOf('\n') + 9, "\f")),
        ("begin line twice", k => k[..(k.IndexOf('\n') + 1)] + k),
        ("broken block before it", k => "-----BEGIN PRIVATE KEY-----\n****\n-----END PRIVATE KEY-----\n" + k),
        ("another key after it", k => k + SshKeys.Ed25519Pem()),
        ("another format named before it", k => "BEGIN OPENSSH PRIVATE KEY\n" + k),
        ("header", k => k.Insert(k.IndexOf('\n') + 1, "Comment: x\n\n")),
        ("header that says it is encrypted", k => k.Insert(k.IndexOf('\n') + 1, "Proc-Type: 4,ENCRYPTED\n\n")),
    ];

    private const string EvenModulus = "ssh-rsa key with an even modulus";
    private const string NegativeModulus = "ssh-rsa key with a negative modulus";
    private const string Pkcs1Version1 = "ssh-rsa private key in pkcs#1, version 1";
    private static readonly string RsaPkcs1 = SshKeys.RsaPem();
    private static readonly string RsaPkcs8 = SshKeys.RsaPkcs8Pem();

    // The OpenSSH private key file of this type with another public key, and its own private section or another.
    private static string OpenSshFile(Dictionary<string, string> keys, string type, byte[] publicKey, byte[]? privateSection = null)
    {
        var file = keys[$"{type}-private"];
        var blob = Convert.FromBase64String(file[PemEncoding.Find(file).Base64Data]);
        var ownPublicKey = Field(Convert.FromBase64String(keys[$"{type}-public"].Split(' ')[1]));
        var start = blob.AsSpan().IndexOf(ownPublicKey);

        return PemEncoding.WriteString("OPENSSH PRIVATE KEY", [.. blob[..start], .. Field(publicKey), .. privateSection ?? blob[(start + ownPublicKey.Length)..]]);
    }

    // x/crypto reads one size of DSA key, with p of 1024 bits and q of 160, and asks that g and y
    // lie between 0 and p. BouncyCastle reads all sizes and asks that y to the power of q is 1
    // modulo p instead: with these p and q, a y of 2 is, and one of 3 is not.
    private static IEnumerable<(string Name, string Line)> DsaKeys()
    {
        var one = System.Numerics.BigInteger.One;
        var p = (one << 1024) - 1;
        var q = one << 159;

        yield return ("ssh-dss key", DsaLine(p, q, 2, 3));
        yield return ("ssh-dss key with a p of 2048 bits", DsaLine((one << 2048) - 1, q, 2, 2));
        yield return ("ssh-dss key with a q of 161 bits", DsaLine(p, q * 2, 2, 2));
        yield return ("ssh-dss key with a q of -2^159", DsaLine(p, -q, 2, 2));
        yield return ("ssh-dss key with a q of -2^160", DsaLine(p, -q * 2, 2, 2));
        yield return ("ssh-dss key with a g of 0", DsaLine(p, q, 0, 2));
        yield return ("ssh-dss key with a g of p", DsaLine(p, q, p, 2));
        yield return ("ssh-dss key with a y of 0", DsaLine(p, q, 2, 0));
        yield return ("ssh-dss key with a y of p", DsaLine(p, q, 2, p));
        yield return ("ssh-dss key with a number too many", DsaLine(p, q, 2, 2, 2));
    }

    private static string DsaLine(params System.Numerics.BigInteger[] numbers)
    {
        byte[] wire = [.. Field("ssh-dss"u8.ToArray()), .. numbers.SelectMany(number => Field(number.ToByteArray(isBigEndian: true)))];
        return $"ssh-dss {Convert.ToBase64String(wire)}";
    }

    private static string RsaLine(long exponent, byte[] modulus) =>
        RsaLine(new System.Numerics.BigInteger(exponent).ToByteArray(isBigEndian: true), modulus);

    private static string RsaLine(byte[] exponent, byte[] modulus, params byte[] after) =>
        $"ssh-rsa {Convert.ToBase64String([.. SshKeys.RsaPublicWire(exponent, modulus), .. after])}";

    // An SSH wire field: its length, big-endian, then its bytes.
    private static byte[] Field(byte[] value)
    {
        var field = new byte[4 + value.Length];
        System.Buffers.Binary.BinaryPrimitives.WriteUInt32BigEndian(field, (uint)value.Length);
        value.CopyTo(field, 4);
        return field;
    }

    private static readonly string[] Junk = ["", " ", "#", "\n", "hello", "age1", "age1pq1", "age1tag1", "ssh-ed25519", "-----BEGIN", "AGE-SECRET-KEY-1", "AGE-PLUGIN-"];

    /// <summary>Every key in every shape, and the junk.</summary>
    private static IEnumerable<(string Name, string Input)> SingleInputs() =>
        Keys().SelectMany(key => Shapes.Select(shape => ($"{key.Key} {shape.Name}", shape.Shape(key.Value))))
            .Concat(Junk.Select(j => ($"junk {JsonSerializer.Serialize(j)}", j)))
            .Concat(Mixed());

    /// <summary>Files of native keys, comments, blank lines and junk, for the file parsers.</summary>
    private static IEnumerable<(string Name, string Input)> NativeFiles(bool withTagPq = false)
    {
        var keys = Keys();
        string[] native = ["x25519-identity", "x25519-recipient", "hybrid-identity", "hybrid-recipient"];

        foreach (var name in native)
            foreach (var (shape, apply) in Shapes)
                yield return ($"{name} {shape}", apply(keys[name]));

        yield return ("x25519 and hybrid recipients", $"{keys["x25519-recipient"]}\n{keys["hybrid-recipient"]}\n");
        yield return ("x25519 and hybrid identities", $"{X25519Identity}\n{HybridIdentity}\n");
        yield return ("recipient, blank lines, comments", $"# created\n\n{keys["x25519-recipient"]}\n\n# end\n");
        yield return ("recipient lines with crlf", $"{keys["x25519-recipient"]}\r\n{keys["hybrid-recipient"]}\r\n");
        yield return ("recipient, a line of one cr", $"\r\r\n{keys["x25519-recipient"]}\n");
        yield return ("identity, a line of one cr", $"\r\r\n{X25519Identity}\n");
        yield return ("recipient, a comment ending in cr crlf", $"# mine\r\r\n{keys["x25519-recipient"]}\n");
        yield return ("identity, a comment ending in cr crlf", $"# mine\r\r\n{X25519Identity}\n");
        yield return ("identity among recipients", $"{keys["x25519-recipient"]}\n{X25519Identity}\n");
        yield return ("recipient among identities", $"{X25519Identity}\n{keys["x25519-recipient"]}\n");
        // Not native, but what the post-quantum file parsers are about.
        if (withTagPq)
        {
            yield return ("tagpq recipient line", keys["tagpq-recipient"] + "\n");
            yield return ("hybrid and tagpq recipient lines", $"{keys["hybrid-recipient"]}\n{keys["tagpq-recipient"]}\n");
        }
        yield return ("only comments", "# one\n# two\n");
        yield return ("indented comment", $"  # comment\n{keys["x25519-recipient"]}\n");

        foreach (var j in Junk)
            yield return ($"junk {JsonSerializer.Serialize(j)}", j);
    }

    /// <summary>
    /// An AgeSharp parser, the go-age function it follows (an op of the oracle), and what in
    /// go-age's verdict counts as accepting.
    /// </summary>
    private sealed record Pair(string Parser, Func<string, object> Parse, string Op, Func<GoAgeOracle.Verdict, bool> GoAccepts, Func<IEnumerable<(string Name, string Input)>>? Inputs = null);

    private static readonly Pair[] Pairs =
    [
        new("X25519Recipient.Parse", s => X25519Recipient.Parse(s), "x25519-recipient", v => v.Ok),
        new("X25519Identity.Parse", s => AgeSharp.X25519Identity.Parse(s), "x25519-identity", v => v.Ok),
        new("MlKem768X25519Recipient.Parse", s => MlKem768X25519Recipient.Parse(s), "hybrid-recipient", v => v.Ok),
        new("MlKem768X25519Identity.Parse", s => MlKem768X25519Identity.Parse(s), "hybrid-identity", v => v.Ok),
        // go-age's tag.ParseRecipient reads both tagged types; AgeSharp has a type for each.
        new("P256TagRecipient.Parse", s => P256TagRecipient.Parse(s), "tag-recipient", v => v.Ok && v.Fact("hybrid") == "false"),
        new("MlKem768P256TagRecipient.Parse", s => MlKem768P256TagRecipient.Parse(s), "tag-hybrid-recipient", v => v.Ok),
        // agessh.ParseRecipient reads both SSH types; AgeSharp has a type for each.
        new("SshEd25519Recipient.Parse", s => SshEd25519Recipient.Parse(s), "ssh-recipient", v => v.Ok && v.Fact("type") == "ssh-ed25519"),
        new("SshRsaRecipient.Parse", s => SshRsaRecipient.Parse(s), "ssh-recipient", v => v.Ok && v.Fact("type") == "ssh-rsa"),
        new("SshIdentity.Parse(pem)", s => SshIdentity.Parse(s), "ssh-identity", v => v.Ok),
        // With a passphrase source, a protected key is read too. go-age reads one through
        // agessh.NewEncryptedSSHIdentity, which needs the public key: in the file, or a .pub.
        new("SshIdentity.Parse(pem, passphrase)", s => SshIdentity.Parse(s, () => "hunter2".ToCharArray()), "ssh-identity",
            v => v.Ok || (v.Fact("passphrase-missing") == "true" && v.Fact("public-key-in-file") == "true")),
        new("PluginRecipient.Parse", s => PluginRecipient.Parse(s), "plugin-recipient", v => v.Ok),
        new("PluginIdentity.Parse", s => PluginIdentity.Parse(s), "plugin-identity", v => v.Ok),
        new("Recipients.Parse", s => Recipients.Parse(s), "recipients-file", v => v.Ok, () => NativeFiles()),
        new("Recipients.ParsePostQuantum", s => Recipients.ParsePostQuantum(s), "post-quantum-recipients-file", v => v.Ok, () => NativeFiles(withTagPq: true)),
        new("Identities.Parse", s => Identities.Parse(s), "identities-file", v => v.Ok, () => NativeFiles()),
    ];

    private enum Kind
    {
        /// <summary>AgeSharp differs on purpose; the reason says why.</summary>
        Deliberate,

        /// <summary>Found by this test, not yet decided: to be made to agree, or documented as deliberate.</summary>
        Undecided,
    }

    /// <summary>
    /// Every input on which AgeSharp and go-age disagree, by parser and input name. A difference
    /// not listed here fails the test, and so does one listed here that no longer differs.
    /// </summary>
    private static readonly Dictionary<(string Parser, string Input), (Kind Kind, string Reason)> KnownDifferences = new()
    {
        [("SshIdentity.Parse(pem)", Pkcs1Version1)] = (Kind.Deliberate, MoreThanTwoPrimes),
        [("SshIdentity.Parse(pem, passphrase)", Pkcs1Version1)] = (Kind.Deliberate, MoreThanTwoPrimes),
        [("SshRsaRecipient.Parse", EvenModulus)] = (Kind.Deliberate, CannotEncrypt),
        [("SshRsaRecipient.Parse", $"{EvenModulus}, then ssh-ed25519 key")] = (Kind.Deliberate, CannotEncrypt),
        [("SshRsaRecipient.Parse", NegativeModulus)] = (Kind.Deliberate, CannotBeDecrypted),
        [("SshRsaRecipient.Parse", $"{NegativeModulus}, then ssh-ed25519 key")] = (Kind.Deliberate, CannotBeDecrypted),
    };

    private const string CannotEncrypt = "go-age reads the key, and then cannot encrypt to it";
    private const string CannotBeDecrypted = "go-age reads the key, and its owner cannot decrypt what is encrypted to it";
    private const string MoreThanTwoPrimes =
        "version 1 is for RSA keys of more than two primes, which AgeSharp does not read; Go reads a key of two primes with either version";

    [SkippableFact]
    public void EveryParser_AcceptsWhatGoAgeAccepts()
    {
        Skip.IfNot(GoAgeOracle.Available, $"{GoAgeOracle.Name} not found on PATH (go install -C tools/go-age-oracle .)");

        var cases = Pairs.SelectMany(pair => (pair.Inputs?.Invoke() ?? SingleInputs()).Select(input => (pair, input))).ToList();
        var verdicts = GoAgeOracle.Ask([.. cases.Select(c => new GoAgeOracle.Question(c.pair.Op, c.input.Input))]);

        var problems = new List<string>();
        var bothAccept = new HashSet<string>();

        for (var i = 0; i < cases.Count; i++)
        {
            var (pair, (name, input)) = cases[i];
            var goAccepts = pair.GoAccepts(verdicts[i]);
            var agesharpAccepts = Accepts(pair.Parse, input, out var why);

            if (goAccepts && agesharpAccepts)
                bothAccept.Add(pair.Parser);

            var listed = KnownDifferences.ContainsKey((pair.Parser, name));

            if (goAccepts != agesharpAccepts && !listed)
            {
                problems.Add(goAccepts
                    ? $"{pair.Parser} refuses [{name}], which go-age accepts: {why}"
                    : $"{pair.Parser} accepts [{name}], which go-age refuses: {verdicts[i].Error}");
            }
            else if (goAccepts == agesharpAccepts && listed)
            {
                problems.Add($"{pair.Parser} [{name}] is listed as a difference, but both now {(goAccepts ? "accept" : "refuse")} it");
            }
        }

        // A pairing that refuses everything on both sides would agree on every input and test nothing.
        problems.AddRange(Pairs.Where(p => !bothAccept.Contains(p.Parser)).Select(p => $"{p.Parser}: no input that both accept"));

        Assert.True(problems.Count == 0, $"{problems.Count} differences from go-age:\n{string.Join("\n", problems)}");
    }

    private static bool Accepts(Func<string, object> parse, string input, out string why)
    {
        try
        {
            var parsed = parse(input);
            (parsed as IDisposable)?.Dispose();
            why = "";
            return true;
        }
        catch (Exception ex)
        {
            why = $"{ex.GetType().Name}: {ex.Message}";
            return false;
        }
    }

    // go-age reads a file AgeSharp encrypted to a passphrase, through its batchpass plugin,
    // which takes the passphrase from the environment: the only output AgeSharp writes that no
    // other implementation read back before.
    [SkippableFact]
    public void Interop_AFileEncryptedToAPassphrase_IsDecryptedByGoAge()
    {
        var age = new ReferenceCli("age", new Dictionary<string, string> { ["AGE_PASSPHRASE"] = "correct horse battery staple" });
        Skip.IfNot(age.Available && Programs.Find("age-plugin-batchpass") is not null, "age and age-plugin-batchpass not found on PATH");
        var plaintext = Encoding.UTF8.GetBytes("encrypted to a passphrase by AgeSharp");
        using var passphrase = new Passphrase("correct horse battery staple", workFactor: 10);

        var ciphertext = new Recipients(passphrase).Encrypt(plaintext);
        var identity = Bech32.Encode("age-plugin-batchpass-", []).ToUpperInvariant();

        Assert.Equal(plaintext, age.Decrypt(identity + "\n", ciphertext));
    }
}
