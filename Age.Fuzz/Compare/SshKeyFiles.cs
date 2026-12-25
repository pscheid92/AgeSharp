using System.Buffers.Binary;
using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Text.RegularExpressions;
using Age.Tests;
using AgeSharp.Ssh.Keys;
using Org.BouncyCastle.Crypto.Parameters;

namespace Age.Fuzz;

/// <summary>
/// SSH private key files in the formats go-age reads, with small changes to the text around the key
/// or to the DER inside it.
/// </summary>
internal sealed class SshKeyFiles
{
    public static readonly KnownDifference[] KnownDifferences =
    [
        new("an RSA key that is not version 0 with eight numbers: Go also reads one without the last three, with something after them, or of more than two primes",
            (question, goAge, ageSharp) => (goAge, ageSharp) is (Answer.Reads, Answer.Refuses) && HasOtherThanEightNumbers(question.Input!)),
        new("a broken block with a colon in its END line: Go takes that line for a header and looks no further, AgeSharp reads the key after it",
            (question, goAge, ageSharp) => goAge is Answer.Refuses && AfterBrokenBlock(question.Input!) is { } rest && OfAgeSharp(rest).AgreesWith(ageSharp)),
        new("an OpenSSH ssh-ed25519 file whose private key and copy of the public key do not belong together: go-age takes the copy, AgeSharp computes the public key",
            (question, goAge, ageSharp) => (goAge, ageSharp) is (Answer.Reads { IsProtected: false } theirs, Answer.Reads { IsProtected: false } ours) && IsWithoutItsCopy(question.Input!, theirs.Found, ours.Found)),

        // OpenSSH refuses all of the files that these two are about.
        new("an unprotected OpenSSH file whose key derivation is not \"none\" without options: go-age refuses it, or takes it for a protected one, and AgeSharp does not look at that",
            (question, goAge, ageSharp) => goAge is Answer.Refuses or Answer.Reads { IsProtected: true } && WithNoKdf(question.Input!) is { } same && OfAgeSharp(same).AgreesWith(ageSharp), IsDecided: false),
        new("an OpenSSH file whose private section is not a multiple of eight bytes long, or whose RSA key has a negative coefficient: go-age reads it, AgeSharp refuses it",
            (question, goAge, ageSharp) => (goAge, ageSharp) is (Answer.Reads, Answer.Refuses) && HasOddPrivateSection(question.Input!), IsDecided: false),
    ];

    // How the content of an unprotected OpenSSH file starts: with the cipher, the key derivation and its options.
    private static ReadOnlySpan<byte> NoCipher => "openssh-key-v1\0\0\0\0\u0004none"u8;
    private static ReadOnlySpan<byte> NoKdf => "\0\0\0\u0004none\0\0\0\0"u8;

    private const string Pkcs1 = "RSA PRIVATE KEY";
    private const string Pkcs8 = "PRIVATE KEY";
    private const string OpenSsh = "OPENSSH PRIVATE KEY";

    // What key files are made of.
    private static readonly string[] Tokens =
    [
        "-----BEGIN ", "-----END ", "\n-----BEGIN ", "\n-----END ", "PRIVATE KEY-----", "KEY", "RSA ", "OPENSSH ", "ENCRYPTED ",
        "a: b\n", "a:b\n\n", ": \n", "Proc-Type: 4,ENCRYPTED\n", "Proc-Type: 4,ENCRYPTED\n\n", "Proc-Type: 4,CLEAR\n", "DEK-Info: AES-128-CBC,00\n",
        "\u2028", "\ufeff", "é",
    ];

    // Elements of DER, and bytes that are tags or lengths.
    private static readonly byte[][] Elements = [[5, 0], [2, 1, 0], [2, 1, 1], [4, 0], [0x30, 0], [0xa0, 0], [0xa1, 3, 3, 1, 0], [0], [0x81], [0xff]];
    private static readonly byte[] TagsAndLengths = [0, 1, 2, 4, 5, 6, 0x24, 0x30, 0x31, 0x7f, 0x80, 0x81, 0x82, 0x83, 0xa0, 0xff];

    private readonly Random _random;
    private readonly (string Format, string Label, string Text)[] _files;

    public SshKeyFiles(string repo, Random random)
    {
        _random = random;
        string TestKey(string name) => File.ReadAllText(Path.Combine(Seeds.SshKeyDir(repo), name));

        using var rsa = RSA.Create(2048);
        var pkcs1 = rsa.ExportRSAPrivateKey();
        byte[] ed25519 = [.. Convert.FromHexString("302e020100300506032b657004220420"), .. RandomNumberGenerator.GetBytes(32)];

        var openSsh = PemBlock.Read(TestKey("ed25519_plain")).Content;

        _files =
        [
            ("openssh ed25519", OpenSsh, TestKey("ed25519_plain")),
            ("openssh rsa", OpenSsh, TestKey("rsa_plain")),
            ("openssh protected", OpenSsh, TestKey("ed25519_aes256ctr")),
            ("pkcs#8 ed25519", Pkcs8, Pem(Pkcs8, ed25519)),
            ("pkcs#8 rsa", Pkcs8, Pem(Pkcs8, rsa.ExportPkcs8PrivateKey())),
            ("pkcs#1", Pkcs1, Pem(Pkcs1, pkcs1)),

            // An example of each known difference. A PKCS#1 key's version comes after two bytes of its
            // own and four of its sequence. The OpenSSH key ends with 32 bytes of public key, the
            // comment "test" after its length, and a byte of padding: 136 bytes of private section.
            ("pkcs#1 version 1", Pkcs1, Pem(Pkcs1, With(pkcs1, 6, 1))),
            ("pkcs#8 after a colon", Pkcs8, $"-----BEGIN {Pkcs8}-----\n-----END {Pkcs8}-----:\n{Pem(Pkcs8, ed25519)}"),
            ("openssh, another copy", OpenSsh, Pem(OpenSsh, With(openSsh, ^10, (byte)~openSsh[^10]))),
            ("openssh, another KDF", OpenSsh, Pem(OpenSsh, With(openSsh, NoCipher.Length + 4, 0))),
            ("openssh, no padding", OpenSsh, Pem(OpenSsh, With(openSsh, ^137, 135)[..^1])),
        ];
    }

    public Case Next()
    {
        var (format, label, text) = _random.Pick(_files);

        text = _random.Next(20) switch
        {
            < 6 => Pem(label, label == OpenSsh ? AlterByte(PemBlock.Read(text).Content) : AlterDer(PemBlock.Read(text).Content)),
            6 => text.Replace(label, _random.Pick(label + " ", " " + label, label[..^1], label + "S", "", Pkcs1, Pkcs8, OpenSsh)),
            _ => Alterations.Alter(text, _random, [.. Tokens, _random.Pick(_files).Text]),
        };

        return new Case(format, new GoAgeOracle.Question("ssh-identity", text));
    }

    private byte[] AlterByte(byte[] blob)
    {
        var at = _random.Next(blob.Length);
        return [.. blob[..at], _random.Pick([.. TagsAndLengths, (byte)(blob[at] + 1), (byte)(blob[at] - 1), (byte)_random.Next(256)]), .. blob[(at + 1)..]];
    }

    // One to three changes, most of them near the start, where the algorithm and most of the lengths are.
    private byte[] AlterDer(byte[] der)
    {
        for (var changes = _random.Next(1, 4); changes > 0 && der.Length > 0; changes--)
        {
            var at = _random.Next(Math.Min(_random.Pick(40, 40, der.Length), der.Length));
            var element = _random.Pick(Elements);

            der = _random.Next(10) switch
            {
                < 3 => [.. der[..at], _random.Pick([.. TagsAndLengths, (byte)(der[at] + 1), (byte)(der[at] - 1)]), .. der[(at + 1)..]],
                < 5 => [.. der[..at], .. element, .. der[at..]],
                5 => [.. der[..at], .. der[Math.Min(at + _random.Next(1, 4), der.Length)..]],
                6 => [.. der, .. element],
                7 => With(der, Math.Min(der is [_, 0x82, ..] ? 6 : 4, der.Length - 1), _random.Pick<byte>(1, 2, 255)), // another version
                _ => WithOneMore(der, element),
            };
        }

        return der;
    }

    // An element more in the outer sequence, whose length is made right for it: first, after the version, or last.
    private byte[] WithOneMore(byte[] der, byte[] element)
    {
        if (!AsnDecoder.TryReadEncodedValue(der, AsnEncodingRules.DER, out _, out var start, out var length, out _))
            return der;

        var content = der.AsSpan(start, length);
        var at = Math.Min(_random.Pick(0, 3, length), length);
        byte[] more = [.. content[..at], .. element, .. content[at..]];

        return more.Length < 128
            ? [0x30, (byte)more.Length, .. more]
            : [0x30, 0x82, (byte)(more.Length >> 8), (byte)more.Length, .. more];
    }

    // Whether anything but the last three numbers of version 0 follows the first five, which Go needs.
    private static bool HasOtherThanEightNumbers(string pem)
    {
        var numbers = 0;

        try
        {
            using var block = PemBlock.Read(pem);
            var key = new AsnReader(block.Content, AsnEncodingRules.DER).ReadSequence();

            // In PKCS#8 the key is in an octet string, after a version of its own and the algorithm.
            if (block.Label == Pkcs8)
            {
                key.ReadInteger();
                key.ReadSequence();
                key = new AsnReader(key.ReadOctetString(), AsnEncodingRules.DER).ReadSequence();
            }

            var isVersion0 = key.ReadInteger().IsZero;
            for (; numbers < 8; numbers++)
                key.ReadInteger();

            return !isVersion0 || key.HasData;
        }
        catch (AsnContentException)
        {
            return numbers >= 5;
        }
    }

    // The private key of an ssh-ed25519 file is a field of 64 bytes: the seed, and a copy of the public key.
    private static bool IsWithoutItsCopy(string pem, string goAge, string ageSharp)
    {
        using var block = PemBlock.Read(pem);
        var content = block.Content.AsSpan();
        var field = content.Slice(content.IndexOf((ReadOnlySpan<byte>)[0, 0, 0, 64]) + 4, 64);

        var copy = field[32..];
        var computed = new Ed25519PrivateKeyParameters(field[..32]).GeneratePublicKey().GetEncoded();
        return !copy.SequenceEqual(computed) && Key(goAge).EndsWith(copy) && Key(ageSharp).EndsWith(computed);

        static ReadOnlySpan<byte> Key(string publicKey) => Convert.FromBase64String(publicKey.Split(' ')[1]);
    }

    // What follows the "-----END " of a block that has a colon later in that line, if there is one.
    private static string? AfterBrokenBlock(string pem) =>
        Regex.Match(pem, @"-----BEGIN .*\n(.*:.*\n)*-----END (?=.*:)") is { Success: true } block ? pem[(block.Index + block.Length)..] : null;

    // The same file with the right key derivation for one that is not protected, if it has another.
    private static string? WithNoKdf(string pem)
    {
        using var block = PemBlock.Read(pem);
        var content = block.Content.AsSpan();

        return content.StartsWith(NoCipher) && !content[NoCipher.Length..].StartsWith(NoKdf)
            ? Pem(OpenSsh, [.. NoCipher, .. NoKdf, .. content[(NoCipher.Length + NoKdf.Length)..]])
            : null;
    }

    private static bool HasOddPrivateSection(string pem)
    {
        using var block = PemBlock.Read(pem);
        ReadOnlySpan<byte> rest = block.Content;

        if (!rest.StartsWith(NoCipher))
            return false;

        rest = rest[(NoCipher.Length + NoKdf.Length + 4)..]; // up to the number of keys
        ReadField(ref rest); // the public key
        var section = ReadField(ref rest);

        if (section.Length % 8 != 0)
            return true;

        section = section[8..]; // the check values
        if (!ReadField(ref section).SequenceEqual("ssh-rsa"u8))
            return false;

        // The modulus, both exponents, and the coefficient.
        for (var i = 0; i < 3; i++)
            ReadField(ref section);
        return ReadField(ref section) is [>= 0x80, ..];
    }

    private static ReadOnlySpan<byte> ReadField(ref ReadOnlySpan<byte> rest)
    {
        var length = BinaryPrimitives.ReadInt32BigEndian(rest);
        var field = rest.Slice(4, length);
        rest = rest[(4 + length)..];
        return field;
    }

    private static byte[] With(byte[] bytes, Index at, byte value)
    {
        byte[] changed = [.. bytes];
        changed[at] = value;
        return changed;
    }

    private static Answer OfAgeSharp(string pem) => Answer.OfAgeSharp(new GoAgeOracle.Question("ssh-identity", pem));

    private static string Pem(string label, byte[] content) => PemEncoding.WriteString(label, content) + "\n";
}
