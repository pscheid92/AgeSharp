using System.Formats.Asn1;
using System.Numerics;
using System.Security.Cryptography;
using System.Text.RegularExpressions;
using Age.Tests;
using AgeSharp.Ssh.Keys;
using Org.BouncyCastle.Crypto.Parameters;

namespace Age.Fuzz;

/// <summary>
/// SSH private key files in the formats go-age reads, with small changes to the text around the key, to
/// the DER inside it, or to the parts of an OpenSSH file.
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
        new("an OpenSSH ssh-rsa file with a negative modulus: go-age reads it as the key of a public key with a negative modulus, which AgeSharp does not read either",
            (question, goAge, ageSharp) => (goAge, ageSharp) is (Answer.Reads, Answer.Refuses) && Parts(PemBlock.Read(question.Input!).Content).Numbers[0].Sign < 0),
    ];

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
    private readonly OpenSshKeyParts _ed25519, _rsa;
    private readonly byte[] _rsaPublicKeyWithZeros;

    public SshKeyFiles(string repo, Random random)
    {
        _random = random;
        string TestKey(string name) => File.ReadAllText(Path.Combine(Seeds.SshKeyDir(repo), name));

        using var rsa = RSA.Create(2048);
        var pkcs1 = rsa.ExportRSAPrivateKey();
        byte[] ed25519 = [.. Convert.FromHexString("302e020100300506032b657004220420"), .. RandomNumberGenerator.GetBytes(32)];

        _ed25519 = Parts(PemBlock.Read(TestKey("ed25519_plain")).Content);
        _rsa = Parts(PemBlock.Read(TestKey("rsa_plain")).Content);
        _rsaPublicKeyWithZeros = [.. OpenSshKeyParts.Field("ssh-rsa"u8.ToArray()), .. OpenSshKeyParts.Field([0, .. _rsa.Key[1]]), .. OpenSshKeyParts.Field([0, .. _rsa.Key[0]])];

        _files =
        [
            ("openssh ed25519", OpenSsh, TestKey("ed25519_plain")),
            ("openssh rsa", OpenSsh, TestKey("rsa_plain")),
            ("openssh protected", OpenSsh, TestKey("ed25519_aes256ctr")),
            ("pkcs#8 ed25519", Pkcs8, Pem(Pkcs8, ed25519)),
            ("pkcs#8 rsa", Pkcs8, Pem(Pkcs8, rsa.ExportPkcs8PrivateKey())),
            ("pkcs#1", Pkcs1, Pem(Pkcs1, pkcs1)),

            // An example of each known difference. A PKCS#1 key's version comes after two bytes of its
            // own and four of its sequence. An ssh-ed25519 key ends with a copy of its public key.
            ("pkcs#1 version 1", Pkcs1, Pem(Pkcs1, With<byte>(pkcs1, 6, 1))),
            ("pkcs#8 after a colon", Pkcs8, $"-----BEGIN {Pkcs8}-----\n-----END {Pkcs8}-----:\n{Pem(Pkcs8, ed25519)}"),
            ("openssh, another copy", OpenSsh, Pem(OpenSsh, (_ed25519 with { Key = [_ed25519.Key[0], With(_ed25519.Key[1], ^1, (byte)~_ed25519.Key[1][^1])] }).ToContent())),
            ("openssh, negative modulus", OpenSsh, Pem(OpenSsh, (_rsa with { Numbers = With(_rsa.Numbers, 0, -_rsa.Numbers[0]) }).ToContent())),
        ];
    }

    public Case Next()
    {
        if (_random.Next(4) == 0)
            return Ask("openssh, other parts", Pem(OpenSsh, AlterParts(_random.Pick(_ed25519, _rsa)).ToContent()));

        var (format, label, text) = _random.Pick(_files);

        text = _random.Next(20) switch
        {
            < 6 => Pem(label, label == OpenSsh ? AlterByte(PemBlock.Read(text).Content) : AlterDer(PemBlock.Read(text).Content)),
            6 => text.Replace(label, _random.Pick(label + " ", " " + label, label[..^1], label + "S", "", Pkcs1, Pkcs8, OpenSsh)),
            _ => Alterations.Alter(text, _random, [.. Tokens, _random.Pick(_files).Text]),
        };

        return Ask(format, text);
    }

    private static Case Ask(string kind, string text) => new(kind, new GoAgeOracle.Question("ssh-identity", text));

    // One or two parts of the file. All of the lengths are right, and so is the padding, unless that is changed.
    // The public key is another one, one with more zeros than it needs, or none: SshPublicKeys has more of them.
    private OpenSshKeyParts AlterParts(OpenSshKeyParts file)
    {
        for (var changes = _random.Next(1, 3); changes > 0; changes--)
            file = _random.Next(16) switch
            {
                0 => file with { Cipher = _random.Pick("", "None", "aes256-ctr") },
                1 => file with { Kdf = _random.Pick("", "None", "bcrypt") },
                2 => file with { KdfOptions = _random.Pick<byte[]>([0], [0, 0, 0, 1, 1, 0, 0, 0, 16]) },
                3 => file with { KeyCount = _random.Pick(0u, 2u, uint.MaxValue) },
                4 => file with { PublicKey = _random.Pick(_ed25519.PublicKey, _rsa.PublicKey, _rsaPublicKeyWithZeros, [], [1]) },
                5 => file with { CheckValues = _random.Pick((0u, 0u), (7u, 8u)) },
                6 => file with { KeyType = _random.Pick("", "ssh-rsa", "ssh-ed25519", "ssh-ed25519 ", "ssh-dss") },
                7 => file with { Comment = _random.Pick<byte[]?>(null, [], [1], [1, 2, 3, 4, 5, 6, 7, 8]) },
                < 10 => file with { Padding = AlterBytes(OpenSshKeyParts.Counting(_random.Pick(0, 1, 7, 8, 9, 255, 256))) },
                < 13 when file.Key.Length == 6 => file with { Numbers = AlterNumber(file.Numbers) },
                _ => WithOtherField(file),
            };

        return file;
    }

    private OpenSshKeyParts WithOtherField(OpenSshKeyParts file)
    {
        var at = _random.Next(file.Key.Length + 1);
        return at == file.Key.Length
            ? file with { Key = _random.Pick(file.Key[..^1], [.. file.Key, [1]]) }
            : file with { Key = With(file.Key, at, AlterBytes(file.Key[at])) };
    }

    // As they are, or with a zero before them, a byte more or less, or one of them changed.
    private byte[] AlterBytes(byte[] bytes) => _random.Next(6) switch
    {
        0 or 1 => bytes,
        2 => [0, .. bytes],
        3 => [.. bytes, (byte)(bytes.Length + 1)],
        4 when bytes.Length > 0 => bytes[..^1],
        5 when bytes.Length > 0 => AlterByte(bytes),
        _ => [],
    };

    // One of n, e, d, q⁻¹ mod p, p and q, or both primes.
    private BigInteger[] AlterNumber(BigInteger[] numbers)
    {
        var (at, d, p, q) = (_random.Next(6), numbers[2], numbers[4], numbers[5]);

        return _random.Next(6) switch
        {
            0 or 1 => With(numbers, at, -numbers[at]),
            2 => With(numbers, at, numbers[at] + _random.Pick(-2, -1, 1, 2)),
            3 => With(numbers, at, _random.Pick(0, 1, -1, 65537)),
            4 => With(numbers, 2, d + _random.Pick(-1, 1, 2) * (p - 1) * (q - 1)), // for the same key
            _ => With(With(numbers, 4, q), 5, p),
        };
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

    private static T[] With<T>(T[] items, Index at, T value)
    {
        T[] changed = [.. items];
        changed[at] = value;
        return changed;
    }

    private static OpenSshKeyParts Parts(byte[] content) => OpenSshKeyParts.Read(content);

    private static Answer OfAgeSharp(string pem) => Answer.OfAgeSharp(new GoAgeOracle.Question("ssh-identity", pem));

    private static string Pem(string label, byte[] content) => PemEncoding.WriteString(label, content) + "\n";
}
