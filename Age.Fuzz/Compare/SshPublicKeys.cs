using System.Buffers.Binary;
using System.Numerics;
using Age.Tests;

namespace Age.Fuzz;

/// <summary>
/// SSH public keys, as lines of an <c>authorized_keys</c> file: ssh-rsa keys of other numbers, written
/// right and wrong, and keys with small changes to their bytes or to the text around them. One in two of
/// those with other bytes has a good key in the next line, which counts only if the first is malformed.
/// </summary>
internal sealed class SshPublicKeys
{
    public static readonly KnownDifference[] KnownDifferences =
    [
        new("an ssh-rsa key with an even or a negative modulus: go-age reads it, though it cannot encrypt to an even one, and the owner cannot decrypt what it encrypts to a negative one",
            (_, goAge, ageSharp) => (goAge, ageSharp) is (Answer.Reads read, Answer.Refuses) && ModulusOf(read.Found) is var modulus && (modulus.IsEven || modulus.Sign < 0)),
    ];

    // Exponents that go-age reads, and some that it does not.
    private static readonly BigInteger[] Exponents = [3, 65537, 65537, (1 << 24) - 1, (1 << 24) + 1, 65538, 1, 0, -65537];

    private static readonly int[] ModulusSizes = [2047, 2048, 2048, 2049, 3072, 16384, 16385];

    private readonly Random _random;
    private readonly (string Type, byte[] Key)[] _keys;
    private readonly string[] _tokens;

    public SshPublicKeys(string repo, Random random)
    {
        _random = random;
        string[] Fields(string name) => File.ReadAllText(Path.Combine(Seeds.SshKeyDir(repo), name)).Split(' ');

        _keys = [.. new[] { "ed25519_plain.pub", "rsa_plain.pub" }.Select(name => (Fields(name)[0], Convert.FromBase64String(Fields(name)[1])))];
        _tokens =
        [
            "ssh-rsa", "ssh-rsa ", "ssh-ed25519 ", "ssh-dss ", "restrict ", "restrict,pty ", "command=\"a b\" ", "command=\"a \\\"b\\\"\" ", "\"", "\\\"", ",",
            "# ", .. _keys.Select(key => Line(key.Type, key.Key)), .. _keys.Select(key => $"\n{Line(key.Type, key.Key)}"),
        ];
    }

    public Case Next()
    {
        var (type, key) = _random.Pick(_keys);

        return _random.Next(3) switch
        {
            0 => Ask("ssh-rsa, other numbers", Line("ssh-rsa", OtherNumbers()) + PerhapsAnotherLine()),
            1 => Ask($"{type}, another byte", Line(type, WithAnotherByte(key)) + PerhapsAnotherLine()),
            _ => Ask($"{type}, other text", Alterations.Alter($"{type}{Space()}{Convert.ToBase64String(key)}{Space()}me@example.com\n", _random, _tokens)),
        };
    }

    private string PerhapsAnotherLine()
    {
        var (type, key) = _random.Pick(_keys);
        return _random.Pick("", $"\n{Line(type, key)}");
    }

    // Only a space and a tab end a field.
    private string Space() => _random.Pick(" ", " ", " ", " ", "\t", " \u00a0", "\u2003 ", "\v");

    private static Case Ask(string kind, string text) => new(kind, new GoAgeOracle.Question("ssh-recipient", text));

    private static string Line(string type, byte[] key) => $"{type} {Convert.ToBase64String(key)}";

    // An RSA key's modulus is any number here, as neither library asks what it is a product of.
    private byte[] OtherNumbers()
    {
        var size = _random.Pick(ModulusSizes);
        var modulus = (BigInteger.One << (size - 1)) + new BigInteger(Bytes((size - 2) / 8), isUnsigned: true);
        if (modulus.IsEven && _random.Next(4) > 0)
            modulus += 1;

        byte[] key =
        [
            .. OpenSshKeyParts.Field("ssh-rsa"u8.ToArray()),
            .. OpenSshKeyParts.Field([.. Zeros(), .. OpenSshKeyParts.Mpint(_random.Pick(Exponents))]),
            .. OpenSshKeyParts.Field([.. Zeros(), .. OpenSshKeyParts.Mpint(_random.Pick(modulus, modulus, modulus, modulus, -modulus, 0))]),
        ];

        return _random.Next(10) switch
        {
            0 => key[..^_random.Next(1, key.Length)],
            1 => [.. key, .. Bytes(_random.Next(1, 5))],
            _ => key,
        };
    }

    private byte[] Zeros() => new byte[_random.Pick(0, 0, 1, 2, 300)];

    private byte[] Bytes(int length)
    {
        var bytes = new byte[length];
        _random.NextBytes(bytes);
        return bytes;
    }

    // One time in two in the first bytes, where the lengths are.
    private byte[] WithAnotherByte(byte[] key)
    {
        byte[] changed = [.. key];
        changed[_random.Next(_random.Pick(24, key.Length))] = (byte)_random.Next(256);
        return changed;
    }

    // The last number of an ssh-rsa key.
    private static BigInteger ModulusOf(string line)
    {
        var key = Convert.FromBase64String(line.Split(' ')[1]).AsSpan();

        for (var field = 0; field < 2; field++)
            key = key[(4 + BinaryPrimitives.ReadInt32BigEndian(key))..];

        return new BigInteger(key[4..], isUnsigned: false, isBigEndian: true);
    }
}
