using System.Buffers.Binary;
using System.Numerics;
using System.Text;

namespace Age.Tests;

/// <summary>
/// The parts of an unprotected private key file in OpenSSH's own format, <c>openssh-key-v1</c>
/// (PROTOCOL.key), in the order in which they stand in it. With one of them changed, it writes a file
/// that ssh-keygen would not. Age.Fuzz uses it too.
/// </summary>
internal sealed record OpenSshKeyParts
{
    public string Cipher { get; init; } = "none";
    public string Kdf { get; init; } = "none";
    public byte[] KdfOptions { get; init; } = [];
    public uint KeyCount { get; init; } = 1;
    public required byte[] PublicKey { get; init; }

    // The private section.
    public (uint First, uint Second) CheckValues { get; init; } = (7, 7);
    public required string KeyType { get; init; }

    /// <summary>
    /// The fields of the private key: for ssh-ed25519 its public key, then its seed and the public key in
    /// one, and for ssh-rsa its <see cref="Numbers"/>.
    /// </summary>
    public byte[][] Key { get; init; } = [];

    /// <summary>The numbers of an ssh-rsa key: n, e, d, q⁻¹ mod p, p and q.</summary>
    public BigInteger[] Numbers
    {
        get => [.. Key.Select(mpint => new BigInteger(mpint, isUnsigned: false, isBigEndian: true))];
        init => Key = [.. value.Select(Mpint)];
    }

    /// <summary>The comment, or null for a file without the field.</summary>
    public byte[]? Comment { get; init; } = "test"u8.ToArray();

    /// <summary>The padding, or null for what ssh-keygen writes: 1, 2, 3 and so on, up to a multiple of eight bytes.</summary>
    public byte[]? Padding { get; init; }

    /// <summary>The parts of a file, given what its PEM block holds.</summary>
    public static OpenSshKeyParts Read(ReadOnlySpan<byte> content)
    {
        var rest = content["openssh-key-v1\0".Length..];
        var (cipher, kdf, options) = (ReadField(ref rest), ReadField(ref rest), ReadField(ref rest));
        var count = ReadUInt32(ref rest);
        var publicKey = ReadField(ref rest);

        ReadOnlySpan<byte> section = ReadField(ref rest);
        var checkValues = (ReadUInt32(ref section), ReadUInt32(ref section));
        var type = Encoding.Latin1.GetString(ReadField(ref section));

        var key = new byte[type == "ssh-rsa" ? 6 : 2][];
        for (var i = 0; i < key.Length; i++)
            key[i] = ReadField(ref section);

        return new OpenSshKeyParts
        {
            Cipher = Encoding.Latin1.GetString(cipher), Kdf = Encoding.Latin1.GetString(kdf), KdfOptions = options,
            KeyCount = count, PublicKey = publicKey,
            CheckValues = checkValues, KeyType = type, Key = key, Comment = ReadField(ref section),
        };
    }

    /// <summary>The file, without the PEM around it, and with another private section if one is given.</summary>
    public byte[] ToContent(byte[]? privateSection = null) =>
    [
        .. "openssh-key-v1\0"u8,
        .. Field(Encoding.Latin1.GetBytes(Cipher)), .. Field(Encoding.Latin1.GetBytes(Kdf)), .. Field(KdfOptions),
        .. UInt32(KeyCount), .. Field(PublicKey), .. Field(privateSection ?? PrivateSection()),
    ];

    public byte[] PrivateSection()
    {
        byte[] section =
        [
            .. UInt32(CheckValues.First), .. UInt32(CheckValues.Second),
            .. Field(Encoding.Latin1.GetBytes(KeyType)), .. Key.SelectMany(Field), .. Comment is null ? [] : Field(Comment),
        ];

        return [.. section, .. Padding ?? Counting((8 - section.Length % 8) % 8)];
    }

    /// <summary>Padding of any length: 1, 2, 3 and so on.</summary>
    public static byte[] Counting(int length) => [.. Enumerable.Range(1, length).Select(i => (byte)i)];

    /// <summary>An mpint (RFC 4251): two's complement, big-endian, in as few bytes as it takes, and none for 0.</summary>
    public static byte[] Mpint(BigInteger value) => value.IsZero ? [] : value.ToByteArray(isUnsigned: false, isBigEndian: true);

    /// <summary>A field of the SSH wire format: its length, then its bytes.</summary>
    public static byte[] Field(byte[] value) => [.. UInt32((uint)value.Length), .. value];

    private static byte[] UInt32(uint value)
    {
        var bytes = new byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(bytes, value);
        return bytes;
    }

    private static byte[] ReadField(ref ReadOnlySpan<byte> rest)
    {
        var length = (int)ReadUInt32(ref rest);
        var field = rest[..length].ToArray();
        rest = rest[length..];
        return field;
    }

    private static uint ReadUInt32(ref ReadOnlySpan<byte> rest)
    {
        var value = BinaryPrimitives.ReadUInt32BigEndian(rest);
        rest = rest[4..];
        return value;
    }
}
