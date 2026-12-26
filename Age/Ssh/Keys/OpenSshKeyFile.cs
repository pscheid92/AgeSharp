using System.Buffers.Binary;
using System.Security.Cryptography;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Math;

namespace AgeSharp.Ssh.Keys;

/// <summary>
/// A private key file in OpenSSH's own format, <c>openssh-key-v1</c> (PROTOCOL.key in OpenSSH's
/// source): how the private key is protected, the public key, and a section with the private key,
/// which is encrypted if it is protected.
/// </summary>
/// <remarks>
/// Read as x/crypto's ssh package reads it for go-age (parseOpenSSHPrivateKey). OpenSSH judges some
/// files differently, but none that ssh-keygen writes.
/// </remarks>
internal readonly ref struct OpenSshKeyFile
{
    private const int Ed25519PrivateKeySize = 64;

    private static ReadOnlySpan<byte> Magic => "openssh-key-v1\0"u8;

    private readonly ReadOnlySpan<byte> _privateSection;

    /// <summary>Reads the file, but not what is in its private section.</summary>
    /// <param name="content">What the file's PEM block holds.</param>
    /// <exception cref="FormatException">It is not in this format, is cut off, or does not hold exactly one key.</exception>
    public OpenSshKeyFile(ReadOnlySpan<byte> content)
    {
        if (!content.StartsWith(Magic))
            throw new FormatException("invalid OpenSSH private key: not in the openssh-key-v1 format");

        Content = content;

        var rest = content[Magic.Length..];
        Cipher = ReadString(ref rest);
        Kdf = ReadString(ref rest);
        KdfOptions = ReadString(ref rest);
        var keyCount = ReadUInt32(ref rest);
        PublicKey = ReadString(ref rest);
        _privateSection = ReadString(ref rest);

        if (keyCount != 1)
            throw new FormatException($"an OpenSSH private key file must hold exactly one key, got {keyCount}");
    }

    /// <summary>The whole file, without the PEM around it.</summary>
    public ReadOnlySpan<byte> Content { get; }

    /// <summary>The name of the cipher that the private section is encrypted with, or <c>none</c>.</summary>
    public ReadOnlySpan<byte> Cipher { get; }

    /// <summary>The name of the function that makes the cipher's key from the passphrase, or <c>none</c>.</summary>
    public ReadOnlySpan<byte> Kdf { get; }

    /// <summary>What that function needs besides the passphrase, such as a salt.</summary>
    public ReadOnlySpan<byte> KdfOptions { get; }

    /// <summary>The public key in SSH wire format. In a file that is not protected, nothing depends on it.</summary>
    public ReadOnlySpan<byte> PublicKey { get; }

    /// <summary>
    /// Whether the file says that a passphrase protects its private key. ssh-keygen names both a cipher
    /// and a KDF then; go-age goes by either.
    /// </summary>
    public bool IsProtected => !Cipher.SequenceEqual("none"u8) || !Kdf.SequenceEqual("none"u8);

    /// <summary>The private key of a file that is not protected.</summary>
    /// <exception cref="FormatException">The private section is malformed, or its key is not one that age reads.</exception>
    public (string keyType, byte[] publicWireBytes, AsymmetricKeyParameter privateKey) ReadPrivateKey()
    {
        if (!KdfOptions.IsEmpty)
            throw new FormatException("invalid OpenSSH private key: options for a KDF, but no KDF");

        var section = _privateSection;

        // The same number twice. In a protected file, that shows whether the passphrase was right.
        var checkValue = ReadUInt32(ref section);
        if (ReadUInt32(ref section) != checkValue)
            throw new FormatException("invalid OpenSSH private key: its two check values differ");

        var keyType = ReadString(ref section);

        return keyType.SequenceEqual("ssh-ed25519"u8) ? ReadEd25519(section)
            : keyType.SequenceEqual("ssh-rsa"u8) ? ReadRsa(section)
            : throw SshKeyParser.UnsupportedKeyType();
    }

    private static (string keyType, byte[] publicWireBytes, AsymmetricKeyParameter privateKey) ReadEd25519(ReadOnlySpan<byte> section)
    {
        ReadString(ref section); // the public key, which is computed instead
        var privateKey = ReadString(ref section); // the seed, and the public key once more

        if (privateKey.Length != Ed25519PrivateKeySize)
            throw new FormatException($"invalid OpenSSH private key: an ssh-ed25519 private key of {privateKey.Length} bytes, not {Ed25519PrivateKeySize}");

        CheckEnd(section);
        return SshKeyParser.FromEd25519Seed(privateKey[..Ed25519PrivateKeyParameters.KeySize]);
    }

    // Go does not look at the sign of the private numbers. A negative n or e is refused later on.
    private static (string keyType, byte[] publicWireBytes, AsymmetricKeyParameter privateKey) ReadRsa(ReadOnlySpan<byte> section)
    {
        var (n, e, d) = (ReadNumber(ref section), ReadNumber(ref section), ReadNumber(ref section).Abs());
        ReadString(ref section); // q⁻¹ mod p, which is computed instead
        var (p, q) = (ReadNumber(ref section).Abs(), ReadNumber(ref section).Abs());

        CheckEnd(section);
        return SshKeyParser.FromRsaNumbers(n, e, d, p, q, openSshFormat: true);
    }

    // What follows the key: a comment, and padding that counts up from 1. OpenSSH pads to a multiple of
    // eight bytes and asks for that; go-age takes any number of them, up to 255.
    private static void CheckEnd(ReadOnlySpan<byte> rest)
    {
        ReadString(ref rest);

        for (var i = 0; i < rest.Length; i++)
            if (rest[i] != i + 1)
                throw new FormatException("invalid OpenSSH private key: its padding is not 1, 2, 3 and so on");
    }

    // An mpint: two's complement, as BigInteger reads it too, and no bytes at all for 0.
    private static BigInteger ReadNumber(ref ReadOnlySpan<byte> rest)
    {
        var bytes = ReadString(ref rest).ToArray();
        var number = bytes.Length == 0 ? BigInteger.Zero : new BigInteger(bytes);
        CryptographicOperations.ZeroMemory(bytes);
        return number;
    }

    /// <summary>Reads an SSH string, its length and then its bytes, and moves on to what follows it.</summary>
    /// <exception cref="FormatException">There is less than that.</exception>
    public static ReadOnlySpan<byte> ReadString(scoped ref ReadOnlySpan<byte> rest)
    {
        var length = ReadUInt32(ref rest);

        if (length > (uint)rest.Length)
            throw new FormatException("invalid OpenSSH private key: truncated");

        var value = rest[..(int)length];
        rest = rest[(int)length..];
        return value;
    }

    /// <summary>Reads a number of four bytes, and moves on to what follows it.</summary>
    /// <exception cref="FormatException">There are fewer.</exception>
    public static uint ReadUInt32(ref ReadOnlySpan<byte> rest)
    {
        if (rest.Length < 4)
            throw new FormatException("invalid OpenSSH private key: truncated");

        var value = BinaryPrimitives.ReadUInt32BigEndian(rest);
        rest = rest[4..];
        return value;
    }
}
