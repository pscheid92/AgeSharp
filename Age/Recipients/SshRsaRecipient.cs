using System.Security.Cryptography;
using System.Text;
using AgeSharp.Crypto;
using AgeSharp;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Encodings;
using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Parameters;

namespace AgeSharp;

/// <summary>
/// A recipient backed by an ssh-rsa public key (an <c>authorized_keys</c> line,
/// at least 2048 bits), encrypting via the age <c>ssh-rsa</c> recipient type (RSA-OAEP).
/// </summary>
public sealed class SshRsaRecipient : IRecipient
{
    private const int MinKeyBits = 2048;

    private readonly RsaKeyParameters _publicKey;
    private readonly byte[] _sshWireBytes;
    private readonly string _tag;

    internal SshRsaRecipient(RsaKeyParameters publicKey, byte[] sshWireBytes)
    {
        if (publicKey.Modulus.BitLength < MinKeyBits)
            throw new ArgumentException($"RSA key must be at least {MinKeyBits} bits, got {publicKey.Modulus.BitLength}");

        _publicKey = publicKey;
        _sshWireBytes = sshWireBytes;
        _tag = SshKeyParser.ComputeTag(sshWireBytes);
    }

    /// <summary>The key as an <c>authorized_keys</c> line, without a comment, which <see cref="Parse"/> reads back.</summary>
    public override string ToString() => $"ssh-rsa {Convert.ToBase64String(_sshWireBytes)}";

    /// <summary>Parses an <c>ssh-rsa AAAA…</c> public key line.</summary>
    /// <exception cref="FormatException">The line is not a valid ssh-rsa public key.</exception>
    public static SshRsaRecipient Parse(string authorizedKeysLine)
    {
        var (keyType, wireBytes, pubKey) = SshKeyParser.ParsePublicKey(authorizedKeysLine);

        if (keyType != "ssh-rsa")
            throw new FormatException($"expected ssh-rsa, got {keyType}");

        return From(wireBytes, (RsaKeyParameters)pubKey);
    }

    /// <summary>The recipient for a public key already parsed, with its SSH wire bytes.</summary>
    /// <exception cref="FormatException">The key is smaller than 2048 bits.</exception>
    internal static SshRsaRecipient From(byte[] wireBytes, RsaKeyParameters publicKey)
    {
        // Checked here as well as in the constructor, so a small key read from text is a format
        // error rather than the constructor's ArgumentException.
        if (publicKey.Modulus.BitLength < MinKeyBits)
            throw new FormatException($"RSA key must be at least {MinKeyBits} bits, got {publicKey.Modulus.BitLength}");

        return new SshRsaRecipient(publicKey, wireBytes);
    }

    /// <summary>Wraps the file key for this SSH key using RSA-OAEP (SHA-256).</summary>
    public IReadOnlyList<Stanza> Wrap(ReadOnlySpan<byte> fileKey) =>
        [WrapOne(fileKey)];

    private Stanza WrapOne(ReadOnlySpan<byte> fileKey)
    {
        var oaep = new OaepEncoding(new RsaBlindedEngine(), new Sha256Digest(), new Sha256Digest(), Encoding.ASCII.GetBytes(AgeProtocol.SshRsaOaepLabel));

        oaep.Init(true, _publicKey);

        // BouncyCastle takes an array, so the file key is copied; the copy is cleared, as the
        // other recipients clear theirs.
        var input = fileKey.ToArray();

        try
        {
            var body = oaep.ProcessBlock(input, 0, input.Length);
            return new Stanza(AgeProtocol.SshRsaStanzaType, [_tag], body);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(input);
        }
    }
}