using System.Security.Cryptography;
using System.Text;
using AgeSharp.Internal;
using AgeSharp.Ssh.Keys;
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

    // No size check here: an identity of any size has a recipient, as in go-age, whose
    // RSAIdentity.Recipient builds one unchecked. A key read as a recipient is checked by From,
    // and every key again by Wrap.
    internal SshRsaRecipient(RsaKeyParameters publicKey, byte[] sshWireBytes)
    {
        _publicKey = publicKey;
        _sshWireBytes = sshWireBytes;
        _tag = SshKeyParser.ComputeTag(sshWireBytes);
    }

    /// <summary>The key as an <c>authorized_keys</c> line, without a comment, which <see cref="Parse"/> reads back.</summary>
    public override string ToString() => $"ssh-rsa {Convert.ToBase64String(_sshWireBytes)}";

    /// <summary>Parses an <c>ssh-rsa AAAA…</c> public key, as in an authorized_keys or <c>.pub</c> file.</summary>
    /// <remarks>
    /// Read as go-age reads it: blank and <c>#</c> comment lines before the key are passed over,
    /// the line may start with an options field, the key's comment may say anything, and lines
    /// after the key are ignored.
    /// </remarks>
    /// <exception cref="FormatException">The text holds no valid ssh-rsa public key.</exception>
    public static SshRsaRecipient Parse(string authorizedKeysLine)
    {
        ArgumentNullException.ThrowIfNull(authorizedKeysLine);

        var (keyType, wireBytes, pubKey) = SshKeyParser.ParsePublicKey(authorizedKeysLine);

        if (keyType != "ssh-rsa")
            // ParsePublicKey reads ssh-ed25519 and ssh-rsa keys only, so the other is the one.
            throw new FormatException($"expected ssh-rsa, got {keyType}: SshEd25519Recipient.Parse reads it, and Recipients.ParseOne reads every type");

        return From(wireBytes, (RsaKeyParameters)pubKey);
    }

    /// <summary>The recipient for a public key already parsed, with its SSH wire bytes.</summary>
    /// <exception cref="FormatException">The key is smaller than 2048 bits.</exception>
    internal static SshRsaRecipient From(byte[] wireBytes, RsaKeyParameters publicKey)
    {
        if (publicKey.Modulus.BitLength < MinKeyBits)
            throw new FormatException(TooSmall(publicKey));

        return new SshRsaRecipient(publicKey, wireBytes);
    }

    /// <summary>Wraps the file key for this SSH key using RSA-OAEP (SHA-256).</summary>
    /// <exception cref="AgeException">
    /// The key is smaller than 2048 bits. Only the recipient of an identity can be: one that is
    /// parsed is refused then. As go-age, AgeSharp decrypts with such a key and does not
    /// encrypt to it.
    /// </exception>
    public IReadOnlyList<Stanza> Wrap(ReadOnlySpan<byte> fileKey) =>
        [WrapOne(fileKey)];

    private static string TooSmall(RsaKeyParameters key) =>
        $"RSA key must be at least {MinKeyBits} bits, got {key.Modulus.BitLength}";

    private Stanza WrapOne(ReadOnlySpan<byte> fileKey)
    {
        if (_publicKey.Modulus.BitLength < MinKeyBits)
            throw new AgeException(TooSmall(_publicKey));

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