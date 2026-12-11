using System.Security.Cryptography;
using AgeSharp.Crypto;
using AgeSharp.Crypto.Encodings;
using AgeSharp.Internal;
using AgeSharp.Ssh.Keys;
using Org.BouncyCastle.Crypto.Agreement;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Security;

namespace AgeSharp;

/// <summary>
/// A recipient backed by an ssh-ed25519 public key (an <c>authorized_keys</c>
/// line), encrypting via the age <c>ssh-ed25519</c> recipient type.
/// </summary>
public sealed class SshEd25519Recipient : IRecipient
{
    private const int KeySize = 32;
    private const int NonceSize = 12;

    private readonly byte[] _sshWireBytes;
    private readonly byte[] _x25519PublicKey;
    private readonly string _tag;

    internal SshEd25519Recipient(byte[] sshWireBytes, byte[] x25519PublicKey)
    {
        _sshWireBytes = sshWireBytes;
        _x25519PublicKey = x25519PublicKey;
        _tag = SshKeyParser.ComputeTag(sshWireBytes);
    }

    /// <summary>The key as an <c>authorized_keys</c> line, without a comment, which <see cref="Parse"/> reads back.</summary>
    public override string ToString() => $"ssh-ed25519 {Convert.ToBase64String(_sshWireBytes)}";

    /// <summary>Parses an <c>ssh-ed25519 AAAA…</c> public key, as in an authorized_keys or <c>.pub</c> file.</summary>
    /// <remarks>
    /// Read as go-age reads it: blank and <c>#</c> comment lines before the key are passed over,
    /// the line may start with an options field, the key's comment may say anything, and lines
    /// after the key are ignored.
    /// </remarks>
    /// <exception cref="FormatException">The text holds no valid ssh-ed25519 public key.</exception>
    public static SshEd25519Recipient Parse(string authorizedKeysLine)
    {
        ArgumentNullException.ThrowIfNull(authorizedKeysLine);

        var (keyType, wireBytes, pubKey) = SshKeyParser.ParsePublicKey(authorizedKeysLine);

        if (keyType != "ssh-ed25519")
            // ParsePublicKey reads ssh-ed25519 and ssh-rsa keys only, so the other is the one.
            throw new FormatException($"expected ssh-ed25519, got {keyType}: SshRsaRecipient.Parse reads it, and Recipients.ParseOne reads every type");

        return From(wireBytes, (Ed25519PublicKeyParameters)pubKey);
    }

    /// <summary>The recipient for a public key already parsed, with its SSH wire bytes.</summary>
    internal static SshEd25519Recipient From(byte[] wireBytes, Ed25519PublicKeyParameters publicKey) =>
        new(wireBytes, Ed25519Converter.PublicKeyToX25519(publicKey.GetEncoded()));

    /// <summary>Wraps the file key for this SSH key via tweaked X25519 + ChaCha20-Poly1305.</summary>
    public IReadOnlyList<Stanza> Wrap(ReadOnlySpan<byte> fileKey) =>
        [WrapOne(fileKey)];

    private Stanza WrapOne(ReadOnlySpan<byte> fileKey)
    {
        // Compute tweak = HKDF(ikm=[], salt=sshWireBytes, info=label, 32)
        var tweak = CryptoHelper.HkdfDerive([], _sshWireBytes, AgeProtocol.SshEd25519HkdfLabel, KeySize);

        // tweakedKey = X25519.ScalarMult(tweak, _x25519PublicKey)
        var tweakPrivate = new X25519PrivateKeyParameters(tweak);
        var recipientPub = new X25519PublicKeyParameters(_x25519PublicKey);
        var tweakedKey = new byte[CryptoHelper.X25519SharedSecretSize];
        CryptoHelper.X25519Agree(tweakPrivate, recipientPub, tweakedKey);

        var ephemeral = new X25519PrivateKeyParameters(new SecureRandom());
        var ephPubBytes = ephemeral.GeneratePublicKey().GetEncoded();

        // sharedSecret = X25519.ScalarMult(ephSecret, tweakedKey). tweakedKey is a point rather
        // than a public key parameter, so it is wrapped as one for the agreement.
        var tweakedPub = new X25519PublicKeyParameters(tweakedKey);
        var sharedSecret = new byte[CryptoHelper.X25519SharedSecretSize];
        CryptoHelper.X25519Agree(ephemeral, tweakedPub, sharedSecret);

        // wrapKey = HKDF(ikm=sharedSecret, salt=ephPub||convertedKey, info=label, 32)
        var salt = (byte[])[.. ephPubBytes, .. _x25519PublicKey];
        var wrapKey = CryptoHelper.HkdfDerive(sharedSecret, salt, AgeProtocol.SshEd25519HkdfLabel, KeySize);

        try
        {
            var zeroNonce = new byte[NonceSize];
            var body = CryptoHelper.ChaChaEncrypt(wrapKey, zeroNonce, fileKey);
            var ephPubB64 = Base64Unpadded.Encode(ephPubBytes);
            return new Stanza(AgeProtocol.SshEd25519StanzaType, [_tag, ephPubB64], body);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(wrapKey);
            CryptographicOperations.ZeroMemory(sharedSecret);
            CryptographicOperations.ZeroMemory(tweakedKey);
            CryptographicOperations.ZeroMemory(tweak);
        }
    }
}