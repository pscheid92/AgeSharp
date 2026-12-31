using System.Text;
using AgeSharp.Internal;
using AgeSharp.Ssh.Keys;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Encodings;
using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Parameters;

namespace AgeSharp;

/// <summary>
/// An identity backed by an ssh-rsa private key, decrypting the age
/// <c>ssh-rsa</c> recipient type (RSA-OAEP).
/// </summary>
public sealed class SshRsaIdentity : IIdentityWithRecipient, IDisposable
{
    private readonly RsaPrivateCrtKeyParameters _privateKey;
    private readonly byte[] _sshWireBytes;
    private readonly string _tag;
    private bool _disposed;

    private SshRsaIdentity(RsaPrivateCrtKeyParameters privateKey, byte[] sshWireBytes)
    {
        _privateKey = privateKey;
        _sshWireBytes = sshWireBytes;
        _tag = SshKeyParser.ComputeTag(sshWireBytes);
    }

    /// <summary>The matching recipient, derived from the RSA public parameters.</summary>
    /// <exception cref="ObjectDisposedException">The identity has been disposed.</exception>
    public SshRsaRecipient Recipient
    {
        get
        {
            ObjectDisposedException.ThrowIf(_disposed, this);

            // Cached, as the ML-KEM identity's is. No lock — the derivation is deterministic, so
            // racing threads compute the same value.
            return _recipient ??= new(SshKeyParser.PublicKeyOf(_privateKey), _sshWireBytes);
        }
    }

    private SshRsaRecipient? _recipient;

    /// <summary>Parses an ssh-rsa private key from PEM text (OpenSSH, PKCS#1, or PKCS#8).</summary>
    /// <exception cref="FormatException">The text is not a valid ssh-rsa private key.</exception>
    public static SshRsaIdentity Parse(string pemText)
    {
        ArgumentNullException.ThrowIfNull(pemText);
        KeyText.RefuseAPublicKey(pemText);

        var (keyType, publicWireBytes, privateKey) = SshKeyParser.ParsePrivateKey(pemText);
        return FromParsedKey(keyType, publicWireBytes, privateKey);
    }

    internal static SshRsaIdentity FromParsedKey(string keyType, byte[] publicWireBytes, AsymmetricKeyParameter privateKey)
    {
        return keyType == "ssh-rsa"
            ? new SshRsaIdentity((RsaPrivateCrtKeyParameters)privateKey, publicWireBytes)
            : throw new FormatException($"expected ssh-rsa private key, got {keyType}");
    }

    IRecipient IIdentityWithRecipient.Recipient =>
        Recipient;

    /// <summary>
    /// Unwraps the file key into <paramref name="fileKey"/> from the first <c>ssh-rsa</c> stanza
    /// addressed to this key: false if there is none (no stanza has the key's tag).
    /// </summary>
    /// <exception cref="AgeFormatException">A stanza claims to be ssh-rsa but is malformed.</exception>
    /// <exception cref="ObjectDisposedException">The identity has been disposed.</exception>
    public bool TryUnwrap(IReadOnlyList<Stanza> stanzas, Span<byte> fileKey)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        return FileKey.TryEach(stanzas, UnwrapInto, fileKey);
    }

    private bool UnwrapInto(Stanza stanza, Span<byte> fileKey) =>
        FileKey.Deliver(UnwrapToArray(stanza), fileKey);

    private byte[]? UnwrapToArray(Stanza stanza)
    {
        if (stanza.Type != AgeProtocol.SshRsaStanzaType)
            return null;

        if (stanza.Args.Count != 1)
            throw new AgeFormatException($"ssh-rsa stanza must have exactly 1 argument, got {stanza.Args.Count}");

        if (stanza.Args[0] != _tag)
            return null;

        var oaep = new OaepEncoding(new RsaBlindedEngine(), new Sha256Digest(), new Sha256Digest(), Encoding.ASCII.GetBytes(AgeProtocol.SshRsaOaepLabel));
        oaep.Init(false, _privateKey);

        // Whatever goes wrong is no match, as in go-age: the tag is short, so the stanza may be for
        // another key. BouncyCastle throws the third for a key whose primes are none,
        // and the last for one of so few bits that the padding does not fit (512 and less).
        try
        {
            return oaep.ProcessBlock(stanza.Body.ToArray(), 0, stanza.Body.Length);
        }
        catch (Exception ex) when (ex is CryptoException or InvalidOperationException or ArithmeticException or IndexOutOfRangeException)
        {
            return null;
        }
    }

    /// <summary>
    /// Marks the identity disposed. RSA BigInteger fields cannot be reliably
    /// zeroed in BouncyCastle, so unlike the other identity types no key
    /// material is wiped.
    /// </summary>
    public void Dispose()
    {
        _disposed = true;
    }
}