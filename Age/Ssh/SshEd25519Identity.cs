using System.Security.Cryptography;
using AgeSharp.Crypto;
using AgeSharp.Crypto.Encodings;
using AgeSharp.Internal;
using AgeSharp.Ssh.Keys;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Agreement;
using Org.BouncyCastle.Crypto.Parameters;

namespace AgeSharp;

/// <summary>
/// An identity backed by an ssh-ed25519 private key, converted to X25519 for the
/// age <c>ssh-ed25519</c> recipient type. Disposing zeroes the converted key; the Ed25519
/// seed inside the key object BouncyCastle parsed is out of reach (README, "Secrets in memory").
/// </summary>
public sealed class SshEd25519Identity : IIdentityWithRecipient, IDisposable
{
    private const int KeySize = 32;
    private const int WrappedKeySize = 32; // 16-byte file key + 16-byte Poly1305 tag

    private readonly byte[] _x25519PrivateKey;
    private readonly byte[] _x25519PublicKey;
    private readonly byte[] _sshWireBytes;
    private readonly string _tag;
    private bool _disposed;

    private SshEd25519Identity(byte[] x25519PrivateKey, byte[] x25519PublicKey, byte[] sshWireBytes)
    {
        _x25519PrivateKey = x25519PrivateKey;
        _x25519PublicKey = x25519PublicKey;
        _sshWireBytes = sshWireBytes;
        _tag = SshKeyParser.ComputeTag(sshWireBytes);
    }

    /// <summary>The matching recipient, derived from the SSH public key.</summary>
    /// <exception cref="ObjectDisposedException">The identity has been disposed.</exception>
    public SshEd25519Recipient Recipient
    {
        get
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            return new(_sshWireBytes, _x25519PublicKey);
        }
    }

    /// <summary>Parses an ssh-ed25519 private key from PEM text (OpenSSH format).</summary>
    /// <exception cref="FormatException">The text is not a valid ssh-ed25519 private key.</exception>
    public static SshEd25519Identity Parse(string pemText)
    {
        ArgumentNullException.ThrowIfNull(pemText);
        KeyText.RefuseAPublicKey(pemText);

        var (keyType, publicWireBytes, privateKey) = SshKeyParser.ParsePrivateKey(pemText);
        return FromParsedKey(keyType, publicWireBytes, privateKey);
    }

    internal static SshEd25519Identity FromParsedKey(string keyType, byte[] publicWireBytes, AsymmetricKeyParameter privateKey)
    {
        if (keyType != "ssh-ed25519")
            throw new FormatException($"expected ssh-ed25519 private key, got {keyType}");

        var ed25519Private = (Ed25519PrivateKeyParameters)privateKey;

        // The Ed25519 seed is the SSH private key itself; this copy of it is cleared once the
        // X25519 key is derived. GetEncoded would leave a copy nothing clears.
        var seed = new byte[Ed25519PrivateKeyParameters.KeySize];
        ed25519Private.Encode(seed, 0);

        byte[] x25519Private;

        try
        {
            x25519Private = Ed25519Converter.PrivateKeyToX25519(seed);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(seed);
        }

        var x25519Pub = CryptoHelper.X25519PublicKey(x25519Private);

        return new SshEd25519Identity(x25519Private, x25519Pub, publicWireBytes);
    }

    IRecipient IIdentityWithRecipient.Recipient =>
        Recipient;

    /// <summary>
    /// Unwraps the file key into <paramref name="fileKey"/> from the first <c>ssh-ed25519</c>
    /// stanza addressed to this key: false if there is none (no stanza has the key's tag).
    /// </summary>
    /// <exception cref="AgeFormatException">A stanza claims to be ssh-ed25519 but is malformed.</exception>
    /// <exception cref="ObjectDisposedException">The identity has been disposed.</exception>
    public bool TryUnwrap(IReadOnlyList<Stanza> stanzas, Span<byte> fileKey) =>
        FileKey.TryEach(stanzas, UnwrapInto, fileKey);

    // The file key is never in an array of ours: it is decrypted on the stack.
    private bool UnwrapInto(Stanza stanza, Span<byte> fileKey)
    {
        ArgumentNullException.ThrowIfNull(stanza);
        FileKey.RequireBuffer(fileKey);

        ObjectDisposedException.ThrowIf(_disposed, this);

        if (stanza.Type != AgeProtocol.SshEd25519StanzaType)
            return false;

        if (stanza.Args.Count != 2)
            throw new AgeFormatException($"ssh-ed25519 stanza must have exactly 2 arguments, got {stanza.Args.Count}");

        // The share is checked before the tag, as go-age does (agessh.go): a malformed stanza is
        // malformed whichever key it names.
        byte[] ephPubBytes;
        try
        {
            ephPubBytes = Base64Unpadded.Decode(stanza.Args[1]);
        }
        catch (FormatException ex)
        {
            throw new AgeFormatException($"invalid ssh-ed25519 ephemeral key encoding: {ex.Message}", ex);
        }

        if (ephPubBytes.Length != KeySize)
            throw new AgeFormatException($"ssh-ed25519 ephemeral key must be {KeySize} bytes, got {ephPubBytes.Length}");

        if (stanza.Args[0] != _tag)
            return false;

        // A body that is not a wrapped file key cannot decrypt to one: not for this identity, as
        // go-age, which does not check its length, concludes when its decryption fails.
        if (stanza.Body.Length != WrappedKeySize)
            return false;

        var ephPub = new X25519PublicKeyParameters(ephPubBytes);

        // rawSS = X25519.ScalarMult(_x25519PrivateKey, ephPub). The ephemeral share comes from
        // the stanza, so it is attacker-controlled.
        var rawSS = new byte[CryptoHelper.X25519SharedSecretSize];
        CryptoHelper.X25519Agree(_x25519PrivateKey, ephPub, rawSS);

        // tweak = HKDF(ikm=[], salt=sshWireBytes, info=label, 32)
        var tweak = CryptoHelper.HkdfDerive([], _sshWireBytes, AgeProtocol.SshEd25519HkdfLabel, KeySize);

        // tweakedSS = X25519.ScalarMult(tweak, rawSS)
        var tweakPrivate = new X25519PrivateKeyParameters(tweak);
        var rawSSPub = new X25519PublicKeyParameters(rawSS);

        var tweakedSS = new byte[CryptoHelper.X25519SharedSecretSize];
        CryptoHelper.X25519Agree(tweakPrivate, rawSSPub, tweakedSS);

        // wrapKey = HKDF(ikm=tweakedSS, salt=ephPub||convertedKey, info=label, 32)
        var salt = (byte[])[.. ephPubBytes, .. _x25519PublicKey];
        var wrapKey = CryptoHelper.HkdfDerive(tweakedSS, salt, AgeProtocol.SshEd25519HkdfLabel, KeySize);

        try
        {
            var zeroNonce = new byte[12];

            // On the stack, not in an array: the key reaches the caller's buffer only if it
            // authenticates, so an identity that declines leaves the buffer as it was.
            Span<byte> candidate = stackalloc byte[FileKey.Size];

            try
            {
                if (!CryptoHelper.ChaChaDecrypt(wrapKey, zeroNonce, stanza.Body.Span, candidate))
                    return false;

                candidate.CopyTo(fileKey);
                return true;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(candidate);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(wrapKey);
            CryptographicOperations.ZeroMemory(tweakedSS);
            CryptographicOperations.ZeroMemory(rawSS);
            CryptographicOperations.ZeroMemory(tweak);
        }
    }

    /// <summary>Zeroes the converted private key material.</summary>
    public void Dispose()
    {
        if (_disposed)
            return;

        _disposed = true;
        CryptographicOperations.ZeroMemory(_x25519PrivateKey);
    }
}