using System.Security.Cryptography;
using AgeSharp.Crypto.Encodings;
using AgeSharp.Crypto.Kem;
using AgeSharp.Internal;

namespace AgeSharp;

/// <summary>
/// A post-quantum ML-KEM-768-X25519 hybrid identity (<c>AGE-SECRET-KEY-PQ-1…</c>), go-age's
/// <c>HybridIdentity</c>,
/// stored as its 32-byte generation seed. Disposing zeroes the seed; instances
/// are safe for concurrent <see cref="TryUnwrap"/> calls.
/// </summary>
public sealed class MlKem768X25519Identity : IIdentityWithRecipient, IDisposable
{
    private const string Hrp = "AGE-SECRET-KEY-PQ-";
    private const int SeedSize = 32;
    private const int WrappedKeySize = 32; // 16-byte file key + 16-byte Poly1305 tag

    private readonly byte[] _seed; // 32 bytes
    private bool _disposed;

    private MlKem768X25519Identity(byte[] seed)
    {
        _seed = seed;
    }

    /// <summary>The matching public recipient (<c>age1pq1…</c>), derived from the seed.</summary>
    /// <exception cref="ObjectDisposedException">The identity has been disposed.</exception>
    public MlKem768X25519Recipient Recipient
    {
        get
        {
            // Without this guard a disposed identity derives from the all-zero seed
            // and returns a well-formed, publicly derivable recipient.
            ObjectDisposedException.ThrowIf(_disposed, this);

            // Cached: deriving this runs a full ML-KEM-768 keygen. No lock — the derivation is
            // deterministic, so racing threads compute the same value.
            if (_recipient is { } known)
                return known;

            var derived = new MlKem768X25519Recipient(XWing.GeneratePublicKey(_seed));
            KeyDisposal.ThrowIfDisposedMeanwhile(in _disposed, this);

            return _recipient = derived;
        }
    }

    private MlKem768X25519Recipient? _recipient;

    /// <summary>Generates a new identity from a cryptographically secure random seed.</summary>
    public static MlKem768X25519Identity Generate()
    {
        var seed = new byte[SeedSize];
        RandomNumberGenerator.Fill(seed);
        return new MlKem768X25519Identity(seed);
    }

    /// <summary>Parses a bech32-encoded secret seed (<c>AGE-SECRET-KEY-PQ-1…</c>, uppercase).</summary>
    /// <exception cref="FormatException">The string is not a valid ML-KEM-768-X25519 secret key.</exception>
    public static MlKem768X25519Identity Parse(string s)
    {
        ArgumentNullException.ThrowIfNull(s);
        KeyText.RefuseWhatIsNotAnIdentity(s);

        if (s != s.ToUpperInvariant())
            throw new FormatException("age secret key must be uppercase");

        return Bech32.Decode(s, (hrp, data) =>
        {
            if (!string.Equals(hrp, Hrp, StringComparison.OrdinalIgnoreCase))
                throw KeyText.OfAnotherType(Hrp, hrp);

            if (data.Length != SeedSize)
                throw new FormatException($"ML-KEM-768-X25519 seed must be {SeedSize} bytes, got {data.Length}");

            return new MlKem768X25519Identity(data);
        });
    }

    /// <summary>
    /// Returns the bech32-encoded secret seed (<c>AGE-SECRET-KEY-PQ-1…</c>), e.g. for
    /// writing to an identity file. Handle the result as a secret.
    /// </summary>
    /// <exception cref="ObjectDisposedException">The identity has been disposed.</exception>
    public string ToSecretString()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);

        var seedCopy = new byte[SeedSize];
        Array.Copy(_seed, seedCopy, SeedSize);

        var result = Bech32.Encode(Hrp, seedCopy).ToUpperInvariant();
        CryptographicOperations.ZeroMemory(seedCopy);
        KeyDisposal.ThrowIfDisposedMeanwhile(in _disposed, this);

        return result;
    }

    /// <summary>
    /// Returns a redacted representation containing only a prefix of the public
    /// recipient (the full recipient is ~2000 characters), so accidental logging
    /// or string interpolation cannot leak the secret seed. Use
    /// <see cref="ToSecretString"/> to export the secret.
    /// Never throws: a disposed identity renders as
    /// <c>MlKem768X25519Identity(disposed)</c>, so debugger and logging calls
    /// stay safe.
    /// </summary>
    public override string ToString()
    {
        try
        {
            return $"MlKem768X25519Identity({Recipient.ToString()[..24]}…)";
        }
        catch (ObjectDisposedException)
        {
            return "MlKem768X25519Identity(disposed)";
        }
    }

    IRecipient IIdentityWithRecipient.Recipient =>
        Recipient;

    /// <summary>
    /// Unwraps the file key into <paramref name="fileKey"/> from the first <c>mlkem768x25519</c>
    /// stanza wrapped for this key: false if there is none.
    /// </summary>
    /// <exception cref="AgeFormatException">A stanza claims to be mlkem768x25519 but is malformed.</exception>
    /// <exception cref="ObjectDisposedException">The identity has been disposed.</exception>
    public bool TryUnwrap(IReadOnlyList<Stanza> stanzas, Span<byte> fileKey) =>
        FileKey.TryEach(stanzas, UnwrapInto, fileKey);

    // The file key is never in an array of ours: it is decrypted on the stack.
    private bool UnwrapInto(Stanza stanza, Span<byte> fileKey)
    {
        ArgumentNullException.ThrowIfNull(stanza);
        FileKey.RequireBuffer(fileKey);

        ObjectDisposedException.ThrowIf(_disposed, this);

        if (stanza.Type != AgeProtocol.MlKemStanzaType)
            return false;

        if (stanza.Args.Count != 1)
            throw new AgeFormatException($"mlkem768x25519 stanza must have exactly 1 argument, got {stanza.Args.Count}");

        byte[] enc;
        try
        {
            enc = Base64Unpadded.Decode(stanza.Args[0]);
        }
        catch (FormatException ex)
        {
            throw new AgeFormatException($"invalid mlkem768x25519 enc encoding: {ex.Message}", ex);
        }

        if (enc.Length != XWing.EncSize)
            throw new AgeFormatException($"mlkem768x25519 enc must be {XWing.EncSize} bytes, got {enc.Length}");

        if (stanza.Body.Length != WrappedKeySize)
            throw new AgeFormatException($"mlkem768x25519 stanza body must be {WrappedKeySize} bytes, got {stanza.Body.Length}");

        var sharedSecret = XWing.Decapsulate(enc, _seed);

        try
        {
            KeyDisposal.ThrowIfDisposedMeanwhile(in _disposed, this);

            // On the stack, not in an array: the key reaches the caller's buffer only if it
            // authenticates, so an identity that declines leaves the buffer as it was.
            Span<byte> candidate = stackalloc byte[FileKey.Size];

            try
            {
                if (!HpkeHelper.Open(XWing.KemId, sharedSecret, AgeProtocol.MlKemHpkeInfo, stanza.Body.Span, candidate))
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
            CryptographicOperations.ZeroMemory(sharedSecret);
        }
    }

    /// <summary>Zeroes the secret seed.</summary>
    public void Dispose() => KeyDisposal.Dispose(ref _disposed, _seed);
}