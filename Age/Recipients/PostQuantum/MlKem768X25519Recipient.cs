using System.Security.Cryptography;
using AgeSharp.Crypto.Encodings;
using AgeSharp.Crypto.Kem;
using AgeSharp.Internal;
using Org.BouncyCastle.Security;

namespace AgeSharp;

/// <summary>
/// A post-quantum ML-KEM-768-X25519 hybrid recipient (<c>age1pq1…</c>), go-age's
/// <c>HybridRecipient</c>, used to encrypt. Instances are immutable and safe to share.
/// </summary>
public sealed class MlKem768X25519Recipient : IRecipientWithLabels
{
    private const string Hrp = "age1pq";

    private readonly byte[] _publicKey; // 1216 bytes

    internal MlKem768X25519Recipient(byte[] publicKey)
    {
        if (publicKey.Length != XWing.PublicKeySize)
            throw new ArgumentException($"public key must be {XWing.PublicKeySize} bytes, got {publicKey.Length}");

        _publicKey = publicKey;
    }

    private static readonly IReadOnlyCollection<string> PostQuantumLabels = Array.AsReadOnly(["postquantum"]);

    /// <summary>Parses a bech32-encoded recipient (<c>age1pq1…</c>, lowercase).</summary>
    /// <exception cref="FormatException">The string is not a valid ML-KEM-768-X25519 recipient.</exception>
    public static MlKem768X25519Recipient Parse(string s)
    {
        ArgumentNullException.ThrowIfNull(s);
        KeyText.RefuseWhatIsNotARecipient(s);

        var (hrp, data) = Bech32.Decode(s);

        if (hrp != Hrp)
            throw KeyText.OfAnotherType(Hrp, hrp);

        if (data.Length != XWing.PublicKeySize)
            throw new FormatException($"ML-KEM-768-X25519 public key must be {XWing.PublicKeySize} bytes, got {data.Length}");

        if (s != s.ToLowerInvariant())
            throw new FormatException("age recipient must be lowercase");

        // Length and case alone let a structurally invalid ML-KEM key through, deferring the
        // failure to mid-encryption. Go's ParseHybridRecipient round-trips the encoding here.
        XWing.ValidatePublicKey(data);

        return new MlKem768X25519Recipient(data);
    }

    /// <summary>Returns the bech32-encoded recipient string (<c>age1pq1…</c>).</summary>
    public override string ToString() =>
        Bech32.Encode(Hrp, _publicKey);

    /// <summary>
    /// Wraps the file key, with the <c>postquantum</c> label: a file encrypted to this
    /// recipient cannot also be encrypted to a classical one, which would void the
    /// post-quantum guarantee.
    /// </summary>
    public LabelledStanzas WrapWithLabels(ReadOnlySpan<byte> fileKey) =>
        new([WrapOne(fileKey)], PostQuantumLabels);

    /// <summary>Wraps the file key for this recipient via X-Wing HPKE (ML-KEM-768 + X25519).</summary>
    public IReadOnlyList<Stanza> Wrap(ReadOnlySpan<byte> fileKey) =>
        WrapWithLabels(fileKey).Stanzas;

    private Stanza WrapOne(ReadOnlySpan<byte> fileKey)
    {
        // Named rather than inlined: passing fileKey.ToArray() as an argument left an uncleared
        // heap copy of the file key itself with no reference to clear it by.
        var fileKeyCopy = fileKey.ToArray();

        try
        {
            var (sharedSecret, enc) = XWing.Encapsulate(_publicKey, new SecureRandom());

            try
            {
                var ct = HpkeHelper.Seal(XWing.KemId, sharedSecret, AgeProtocol.MlKemHpkeInfo, fileKeyCopy);
                return new Stanza(AgeProtocol.MlKemStanzaType, [Base64Unpadded.Encode(enc)], ct);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(sharedSecret);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(fileKeyCopy);
        }
    }
}