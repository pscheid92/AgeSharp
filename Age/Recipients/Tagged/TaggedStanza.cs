using System.Security.Cryptography;
using AgeSharp;
using AgeSharp.Crypto;
using AgeSharp.Crypto.Encodings;
using AgeSharp.Crypto.Kem;

namespace AgeSharp.Tagged;

/// <summary>
/// The stanza both tagged recipient types write: the file key sealed with HPKE, and a 4-byte
/// tag that lets hardware tell which stanza is its own before asking for user presence.
/// </summary>
/// <remarks>
/// As in c2sp.org/age ("The tagged recipient types") as C2SP/C2SP#402 changes it, and go-age
/// v1.4.0's tag.Recipient.WrapWithLabels: the arguments are the tag and enc, both base64, and the body is
/// the HPKE ciphertext. The stanzas are the v2 ones, <c>p256tagv2</c> and
/// <c>mlkem768p256tagv2</c>, and the label is both the HPKE info and the tag's salt.
/// <code>tag = HKDF-Extract-SHA-256(ikm = enc || SHA-256(recipient), salt = label)[:4]</code>
/// The recipient is its whole encoding: the 33-byte compressed point, and for the hybrid all
/// 1249 bytes. The legacy stanzas hashed four bytes of it, and for the hybrid of its P-256 point
/// alone, so that files to one recipient could be linked by trying 2^32 values without knowing it.
/// </remarks>
internal static class TaggedStanza
{
    private const int TagSize = 4;

    public static Stanza Wrap(string stanzaType, ushort kemId, byte[] info,
        (byte[] SharedSecret, byte[] Enc) encapsulation, ReadOnlySpan<byte> recipient, ReadOnlySpan<byte> fileKey)
    {
        var (sharedSecret, enc) = encapsulation;

        // Named rather than inlined: an argument's ToArray() would leave a copy of the file key
        // with nothing to clear it by.
        var fileKeyCopy = fileKey.ToArray();

        try
        {
            var body = HpkeHelper.Seal(kemId, sharedSecret, info, fileKeyCopy);
            return new Stanza(stanzaType, [Base64Unpadded.Encode(Tag(enc, recipient, info)), Base64Unpadded.Encode(enc)], body);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(fileKeyCopy);
            CryptographicOperations.ZeroMemory(sharedSecret);
        }
    }

    /// <summary>The tag of a stanza with this <paramref name="enc"/> to this recipient.</summary>
    public static byte[] Tag(byte[] enc, ReadOnlySpan<byte> recipient, byte[] label)
    {
        // HKDF-Extract(salt, ikm) is HMAC-SHA256 keyed with the salt — the same helper as the
        // rest of the library, which also runs in the browser.
        byte[] ikm = [.. enc, .. SHA256.HashData(recipient)];
        return CryptoHelper.HmacSha256(label, ikm)[..TagSize];
    }
}
