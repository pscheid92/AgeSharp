using System.Buffers.Binary;
using AgeSharp.Crypto;
using AgeSharp.Crypto.Aead;

namespace AgeSharp.Streaming;

internal static class StreamEncryption
{
    internal const int ChunkSize = 64 * 1024; // 64 KiB plaintext
    internal const int TagSize = 16; // Poly1305 tag
    internal const int EncryptedChunkSize = ChunkSize + TagSize;

    /// <summary>The random nonce that starts the payload, from which its key is derived.</summary>
    internal const int PayloadNonceSize = 16;

    /// <summary>The payload key, derived from the file key and the payload nonce.</summary>
    internal const int PayloadKeySize = 32;
    private const int NonceSize = 12;

    internal static void EncryptChunk(IAeadCipher cipher, long counter, bool isFinal,
                                       ReadOnlySpan<byte> plaintext, Span<byte> ciphertextWithTag)
    {
        Span<byte> nonce = stackalloc byte[NonceSize];
        MakeNonce(counter, isFinal, nonce);
        CryptoHelper.ChaChaEncrypt(cipher, nonce, plaintext, ciphertextWithTag);
    }

    internal static void DecryptChunk(IAeadCipher cipher, long counter, bool isFinal,
                                       ReadOnlySpan<byte> ciphertext, Span<byte> plaintext)
    {
        if (!TryDecryptChunk(cipher, counter, isFinal, ciphertext, plaintext))
            throw NotAuthentic(counter, isFinal);
    }

    internal static AgeAuthenticationException NotAuthentic(long counter, bool isFinal) =>
        new(isFinal
            ? $"payload chunk {counter}, the last, authentication failed: the file is damaged, tampered with, or cut short"
            : $"payload chunk {counter} authentication failed: the file is damaged or tampered with");

    /// <summary>False, with nothing left in <paramref name="plaintext"/>, if this is not that chunk.</summary>
    internal static bool TryDecryptChunk(IAeadCipher cipher, long counter, bool isFinal,
                                         ReadOnlySpan<byte> ciphertext, Span<byte> plaintext)
    {
        Span<byte> nonce = stackalloc byte[NonceSize];
        MakeNonce(counter, isFinal, nonce);
        return CryptoHelper.ChaChaDecrypt(cipher, nonce, ciphertext, plaintext);
    }

    /// <summary>
    /// The error for a file that ends with its header: no payload at all, not even the empty
    /// final chunk an empty file has. Encrypting that failed early leaves one.
    /// </summary>
    internal static AgeAuthenticationException EmptyPayload() =>
        new("payload is empty: the file ends after its header");

    private static void MakeNonce(long counter, bool isFinal, Span<byte> nonce)
    {
        // 12-byte nonce: 11 bytes big-endian counter + 1 byte final flag
        nonce.Clear();
        BinaryPrimitives.WriteInt64BigEndian(nonce[3..], counter);
        nonce[11] = isFinal ? (byte)1 : (byte)0;
    }
}