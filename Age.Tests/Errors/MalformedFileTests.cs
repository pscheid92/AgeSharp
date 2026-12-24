using System.Text;
using AgeSharp;
using AgeSharp.Crypto;
using AgeSharp.Crypto.Encodings;
using AgeSharp.Streaming;
using Xunit;

namespace Age.Tests.Errors;

/// <summary>
/// A malformed or cut-off file is refused with an error that says what is wrong with it, in the
/// same words on every way of decrypting. The streams that decrypt from start to end, from any
/// position and as the file is written each check the payload for themselves.
/// </summary>
public class MalformedFileTests
{
    private static readonly X25519Identity Alice = X25519Identity.Generate();

    // A full chunk, and a last one of a single byte.
    private static readonly byte[] Whole = new Recipients(Alice.Recipient).Encrypt(new byte[StreamEncryption.ChunkSize + 1]);
    private static readonly int Nonce = (int)AgeHeader.Read(new MemoryStream(Whole)).PayloadOffset!.Value;
    private static readonly int Payload = Nonce + StreamEncryption.PayloadNonceSize;

    // The begin marker, the lines of the body, the end marker, and nothing after the last line's end.
    private static readonly string[] Armor =
        Encoding.ASCII.GetString(new Recipients(Alice.Recipient).Encrypt("armored"u8, new AgeEncryptOptions { Armor = true })).Split('\n');

    private static readonly Dictionary<string, (byte[] File, string Error)> Files = new()
    {
        ["no recipients"] = (Header(mac: new byte[32]), "header contains no stanzas"),
        ["a MAC that is not base64"] = (Encoding.ASCII.GetBytes("age-encryption.org/v1\n-> X25519 abc\n\n--- !!!!\n"), "invalid MAC encoding: invalid base64 input"),
        ["a MAC of 31 bytes"] = (Header(mac: new byte[31], "-> X25519 abc\n\n"), "MAC must be 32 bytes, got 31"),
        ["a passphrase among other recipients"] = (Header(mac: new byte[32], "-> scrypt abc 10\n\n-> X25519 abc\n\n"), "scrypt stanza must be the only stanza in the header"),
        ["cut off after its header"] = (Whole[..Nonce], "expected 16-byte payload nonce, got 0 bytes"),
        ["cut off in its nonce"] = (Whole[..(Payload - 1)], "expected 16-byte payload nonce, got 15 bytes"),
        ["cut off after its nonce"] = (Whole[..Payload], "payload is empty: the file ends after its header"),
        ["cut off in the first chunk, before the length of a tag"] = (Whole[..(Payload + 15)], "chunk too small for authentication tag"),
        ["cut off in the first chunk"] = (Whole[..(Payload + 16)], "payload chunk 0, the last, authentication failed: the file is damaged, tampered with, or cut short"),
        ["cut off between its chunks"] = (Whole[..(Payload + StreamEncryption.EncryptedChunkSize)], "payload chunk 0, the last, authentication failed: the file is damaged, tampered with, or cut short"),
        ["cut off in the last chunk, before the length of a tag"] = (Whole[..^2], "chunk too small for authentication tag"),
        ["damaged before the last chunk"] = (Damaged(Payload), "payload chunk 0 authentication failed: the file is damaged or tampered with"),
        ["damaged in the last chunk"] = (Damaged(Whole.Length - 1), "payload chunk 1, the last, authentication failed: the file is damaged, tampered with, or cut short"),
        ["a last chunk with nothing in it, after another"] = (WithAnEmptyLastChunk(), "final STREAM chunk is empty but there were preceding chunks"),
        ["armor cut off before its end marker"] = (Lines(Armor[..^2]), "unexpected end of armored data"),
        ["armor cut off after a line and its end"] = (Lines([.. Armor[..^2], ""]), "unexpected end of armored data"),
        ["armor with something after its end marker"] = (Lines([.. Armor[..^1], "more"]), "trailing data after end marker"),
        ["armor with an empty line"] = (Lines([Armor[0], "", .. Armor[1..]]), "empty line in armor body"),
        ["armor with a line of 65 characters"] = (Lines([Armor[0], Armor[1] + "A", .. Armor[2..]]), "armor body line exceeds 64 characters"),
        ["armor with a short line that is not the last"] = (Lines([Armor[0], Armor[1][..4], Armor[1][4..], .. Armor[2..]]), "short line in armor body is not the last line"),
    };

    public static TheoryData<string> MalformedFiles => [.. Files.Keys];

    [Theory]
    [MemberData(nameof(MalformedFiles))]
    public async Task HoweverItIsDecrypted_TheErrorSaysWhatIsWrong(string what)
    {
        var (file, error) = Files[what];
        var said = new List<string>();

        foreach (var (way, read) in WaysToRead.Decrypting(new Identities(Alice)))
        {
            var ex = await Assert.ThrowsAnyAsync<AgeException>(() => read(file));

            if (ex.Message != error)
                said.Add($"{way}: {ex.Message}");
        }

        Assert.True(said.Count == 0, $"expected\n{error}\nand got\n{string.Join('\n', said)}");
    }

    private static byte[] Header(byte[] mac, string stanzas = "") =>
        Encoding.ASCII.GetBytes($"age-encryption.org/v1\n{stanzas}--- {Base64Unpadded.Encode(mac)}\n");

    private static byte[] Lines(string[] lines) =>
        Encoding.ASCII.GetBytes(string.Join('\n', lines));

    private static byte[] Damaged(int at)
    {
        byte[] file = [.. Whole];
        file[at] ^= 1;
        return file;
    }

    // Each chunk is authentic; only their sequence is forbidden.
    private static byte[] WithAnEmptyLastChunk()
    {
        using var fileKey = new Identities(Alice).UnwrapFileKey(AgeHeader.Read(new MemoryStream(Whole)));
        var payloadKey = CryptoHelper.HkdfDerive(fileKey.Bytes, Whole.AsSpan(Nonce, StreamEncryption.PayloadNonceSize), "payload", StreamEncryption.PayloadKeySize);

        return [.. Whole.AsSpan(0, Payload + StreamEncryption.EncryptedChunkSize), .. WholePayload.EncryptChunk(payloadKey, 1, isFinal: true, [])];
    }
}
