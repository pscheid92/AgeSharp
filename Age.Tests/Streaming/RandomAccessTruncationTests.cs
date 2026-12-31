using AgeSharp.Streaming;
using AgeSharp;
using Xunit;

namespace Age.Tests.Streaming;

/// <summary>
/// The seekable path must reject a truncated or tampered payload exactly as the
/// forward-only path does. Chunk layout alone cannot tell a truncated file from a
/// shorter one, so the seekable reader <c>DecryptReader</c> returns authenticates the final
/// chunk when it opens. Every case here asserts both paths agree.
/// </summary>
public class RandomAccessTruncationTests
{
    // Sizes chosen so the surviving final chunk is exactly its 16-byte tag (cut == size % 65536),
    // which is the case the old layout arithmetic accepted silently.
    [Theory]
    [InlineData(65537, 1)]
    [InlineData(65541, 5)]
    [InlineData(131073, 1)]
    [InlineData(131172, 100)]
    // Truncations that leave a partial final chunk.
    [InlineData(196608, 5)]
    [InlineData(100_000, 1000)]
    [InlineData(200, 7)]
    public void TruncatedPayload_RejectedByBothPaths(int size, int cut)
    {
        using var identity = X25519Identity.Generate();
        var truncated = Truncate(Encrypt(size, identity.Recipient), cut);

        AssertBothPathsReject(truncated, identity);
    }

    // S3: with the whole payload chopped to a single 16-byte tag the computed plaintext
    // length is 0, and nothing at all used to be authenticated.
    [Theory]
    [InlineData(65537)]
    [InlineData(131072)]
    [InlineData(100)]
    public void PayloadChoppedToBareTag_RejectedByBothPaths(int size)
    {
        using var identity = X25519Identity.Generate();
        var ciphertext = Encrypt(size, identity.Recipient);
        var payloadStart = ciphertext.Length - EncryptedLength(size);

        AssertBothPathsReject(ciphertext[..(int)(payloadStart + 16)], identity);
    }

    // S3: an empty file's only chunk is its tag, so a tampered tag or nonce used to be invisible.
    [Theory]
    [InlineData(1)]  // last tag byte
    [InlineData(17)] // last payload-nonce byte
    public void TamperedEmptyFile_RejectedByBothPaths(int bytesFromEnd)
    {
        using var identity = X25519Identity.Generate();
        var ciphertext = Encrypt(0, identity.Recipient);
        ciphertext[^bytesFromEnd] ^= 0xFF;

        AssertBothPathsReject(ciphertext, identity);
    }

    [Fact]
    public void ValidEmptyFile_StillAccepted()
    {
        using var identity = X25519Identity.Generate();
        using var input = new MemoryStream(Encrypt(0, identity.Recipient));
        using var ra = new Identities(identity).DecryptReader(input);

        Assert.Equal(0, ra.Length);
        Assert.Equal(0, ra.ReadAt(0, new byte[10]));
    }

    // C11: the spec requires that seeking relative to the end first verify the final chunk.
    // Length and Seek(0, End) are now derived from an authenticated chunk, because a
    // truncated file never yields a reader at all.
    [Fact]
    public void SeekFromEnd_OnTruncatedFile_NeverReportsAWrongLength()
    {
        using var identity = X25519Identity.Generate();
        var truncated = Truncate(Encrypt(196608, identity.Recipient), 5);

        using var input = new MemoryStream(truncated);
        Assert.Throws<AgeAuthenticationException>(() => new Identities(identity).DecryptReader(input));
    }

    [Fact]
    public void SeekFromEnd_OnValidFile_ReportsAuthenticatedLength()
    {
        using var identity = X25519Identity.Generate();
        var plaintext = new byte[196608];
        new Random(7).NextBytes(plaintext);

        using var input = new MemoryStream(Encrypt(plaintext, identity.Recipient));
        using var ra = new Identities(identity).DecryptReader(input);
        using var stream = ra.From();

        Assert.Equal(plaintext.Length, stream.Length);
        Assert.Equal(plaintext.Length, stream.Seek(0, SeekOrigin.End));
    }

    [Fact]
    public void TamperedFinalChunk_RejectedByBothPaths()
    {
        using var identity = X25519Identity.Generate();
        var ciphertext = Encrypt(100_000, identity.Recipient);
        ciphertext[^1] ^= 0xFF;

        AssertBothPathsReject(ciphertext, identity);
    }

    [Fact]
    public void TruncatedArmoredPayload_Rejected()
    {
        using var identity = X25519Identity.Generate();
        var plaintext = new byte[65537];
        new Random(9).NextBytes(plaintext);

        using var source = new MemoryStream(plaintext);
        using var armored = new MemoryStream();
        new Recipients(identity.Recipient).Encrypt(source, armored, new AgeEncryptOptions { Armor = true });

        // Drop the last body line before the END marker: the dearmored payload loses its
        // final chunk, which layout arithmetic alone would still accept.
        var lines = new List<string>(System.Text.Encoding.ASCII.GetString(armored.ToArray())
            .Split('\n', StringSplitOptions.RemoveEmptyEntries));
        lines.RemoveAt(lines.Count - 2);
        var bytes = System.Text.Encoding.ASCII.GetBytes(string.Join('\n', lines) + "\n");

        // Armor is read in order, so the missing chunk is found where reading reaches it.
        using var input = new MemoryStream(bytes);
        using var reader = new Identities(identity).DecryptReader(input);
        Assert.Throws<AgeAuthenticationException>(() => reader.CopyTo(Stream.Null));
    }

    // Cut and lengthened around every place where a chunk ends, by every way to read. Whatever was handed
    // out before the error is the start of the plaintext.
    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(StreamEncryption.ChunkSize - 1)]
    [InlineData(StreamEncryption.ChunkSize)]
    [InlineData(StreamEncryption.ChunkSize + 1)]
    [InlineData(2 * StreamEncryption.ChunkSize)]
    public async Task AFileOfAnotherLength_IsRefusedByEveryWayToRead(int size)
    {
        using var identity = X25519Identity.Generate();
        var plaintext = new byte[size];
        new Random(size).NextBytes(plaintext);
        var file = new Recipients(identity.Recipient).Encrypt(plaintext);
        var chunks = Math.Max(1, (size + StreamEncryption.ChunkSize - 1) / StreamEncryption.ChunkSize);
        var payload = file.Length - size - chunks * StreamEncryption.TagSize;

        foreach (var (way, read) in Ways)
        {
            var whole = new MemoryStream();
            await read(identity, file, whole);
            Assert.Equal(plaintext, whole.ToArray());

            var ends = Enumerable.Range(0, chunks + 1).Select(i => payload + i * StreamEncryption.EncryptedChunkSize).Append(file.Length);
            var changed = ends.SelectMany(end => new[] { -17, -16, -1, 0, 1, 15, 16, 17 }, (end, by) => end + by)
                .Where(length => length >= payload && length < file.Length).Distinct().Select(length => file[..length])
                .Concat(new[] { 1, 16, 17, StreamEncryption.EncryptedChunkSize, StreamEncryption.EncryptedChunkSize + 1 }.Select(more => (byte[])[.. file, .. new byte[more]]))
                .Append([.. file, .. file[payload..]]);

            foreach (var other in changed)
            {
                var output = new MemoryStream();
                var ex = await Record.ExceptionAsync(() => read(identity, other, output));

                Assert.True(ex is AgeAuthenticationException, $"{way}, {file.Length} bytes made {other.Length}: {ex}");
                Assert.True(plaintext.AsSpan().StartsWith(output.ToArray()), $"{way}, {file.Length} bytes made {other.Length}");
            }
        }
    }

    // A last chunk that is full hides what follows from whoever does not look: an armored file's end as well.
    [Fact]
    public async Task ArmorThatIsWrongAfterAFullLastChunk_IsRefusedByEveryWayToRead()
    {
        using var identity = X25519Identity.Generate();
        var armored = System.Text.Encoding.ASCII.GetString(new Recipients(identity.Recipient).Encrypt(new byte[StreamEncryption.ChunkSize], new AgeEncryptOptions { Armor = true }));

        foreach (var (way, read) in Ways)
        {
            await read(identity, System.Text.Encoding.ASCII.GetBytes(armored), new MemoryStream());

            foreach (var wrong in new[] { armored + "more", armored.Replace("-----END", "-----EMD"), armored[..armored.IndexOf("-----END", StringComparison.Ordinal)] })
            {
                var ex = await Record.ExceptionAsync(() => read(identity, System.Text.Encoding.ASCII.GetBytes(wrong), new MemoryStream()));
                Assert.True(ex is AgeFormatException, $"{way}: {ex}");
            }
        }
    }

    private static readonly (string Way, Func<X25519Identity, byte[], Stream, Task> Read)[] Ways =
    [
        ("Decrypt", (key, file, to) => { new Identities(key).Decrypt(new NonSeekableStream(new MemoryStream(file)), to); return Task.CompletedTask; }),
        ("DecryptAsync", (key, file, to) => new Identities(key).DecryptAsync(new NonSeekableStream(new MemoryStream(file)), to)),
        ("Read", async (key, file, to) => await InPieces(key, file, to, 100_000, async: false)),
        ("Read, small pieces", async (key, file, to) => await InPieces(key, file, to, 4096, async: false)),
        ("ReadAsync", async (key, file, to) => await InPieces(key, file, to, 100_000, async: true)),
        ("a seekable file", (key, file, to) =>
        {
            using var reader = new Identities(key).DecryptReader(new MemoryStream(file));
            reader.CopyTo(to);
            return Task.CompletedTask;
        }),
        ("pushed", (key, file, to) => { new Identities(key).Decrypt(writer => writer.Write(file), to); return Task.CompletedTask; }),
    ];

    private static async Task InPieces(X25519Identity key, byte[] file, Stream to, int size, bool async)
    {
        await using var reader = new Identities(key).DecryptReader(new NonSeekableStream(new MemoryStream(file)));
        var piece = new byte[size];
        int read;

        while ((read = async ? await reader.ReadAsync(piece) : reader.Read(piece)) > 0)
            to.Write(piece, 0, read);
    }

    private static void AssertBothPathsReject(byte[] ciphertext, IIdentity identity)
    {
        using var forwardInput = new MemoryStream(ciphertext);
        using var sink = new MemoryStream();
        Assert.Throws<AgeAuthenticationException>(() => new Identities(identity).Decrypt(forwardInput, sink));

        using var seekInput = new MemoryStream(ciphertext);
        Assert.Throws<AgeAuthenticationException>(() => new Identities(identity).DecryptReader(seekInput));
    }

    private static long EncryptedLength(long plaintextLength)
    {
        var chunks = Math.Max(1, (plaintextLength + 65535) / 65536);
        return plaintextLength + chunks * 16;
    }

    private static byte[] Truncate(byte[] ciphertext, int cut) => ciphertext[..^cut];

    private static byte[] Encrypt(int size, IRecipient recipient)
    {
        var plaintext = new byte[size];
        if (size > 0) new Random(42).NextBytes(plaintext);

        return Encrypt(plaintext, recipient);
    }

    private static byte[] Encrypt(byte[] plaintext, IRecipient recipient)
    {
        using var input = new MemoryStream(plaintext);
        using var output = new MemoryStream();
        new Recipients(recipient).Encrypt(input, output);

        return output.ToArray();
    }
}
