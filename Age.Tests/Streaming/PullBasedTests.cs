using AgeSharp;
using AgeSharp.Format.Armor;
using AgeSharp.Streaming;
using Xunit;

namespace Age.Tests.Streaming;

public class PullBasedTests
{
    [Fact]
    public void EncryptReader_Decrypt_RoundTrip()
    {
        using var identity = X25519Identity.Generate();
        var plaintext = "pull-based encrypt test"u8.ToArray();

        using var input = new MemoryStream(plaintext);
        using var encryptedStream = new Recipients(identity.Recipient).EncryptReader(input);

        // Read all encrypted data
        using var ciphertext = new MemoryStream();
        encryptedStream.CopyTo(ciphertext);

        // Decrypt with push-based API
        ciphertext.Position = 0;
        using var output = new MemoryStream();
        new Identities(identity).Decrypt(ciphertext, output);

        Assert.Equal(plaintext, output.ToArray());
    }

    [Fact]
    public void Encrypt_DecryptReader_RoundTrip()
    {
        using var identity = X25519Identity.Generate();
        var plaintext = "pull-based decrypt test"u8.ToArray();

        using var input = new MemoryStream(plaintext);
        using var ciphertext = new MemoryStream();
        new Recipients(identity.Recipient).Encrypt(input, ciphertext);

        ciphertext.Position = 0;
        using var decryptedStream = new Identities(identity).DecryptReader(ciphertext);

        using var output = new MemoryStream();
        decryptedStream.CopyTo(output);

        Assert.Equal(plaintext, output.ToArray());
    }

    [Fact]
    public void BothPullBased_RoundTrip()
    {
        using var identity = X25519Identity.Generate();
        var plaintext = "both pull-based"u8.ToArray();

        using var input = new MemoryStream(plaintext);
        using var encryptedStream = new Recipients(identity.Recipient).EncryptReader(input);

        // Pipe encrypted reader into decrypt reader
        using var ciphertextBuffer = new MemoryStream();
        encryptedStream.CopyTo(ciphertextBuffer);
        ciphertextBuffer.Position = 0;

        using var decryptedStream = new Identities(identity).DecryptReader(ciphertextBuffer);
        using var output = new MemoryStream();
        decryptedStream.CopyTo(output);

        Assert.Equal(plaintext, output.ToArray());
    }

    [Fact]
    public void PartialReads_OneByteAtATime()
    {
        using var identity = X25519Identity.Generate();
        var plaintext = "byte by byte"u8.ToArray();

        using var input = new MemoryStream(plaintext);
        using var encryptedStream = new Recipients(identity.Recipient).EncryptReader(input);

        // Read encrypted data one byte at a time
        using var ciphertext = new MemoryStream();
        var buf = new byte[1];
        int read;
        while ((read = encryptedStream.Read(buf, 0, 1)) > 0)
            ciphertext.Write(buf, 0, read);

        // Decrypt
        ciphertext.Position = 0;
        using var decryptedStream = new Identities(identity).DecryptReader(ciphertext);

        // Also read decrypted one byte at a time
        using var output = new MemoryStream();
        while ((read = decryptedStream.Read(buf, 0, 1)) > 0)
            output.Write(buf, 0, read);

        Assert.Equal(plaintext, output.ToArray());
    }

    // DecryptReader reads a pipe from start to end, and a seekable file from any position: two
    // streams, each with its own way from one chunk to the next.
    [Theory]
    [InlineData(true, false)]
    [InlineData(true, true)]
    [InlineData(false, false)]
    [InlineData(false, true)]
    public async Task DecryptReader_InPiecesOfAnySize(bool pipe, bool async)
    {
        using var identity = X25519Identity.Generate();
        var plaintext = new byte[2 * StreamEncryption.ChunkSize + 1000];
        new Random(42).NextBytes(plaintext);
        var file = new Recipients(identity.Recipient).Encrypt(plaintext);

        foreach (var size in new[] { 999, StreamEncryption.ChunkSize, StreamEncryption.ChunkSize + 1, plaintext.Length + 1 })
        {
            Stream source = new MemoryStream(file);
            using var reader = new Identities(identity).DecryptReader(pipe ? new NonSeekableStream(source) : source);
            var output = new MemoryStream();
            var piece = new byte[size];
            int read;

            while ((read = async ? await reader.ReadAsync(piece) : reader.Read(piece)) > 0)
                output.Write(piece, 0, read);

            Assert.Equal(plaintext, output.ToArray());
        }
    }

    // As go-age's reader: what is decrypted is handed out, however much was asked for, rather than kept
    // until the next chunk has come. Here it never comes.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task DecryptReader_OnAPipe_GivesAChunkBeforeTheNextHasCome(bool async)
    {
        using var identity = X25519Identity.Generate();
        var plaintext = new byte[2 * StreamEncryption.ChunkSize];
        new Random(42).NextBytes(plaintext);
        var file = new Recipients(identity.Recipient).Encrypt(plaintext);
        var firstChunk = file.Length - StreamEncryption.EncryptedChunkSize;

        await using var reader = new Identities(identity).DecryptReader(new StallsAfter(file, firstChunk));
        var buffer = new byte[plaintext.Length + 1];
        var read = async ? await reader.ReadAsync(buffer) : reader.Read(buffer);

        Assert.Equal(plaintext[..StreamEncryption.ChunkSize], buffer[..read]);
        Assert.Throws<IOException>(() => reader.Read(buffer));
    }

    // The same for encrypting: the header at once, and a chunk as soon as a byte after it shows that it
    // is not the last.
    [Theory]
    [InlineData(false, false)]
    [InlineData(false, true)]
    [InlineData(true, false)]
    [InlineData(true, true)]
    public async Task EncryptReader_GivesWhatItHasBeforeTheNextChunkHasCome(bool armored, bool async)
    {
        using var identity = X25519Identity.Generate();
        var source = new StallsAfter(new byte[3 * StreamEncryption.ChunkSize], StreamEncryption.ChunkSize + 1);
        await using var reader = new Recipients(identity.Recipient).EncryptReader(source, new AgeEncryptOptions { Armor = armored });
        var buffer = new byte[4 * StreamEncryption.ChunkSize];
        var got = new List<int>();

        var stalled = await Assert.ThrowsAsync<IOException>(async () =>
        {
            while (true)
                got.Add(async ? await reader.ReadAsync(buffer) : reader.Read(buffer));
        });

        // The header, and then the chunk, all of it that makes whole lines, and not line by line.
        Assert.Equal("nothing has come", stalled.Message);
        Assert.Equal(2, got.Count);
        Assert.True(got[1] >= StreamEncryption.ChunkSize, $"{got[1]} bytes");
    }

    // With one byte of a chunk still to give, a read gives it, and not the chunk after it.
    [Fact]
    public async Task EncryptReader_ReadAByteAtATime_LeavesNothingOut()
    {
        using var identity = X25519Identity.Generate();
        var plaintext = new byte[StreamEncryption.ChunkSize + 100];
        new Random(3).NextBytes(plaintext);

        foreach (var async in new[] { false, true })
        {
            await using var reader = new Recipients(identity.Recipient).EncryptReader(new MemoryStream(plaintext));
            var file = new MemoryStream();
            var one = new byte[1];

            while ((async ? await reader.ReadAsync(one) : reader.Read(one)) == 1)
                file.Write(one);

            Assert.Equal(plaintext, new Identities(identity).Decrypt(file.ToArray()));
        }
    }

    // A last chunk that is whole is given only once the input is seen to end, and a reader disposed
    // while it waits for that gives nothing.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task DecryptReader_DisposedWhileItWaitsForTheEnd_GivesNothing(bool async)
    {
        using var identity = X25519Identity.Generate();
        Stream? reader = null;
        var file = new Recipients(identity.Recipient).Encrypt(new byte[StreamEncryption.ChunkSize]);
        reader = new Identities(identity).DecryptReader(new AtTheEnd(file, () => reader!.Dispose()));

        await Assert.ThrowsAsync<ObjectDisposedException>(async () => Assert.Fail($"{(async ? await reader.ReadAsync(new byte[10]) : reader.Read(new byte[10]))} bytes"));
    }

    private sealed class AtTheEnd(byte[] file, Action atTheEnd) : MemoryStream(file)
    {
        public override bool CanSeek => false;

        public override int Read(Span<byte> buffer)
        {
            var read = base.Read(buffer);

            if (read == 0)
                atTheEnd();

            return read;
        }

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) => new(Read(buffer.Span));
    }

    // Nothing is read to fill an empty buffer.
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task AReadIntoAnEmptyBuffer_WaitsForNothing(bool encrypting)
    {
        using var identity = X25519Identity.Generate();
        var file = new Recipients(identity.Recipient).Encrypt([]);
        await using var reader = encrypting
            ? new Recipients(identity.Recipient).EncryptReader(new StallsAfter([], 0))
            : new Identities(identity).DecryptReader(new StallsAfter(file, file.Length - StreamEncryption.TagSize));

        if (encrypting) // what is ready without the plaintext
            Assert.Equal(file.Length - StreamEncryption.TagSize, reader.Read(new byte[file.Length]));

        Assert.Equal(0, reader.Read([]));
        Assert.Equal(0, await reader.ReadAsync(Memory<byte>.Empty));
        Assert.Throws<IOException>(() => reader.Read(new byte[1]));
    }

    private sealed class StallsAfter(byte[] file, int available) : MemoryStream(file)
    {
        public override bool CanSeek => false;

        public override int Read(Span<byte> buffer) =>
            Position < available ? base.Read(buffer[..Math.Min(buffer.Length, available - (int)Position)]) : throw new IOException("nothing has come");

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) => new(Read(buffer.Span));
    }

    // Every reader, in the middle of a chunk: what it has at hand is no answer to a read that was cancelled
    // before it began, and the stream can be read on, since nothing was read.
    [Theory]
    [InlineData("a pipe")]
    [InlineData("a file")]
    [InlineData("encrypting")]
    [InlineData("encrypting, armored")]
    public async Task ARead_CancelledBeforeItBegins_IsCancelled_AndTheNextGoesOn(string kind)
    {
        using var identity = X25519Identity.Generate();
        await using var reader = Reader(kind, identity);
        var all = new MemoryStream();
        var buffer = new byte[500];

        // Before the first read, in the middle of what is ready, and with a buffer that needs more than that.
        foreach (var size in new[] { 1, 10, 80, 500 })
        {
            await Assert.ThrowsAnyAsync<OperationCanceledException>(async () => Assert.Fail($"{await reader.ReadAsync(buffer, new CancellationToken(true))} bytes"));
            all.Write(buffer, 0, await reader.ReadAsync(buffer.AsMemory(0, size)));
        }

        await reader.CopyToAsync(all);
        var plaintext = kind.StartsWith("encrypting") ? new Identities(identity).Decrypt(all.ToArray()) : all.ToArray();
        Assert.Equal(Enumerable.Range(0, 100).Select(i => (byte)i), plaintext);
    }

    // Cancelled while it runs, a read may have taken what it does not give back: the stream ends there,
    // and not in a file with a piece missing.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ARead_CancelledWhileItRuns_IsTheLast(bool armored)
    {
        using var identity = X25519Identity.Generate();
        using var cancelled = new CancellationTokenSource();
        await using var reader = new Recipients(identity.Recipient).EncryptReader(new Cancels(cancelled), new AgeEncryptOptions { Armor = armored });
        var buffer = new byte[100_000];

        var ex = await Record.ExceptionAsync(async () =>
        {
            // Armor needs more than one read of the ciphertext, so the read that is cancelled fails itself.
            while (await reader.ReadAsync(buffer.AsMemory(0, 1000), cancelled.Token) > 0)
                Assert.False(armored && cancelled.IsCancellationRequested);
        });

        Assert.IsAssignableFrom<OperationCanceledException>(ex);

        if (armored)
        {
            Assert.IsAssignableFrom<OperationCanceledException>(Record.Exception(() => reader.Read(buffer)));
            Assert.IsAssignableFrom<OperationCanceledException>(await Record.ExceptionAsync(async () => Assert.Fail($"{await reader.ReadAsync(buffer)} bytes")));
        }
    }

    // A plaintext whose reader is cancelled just as it arrives.
    private sealed class Cancels(CancellationTokenSource source) : MemoryStream(new byte[1000])
    {
        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            source.Cancel();
            return new(Read(buffer.Span));
        }
    }

    [Theory]
    [InlineData("a pipe")]
    [InlineData("a file")]
    [InlineData("encrypting")]
    [InlineData("encrypting, armored")]
    public async Task AReader_ChecksItsArguments_AndCannotBeReadOnceDisposed(string kind)
    {
        using var identity = X25519Identity.Generate();
        var reader = Reader(kind, identity);

        Assert.Throws<ArgumentNullException>(() => reader.Read(null!, 0, 0));
        await Assert.ThrowsAsync<ArgumentNullException>(() => reader.ReadAsync(null!, 0, 0));
        Assert.Throws<ArgumentOutOfRangeException>(() => reader.Read(new byte[1], 0, 2));
        Assert.Equal(1, reader.Read(new byte[2], 1, 1));
        Assert.Equal(1, await reader.ReadAsync(new byte[2], 1, 1));
        Assert.True(reader.CanRead);

        await reader.DisposeAsync();
        Assert.False(reader.CanRead);
    }

    private static Stream Reader(string kind, X25519Identity identity)
    {
        var plaintext = Enumerable.Range(0, 100).Select(i => (byte)i).ToArray();

        if (kind.StartsWith("encrypting"))
            return new Recipients(identity.Recipient).EncryptReader(new MemoryStream(plaintext), new AgeEncryptOptions { Armor = kind.EndsWith("armored") });

        var file = new MemoryStream(new Recipients(identity.Recipient).Encrypt(plaintext));
        return new Identities(identity).DecryptReader(kind == "a pipe" ? new NonSeekableStream(file) : file);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task DecryptReader_CopiedToNothing_IsAnArgumentError(bool pipe)
    {
        using var identity = X25519Identity.Generate();
        Stream source = new MemoryStream(new Recipients(identity.Recipient).Encrypt("nowhere to go"u8));
        using var reader = new Identities(identity).DecryptReader(pipe ? new NonSeekableStream(source) : source);

        Assert.Throws<ArgumentNullException>(() => reader.CopyTo(null!));
        await Assert.ThrowsAsync<ArgumentNullException>(() => reader.CopyToAsync(null!));
    }

    [Fact]
    public void LargeFile_MultiChunk()
    {
        using var identity = X25519Identity.Generate();
        var plaintext = new byte[100_000];
        new Random(42).NextBytes(plaintext);

        using var input = new MemoryStream(plaintext);
        using var encryptedStream = new Recipients(identity.Recipient).EncryptReader(input);

        using var ciphertext = new MemoryStream();
        encryptedStream.CopyTo(ciphertext);

        ciphertext.Position = 0;
        using var decryptedStream = new Identities(identity).DecryptReader(ciphertext);
        using var output = new MemoryStream();
        decryptedStream.CopyTo(output);

        Assert.Equal(plaintext, output.ToArray());
    }

    [Fact]
    public void EmptyPlaintext()
    {
        using var identity = X25519Identity.Generate();
        var plaintext = Array.Empty<byte>();

        using var input = new MemoryStream(plaintext);
        using var encryptedStream = new Recipients(identity.Recipient).EncryptReader(input);

        using var ciphertext = new MemoryStream();
        encryptedStream.CopyTo(ciphertext);

        ciphertext.Position = 0;
        using var decryptedStream = new Identities(identity).DecryptReader(ciphertext);
        using var output = new MemoryStream();
        decryptedStream.CopyTo(output);

        Assert.Equal(plaintext, output.ToArray());
    }

    [Fact]
    public void Armored_EncryptReader()
    {
        using var identity = X25519Identity.Generate();
        var plaintext = "armored pull test"u8.ToArray();

        using var input = new MemoryStream(plaintext);
        using var encryptedStream = new Recipients(identity.Recipient).EncryptReader(input, new AgeEncryptOptions { Armor = true });

        using var ciphertext = new MemoryStream();
        encryptedStream.CopyTo(ciphertext);

        ciphertext.Position = 0;
        using var output = new MemoryStream();
        new Identities(identity).Decrypt(ciphertext, output);

        Assert.Equal(plaintext, output.ToArray());
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void EncryptReader_CanSeekIsFalse(bool armored)
    {
        using var identity = X25519Identity.Generate();
        using var input = new MemoryStream("test"u8.ToArray());
        using var stream = new Recipients(identity.Recipient).EncryptReader(input, new AgeEncryptOptions { Armor = armored });

        Assert.True(stream.CanRead);
        Assert.False(stream.CanSeek);
        Assert.False(stream.CanWrite);
    }

    [Fact]
    public void DecryptReader_OnAPipe_CannotSeek()
    {
        using var identity = X25519Identity.Generate();

        using var input = new MemoryStream("test"u8.ToArray());
        using var ciphertext = new MemoryStream();
        new Recipients(identity.Recipient).Encrypt(input, ciphertext);

        ciphertext.Position = 0;
        using var stream = new Identities(identity).DecryptReader(new NonSeekableStream(ciphertext));

        Assert.True(stream.CanRead);
        Assert.False(stream.CanSeek);
        Assert.False(stream.CanWrite);
    }

    [Fact]
    public void DecryptReader_OnASeekableBinaryFile_CanSeek()
    {
        using var identity = X25519Identity.Generate();

        using var ciphertext = new MemoryStream();
        new Recipients(identity.Recipient).Encrypt(new MemoryStream("test"u8.ToArray()), ciphertext);

        ciphertext.Position = 0;
        using var stream = new Identities(identity).DecryptReader(ciphertext);

        Assert.True(stream.CanRead);
        Assert.True(stream.CanSeek);
        Assert.False(stream.CanWrite);
        Assert.Equal(4, stream.Length);
    }

    [Fact]
    public void ExactChunkSize()
    {
        using var identity = X25519Identity.Generate();
        var plaintext = new byte[64 * 1024]; // Exactly one chunk
        new Random(42).NextBytes(plaintext);

        using var input = new MemoryStream(plaintext);
        using var encryptedStream = new Recipients(identity.Recipient).EncryptReader(input);

        using var ciphertext = new MemoryStream();
        encryptedStream.CopyTo(ciphertext);

        ciphertext.Position = 0;
        using var decryptedStream = new Identities(identity).DecryptReader(ciphertext);
        using var output = new MemoryStream();
        decryptedStream.CopyTo(output);

        Assert.Equal(plaintext, output.ToArray());
    }

    [Fact]
    public void Armored_EncryptReader_LargePlaintext_RoundTrip()
    {
        // > 1 MiB forces EncryptStream to produce multiple chunks, and
        // ArmorStream to cycle Begin → Body (many times) → End.
        using var identity = X25519Identity.Generate();
        var plaintext = new byte[1_500_000];
        new Random(42).NextBytes(plaintext);

        using var input = new MemoryStream(plaintext);
        using var encryptedStream = new Recipients(identity.Recipient).EncryptReader(input, new AgeEncryptOptions { Armor = true });

        using var ciphertext = new MemoryStream();
        encryptedStream.CopyTo(ciphertext);

        ciphertext.Position = 0;
        using var output = new MemoryStream();
        new Identities(identity).Decrypt(ciphertext, output);

        Assert.Equal(plaintext, output.ToArray());
    }

    [Fact]
    public void Armored_EncryptReader_ByteByByteReads_RoundTrip()
    {
        // Stresses ArmorStream's scratch-drain loop: each Read call
        // takes exactly one byte, crossing Begin/Body/End boundaries
        // mid-scratch.
        using var identity = X25519Identity.Generate();
        var plaintext = new byte[500];
        new Random(42).NextBytes(plaintext);

        using var input = new MemoryStream(plaintext);
        using var encryptedStream = new Recipients(identity.Recipient).EncryptReader(input, new AgeEncryptOptions { Armor = true });

        using var ciphertext = new MemoryStream();
        var oneByte = new byte[1];
        while (encryptedStream.Read(oneByte, 0, 1) == 1)
            ciphertext.WriteByte(oneByte[0]);

        ciphertext.Position = 0;
        using var output = new MemoryStream();
        new Identities(identity).Decrypt(ciphertext, output);

        Assert.Equal(plaintext, output.ToArray());
    }

    [Fact]
    public void Armored_EncryptReader_MatchesPushArmor_ByteForByte()
    {
        // ArmorStream (pull) and AsciiArmor.Armor (push) must produce
        // identical wire output for the same ciphertext. Use a fixed
        // file key / payload nonce via deterministic inputs isn't
        // practical, so we compare two outputs from the same plaintext
        // through each path — they differ only in the recipient stanza
        // (random ephemeral key) and payload nonce (random). So we
        // compare *lengths* and re-encrypt round-trip shape. The
        // stronger invariant — that both decrypt back to the same
        // plaintext — is implied by the other two tests passing.
        //
        // Here we instead check a tighter invariant: feed a fixed byte
        // stream directly to both ArmorStream and AsciiArmor.Armor and
        // require byte-identical output.
        var fixedCiphertext = Encrypted(200_000);

        using var pullArmor = new ArmorStream(EncryptStreamOf(200_000));
        using var pullOut = new MemoryStream();
        pullArmor.CopyTo(pullOut);

        using var pushSource = new MemoryStream(fixedCiphertext);
        using var pushOut = new MemoryStream();
        AgeSharp.Armor.Encode(pushSource, pushOut);

        Assert.Equal(pushOut.ToArray(), pullOut.ToArray());
    }

    // As many bytes as asked for, the same ones each time: a "header", and the last chunk of no plaintext.
    internal static EncryptStream EncryptStreamOf(int size)
    {
        var header = new byte[size - StreamEncryption.TagSize];
        new Random(7).NextBytes(header);
        using var fileKey = FileKey.From(new byte[FileKey.Size]);
        return new EncryptStream(header, [], PayloadKey.Derive(fileKey, new byte[16]), new MemoryStream());
    }

    internal static byte[] Encrypted(int size)
    {
        using var stream = EncryptStreamOf(size);
        var bytes = new MemoryStream();
        stream.CopyTo(bytes);
        Assert.Equal(size, bytes.Length);
        return bytes.ToArray();
    }
}
