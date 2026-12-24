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
        var fixedCiphertext = new byte[200_000];
        new Random(7).NextBytes(fixedCiphertext);

        using var pullSource = new MemoryStream(fixedCiphertext);
        using var pullArmor = new ArmorStream(pullSource);
        using var pullOut = new MemoryStream();
        pullArmor.CopyTo(pullOut);

        using var pushSource = new MemoryStream(fixedCiphertext);
        using var pushOut = new MemoryStream();
        AgeSharp.Armor.Encode(pushSource, pushOut);

        Assert.Equal(pushOut.ToArray(), pullOut.ToArray());
    }
}
