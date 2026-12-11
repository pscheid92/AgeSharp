using AgeSharp;
using Xunit;

namespace Age.Tests.Streaming;

public class RandomAccessTests
{
    [Fact]
    public void Sequential_ReadAt_MatchesFullDecrypt()
    {
        using var identity = X25519Identity.Generate();
        var plaintext = new byte[100_000];
        new Random(42).NextBytes(plaintext);

        using var ciphertext = Encrypt(plaintext, identity.Recipient);

        // Full decrypt for comparison
        ciphertext.Position = 0;
        using var fullDecOutput = new MemoryStream();
        new Identities(identity).Decrypt(ciphertext, fullDecOutput);
        var expected = fullDecOutput.ToArray();

        // Sequential reads at increasing positions
        ciphertext.Position = 0;
        using var ra = new Identities(identity).DecryptReader(ciphertext);

        var actual = new byte[plaintext.Length];
        int totalRead = 0;
        while (totalRead < actual.Length)
        {
            int read = ra.ReadAt(totalRead, actual.AsSpan(totalRead));
            Assert.True(read > 0);
            totalRead += read;
        }

        Assert.Equal(expected, actual);
    }

    [Fact]
    public void MidChunk_Offset()
    {
        using var identity = X25519Identity.Generate();
        var plaintext = new byte[100_000];
        new Random(42).NextBytes(plaintext);

        using var ciphertext = Encrypt(plaintext, identity.Recipient);
        using var ra = new Identities(identity).DecryptReader(ciphertext);

        // Read from middle of first chunk
        int offset = 32768;
        var buf = new byte[100];
        int read = ra.ReadAt(offset, buf);
        Assert.Equal(100, read);
        Assert.Equal(plaintext.AsSpan(offset, 100).ToArray(), buf);
    }

    [Fact]
    public void CrossChunk_Boundary()
    {
        using var identity = X25519Identity.Generate();
        var plaintext = new byte[100_000];
        new Random(42).NextBytes(plaintext);

        using var ciphertext = Encrypt(plaintext, identity.Recipient);
        using var ra = new Identities(identity).DecryptReader(ciphertext);

        // Read across chunk boundary (64 KiB = 65536)
        int offset = 65530;
        var buf = new byte[100];
        int read = ra.ReadAt(offset, buf);
        Assert.Equal(100, read);
        Assert.Equal(plaintext.AsSpan(offset, 100).ToArray(), buf);
    }

    [Fact]
    public void FirstByte()
    {
        using var identity = X25519Identity.Generate();
        var plaintext = "Hello, random access!"u8.ToArray();

        using var ciphertext = Encrypt(plaintext, identity.Recipient);
        using var ra = new Identities(identity).DecryptReader(ciphertext);

        var buf = new byte[1];
        int read = ra.ReadAt(0, buf);
        Assert.Equal(1, read);
        Assert.Equal((byte)'H', buf[0]);
    }

    [Fact]
    public void LastByte()
    {
        using var identity = X25519Identity.Generate();
        var plaintext = "Hello, random access!"u8.ToArray();

        using var ciphertext = Encrypt(plaintext, identity.Recipient);
        using var ra = new Identities(identity).DecryptReader(ciphertext);

        var buf = new byte[1];
        int read = ra.ReadAt(plaintext.Length - 1, buf);
        Assert.Equal(1, read);
        Assert.Equal((byte)'!', buf[0]);
    }

    [Fact]
    public void ReadPastEnd_ReturnsZero()
    {
        using var identity = X25519Identity.Generate();
        var plaintext = "short"u8.ToArray();

        using var ciphertext = Encrypt(plaintext, identity.Recipient);
        using var ra = new Identities(identity).DecryptReader(ciphertext);

        var buf = new byte[10];
        int read = ra.ReadAt(plaintext.Length, buf);
        Assert.Equal(0, read);
    }

    [Fact]
    public void ChunkEdge_Reads()
    {
        using var identity = X25519Identity.Generate();
        // 2 full chunks + partial
        var plaintext = new byte[65536 * 2 + 1000];
        new Random(42).NextBytes(plaintext);

        using var ciphertext = Encrypt(plaintext, identity.Recipient);
        using var ra = new Identities(identity).DecryptReader(ciphertext);

        // Read last byte of chunk 0
        var buf1 = new byte[1];
        ra.ReadAt(65535, buf1);
        Assert.Equal(plaintext[65535], buf1[0]);

        // Read first byte of chunk 1
        var buf2 = new byte[1];
        ra.ReadAt(65536, buf2);
        Assert.Equal(plaintext[65536], buf2[0]);
    }

    [Fact]
    public void GetStream_SeekAndRead()
    {
        using var identity = X25519Identity.Generate();
        var plaintext = new byte[100_000];
        new Random(42).NextBytes(plaintext);

        using var ciphertext = Encrypt(plaintext, identity.Recipient);
        using var ra = new Identities(identity).DecryptReader(ciphertext);

        using var stream = ra.From();
        Assert.True(stream.CanSeek);
        Assert.True(stream.CanRead);

        // Seek to offset 50000
        stream.Seek(50000, SeekOrigin.Begin);
        var buf = new byte[100];
        int read = stream.Read(buf);
        Assert.Equal(100, read);
        Assert.Equal(plaintext.AsSpan(50000, 100).ToArray(), buf);

        // Verify Position advanced
        Assert.Equal(50100, stream.Position);
    }

    [Fact]
    public void GetStream_ReadAll()
    {
        using var identity = X25519Identity.Generate();
        var plaintext = new byte[100_000];
        new Random(42).NextBytes(plaintext);

        using var ciphertext = Encrypt(plaintext, identity.Recipient);
        using var ra = new Identities(identity).DecryptReader(ciphertext);

        using var stream = ra.From();
        using var output = new MemoryStream();
        stream.CopyTo(output);
        Assert.Equal(plaintext, output.ToArray());
    }

    [Fact]
    public void EmptyPlaintext()
    {
        using var identity = X25519Identity.Generate();
        var plaintext = Array.Empty<byte>();

        using var ciphertext = Encrypt(plaintext, identity.Recipient);
        using var ra = new Identities(identity).DecryptReader(ciphertext);

        Assert.Equal(0, ra.Length);

        var buf = new byte[10];
        int read = ra.ReadAt(0, buf);
        Assert.Equal(0, read);
    }

    [Fact]
    public void SingleChunk_ExactSize()
    {
        using var identity = X25519Identity.Generate();
        var plaintext = new byte[64 * 1024]; // Exactly one chunk
        new Random(42).NextBytes(plaintext);

        using var ciphertext = Encrypt(plaintext, identity.Recipient);
        using var ra = new Identities(identity).DecryptReader(ciphertext);

        Assert.Equal(plaintext.Length, ra.Length);

        // Read last byte
        var buf = new byte[1];
        int read = ra.ReadAt(plaintext.Length - 1, buf);
        Assert.Equal(1, read);
        Assert.Equal(plaintext[^1], buf[0]);
    }

    [Fact]
    public void PlaintextLength_Correct()
    {
        using var identity = X25519Identity.Generate();

        foreach (var size in new[] { 0, 1, 100, 65535, 65536, 65537, 100_000, 131072 })
        {
            var plaintext = new byte[size];
            if (size > 0) new Random(42).NextBytes(plaintext);

            using var ciphertext = Encrypt(plaintext, identity.Recipient);
            using var ra = new Identities(identity).DecryptReader(ciphertext);

            Assert.Equal(size, ra.Length);
        }
    }

    [Fact]
    public void MultiChunk_Span()
    {
        using var identity = X25519Identity.Generate();
        var plaintext = new byte[200_000];
        new Random(42).NextBytes(plaintext);

        using var ciphertext = Encrypt(plaintext, identity.Recipient);
        using var ra = new Identities(identity).DecryptReader(ciphertext);

        // Read a span that crosses 2 chunk boundaries
        int offset = 65000;
        int length = 70000; // Crosses from chunk 0 into chunk 1, into chunk 2
        var buf = new byte[length];
        int totalRead = 0;
        while (totalRead < length)
        {
            int read = ra.ReadAt(offset + totalRead, buf.AsSpan(totalRead));
            Assert.True(read > 0);
            totalRead += read;
        }
        Assert.Equal(plaintext.AsSpan(offset, length).ToArray(), buf);
    }

    // Armor is read front to back, in bounded memory, even from a stream that could seek:
    // seeking it would mean decoding the whole file into memory first.
    [Fact]
    public void Armored_IsReadInOrder()
    {
        using var identity = X25519Identity.Generate();
        var plaintext = "armored data is read in order"u8.ToArray();

        var ciphertext = new MemoryStream();
        new Recipients(identity.Recipient).Encrypt(new MemoryStream(plaintext), ciphertext, new AgeEncryptOptions { Armor = true });
        ciphertext.Position = 0;

        using var reader = new Identities(identity).DecryptReader(ciphertext);
        var output = new MemoryStream();
        reader.CopyTo(output);

        Assert.False(reader.CanSeek);
        Assert.Equal(plaintext, output.ToArray());
    }

    // The file is read from where the stream is, not rewound: it may follow other data.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void TheFileIsReadFromTheStreamsPosition(bool armor)
    {
        using var identity = X25519Identity.Generate();
        var plaintext = "random access from wherever the stream is"u8.ToArray();

        var ciphertext = new MemoryStream();
        ciphertext.Write("some other data first"u8);
        var start = ciphertext.Position;
        new Recipients(identity.Recipient).Encrypt(new MemoryStream(plaintext), ciphertext, new AgeEncryptOptions { Armor = armor });
        ciphertext.Position = start;

        using var reader = new Identities(identity).DecryptReader(ciphertext);
        var output = new MemoryStream();
        reader.CopyTo(output);

        Assert.Equal(!armor, reader.CanSeek);
        Assert.Equal(plaintext, output.ToArray());
    }

    [Fact]
    public void NonSeekableStream_IsReadInOrder()
    {
        using var identity = X25519Identity.Generate();
        var plaintext = "test"u8.ToArray();

        using var ciphertext = Encrypt(plaintext, identity.Recipient);
        using var reader = new Identities(identity).DecryptReader(new NonSeekableStream(ciphertext));
        var output = new MemoryStream();
        reader.CopyTo(output);

        Assert.False(reader.CanSeek);
        Assert.Equal(plaintext, output.ToArray());
    }

    [Fact]
    public void Seek_SeekOriginCurrent()
    {
        using var identity = X25519Identity.Generate();
        var plaintext = new byte[100_000];
        new Random(42).NextBytes(plaintext);

        using var ciphertext = Encrypt(plaintext, identity.Recipient);
        using var ra = new Identities(identity).DecryptReader(ciphertext);
        using var stream = ra.From();

        // Seek to 10000 from begin, then +5000 from current
        stream.Seek(10000, SeekOrigin.Begin);
        stream.Seek(5000, SeekOrigin.Current);
        Assert.Equal(15000, stream.Position);

        var buf = new byte[100];
        var read = stream.Read(buf);
        Assert.Equal(100, read);
        Assert.Equal(plaintext.AsSpan(15000, 100).ToArray(), buf);
    }

    [Fact]
    public void Seek_SeekOriginEnd()
    {
        using var identity = X25519Identity.Generate();
        var plaintext = new byte[100_000];
        new Random(42).NextBytes(plaintext);

        using var ciphertext = Encrypt(plaintext, identity.Recipient);
        using var ra = new Identities(identity).DecryptReader(ciphertext);
        using var stream = ra.From();

        stream.Seek(-10, SeekOrigin.End);
        Assert.Equal(plaintext.Length - 10, stream.Position);

        var buf = new byte[10];
        var read = stream.Read(buf);
        Assert.Equal(10, read);
        Assert.Equal(plaintext.AsSpan(plaintext.Length - 10, 10).ToArray(), buf);
    }

    [Fact]
    public void NegativeOffset_ReadAt_ReturnsZero()
    {
        using var identity = X25519Identity.Generate();
        var plaintext = "test"u8.ToArray();

        using var ciphertext = Encrypt(plaintext, identity.Recipient);
        using var ra = new Identities(identity).DecryptReader(ciphertext);

        var buf = new byte[10];
        var read = ra.ReadAt(-1, buf);
        Assert.Equal(0, read);
    }

    [Fact]
    public void Stream_SeekPastEnd_ReadReturnsZero()
    {
        using var identity = X25519Identity.Generate();
        var plaintext = "short"u8.ToArray();

        using var ciphertext = Encrypt(plaintext, identity.Recipient);
        using var ra = new Identities(identity).DecryptReader(ciphertext);
        using var stream = ra.From();

        stream.Seek(1000, SeekOrigin.Begin);
        Assert.Equal(1000, stream.Position);

        var buf = new byte[10];
        var read = stream.Read(buf);
        Assert.Equal(0, read);
        Assert.Equal(1000, stream.Position);
    }

    private static MemoryStream Encrypt(byte[] plaintext, IRecipient recipient)
    {
        using var input = new MemoryStream(plaintext);
        var output = new MemoryStream();
        new Recipients(recipient).Encrypt(input, output);
        output.Position = 0;
        return output;
    }

    private sealed class NonSeekableStream(Stream inner) : Stream
    {
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override int Read(byte[] buffer, int offset, int count) => inner.Read(buffer, offset, count);
        public override void Flush() { }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        protected override void Dispose(bool disposing) { if (disposing) inner.Dispose(); base.Dispose(disposing); }
    }
}
