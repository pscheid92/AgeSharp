using AgeSharp;
using AgeSharp.Streaming;
using Xunit;

namespace Age.Tests.Streaming;

/// <summary>
/// Once a read of an encrypt or decrypt stream read front to back has thrown, every later one
/// throws the same exception. A stream that carried on would resume from a state the failure had already
/// half-consumed: the encrypt side drops its look-ahead byte and emits authentic ciphertext of
/// the wrong plaintext, and the decrypt side skips whatever failed to authenticate.
/// </summary>
public class FailStopStreamTests
{
    private const int PayloadNonceSize = 16;

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task EncryptReader_AfterSourceFails_KeepsFailing(bool armor)
    {
        using var identity = X25519Identity.Generate();
        // Fails partway, at the third plaintext chunk.
        using var source = new FailsOnceStream(new MemoryStream(Plaintext(200_000)), failAt: 2 * StreamEncryption.ChunkSize);
        using var encrypted = new Recipients(identity.Recipient).EncryptReader(source, new AgeEncryptOptions { Armor = armor });

        var first = Assert.Throws<IOException>(() => DrainOneByteAtATime(encrypted));

        await AssertKeepsFailing(encrypted, first);
    }

    [Fact]
    public async Task DecryptReader_AfterChunkFailsAuthentication_KeepsFailing()
    {
        using var identity = X25519Identity.Generate();
        var plaintext = Plaintext(3 * StreamEncryption.ChunkSize + 10);
        var ciphertext = Encrypt(plaintext, identity.Recipient);

        // Garbage one byte longer than a chunk after chunk 0: the failed read consumes it all,
        // so a stream that carried on would land exactly on the genuine chunk 1.
        var payloadStart = (int)AgeHeader.Read(new MemoryStream(ciphertext)).PayloadOffset!.Value + PayloadNonceSize;
        var chunk1Start = payloadStart + StreamEncryption.EncryptedChunkSize;
        byte[] tampered =
        [
            .. ciphertext.AsSpan(0, chunk1Start),
            .. new byte[StreamEncryption.EncryptedChunkSize + 1],
            .. ciphertext.AsSpan(chunk1Start),
        ];

        using var decrypted = new Identities(identity).DecryptReader(new NonSeekableStream(new MemoryStream(tampered)));

        var first = Assert.Throws<AgeAuthenticationException>(() => Drain(decrypted));

        await AssertKeepsFailing(decrypted, first);
    }

    [Fact]
    public async Task DecryptReader_AfterSourceFails_KeepsFailing()
    {
        using var identity = X25519Identity.Generate();
        var ciphertext = Encrypt(Plaintext(200_000), identity.Recipient);

        // Fails the first read that reaches into the second payload chunk, however the reads
        // before it were split.
        var payloadStart = AgeHeader.Read(new MemoryStream(ciphertext)).PayloadOffset!.Value + PayloadNonceSize;
        using var source = new FailsOnceStream(new MemoryStream(ciphertext), failAt: payloadStart + StreamEncryption.EncryptedChunkSize);
        using var decrypted = new Identities(identity).DecryptReader(source);

        var first = Assert.Throws<IOException>(() => Drain(decrypted));

        await AssertKeepsFailing(decrypted, first);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task DecryptReader_AfterCopyFails_KeepsFailing(bool async)
    {
        using var identity = X25519Identity.Generate();
        var ciphertext = Encrypt(Plaintext(3 * StreamEncryption.ChunkSize + 10), identity.Recipient);

        // Corrupt chunk 1, so the copy delivers chunk 0 and fails partway through.
        var payloadStart = (int)AgeHeader.Read(new MemoryStream(ciphertext)).PayloadOffset!.Value + PayloadNonceSize;
        ciphertext[payloadStart + StreamEncryption.EncryptedChunkSize] ^= 0x01;

        using var decrypted = new Identities(identity).DecryptReader(new NonSeekableStream(new MemoryStream(ciphertext)));

        var first = async
            ? await Assert.ThrowsAsync<AgeAuthenticationException>(() => decrypted.CopyToAsync(Stream.Null))
            : Assert.Throws<AgeAuthenticationException>(() => decrypted.CopyTo(Stream.Null));

        await AssertKeepsFailing(decrypted, first);
    }

    [Fact]
    public async Task DecryptReader_AfterCopyIsCancelled_KeepsFailing()
    {
        using var identity = X25519Identity.Generate();
        var ciphertext = Encrypt(Plaintext(200_000), identity.Recipient);

        using var decrypted = new Identities(identity).DecryptReader(new NonSeekableStream(new MemoryStream(ciphertext)));

        // A cancelled read may already have consumed ciphertext, so the stream cannot tell where
        // the next chunk starts: cancellation is a failure like any other.
        var first = await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => decrypted.CopyToAsync(Stream.Null, new CancellationToken(canceled: true)));

        await AssertKeepsFailing(decrypted, first);
    }

    // Whichever way it is read from then on.
    private static async Task AssertKeepsFailing(Stream stream, Exception first)
    {
        Func<Task>[] reads =
        [
            () => { stream.ReadExactly(new byte[1]); return Task.CompletedTask; },
            () => stream.ReadExactlyAsync(new byte[1]).AsTask(),
            () => { stream.CopyTo(Stream.Null); return Task.CompletedTask; },
            () => stream.CopyToAsync(Stream.Null),
        ];

        foreach (var read in reads)
            Assert.Same(first, await Record.ExceptionAsync(read));
    }

    private static byte[] Plaintext(int length)
    {
        var bytes = new byte[length];
        for (var i = 0; i < bytes.Length; i++)
            bytes[i] = (byte)(i * 7 + 3);
        return bytes;
    }

    private static byte[] Encrypt(byte[] plaintext, IRecipient recipient)
    {
        using var output = new MemoryStream();
        new Recipients(recipient).Encrypt(new MemoryStream(plaintext), output);
        return output.ToArray();
    }

    // One byte per Read, so a failure never discards output the caller already received — only
    // the stream's own state can go wrong.
    private static void DrainOneByteAtATime(Stream stream)
    {
        var buffer = new byte[1];
        while (stream.Read(buffer) > 0) { }
    }

    private static void Drain(Stream stream)
    {
        var buffer = new byte[4096];
        while (stream.Read(buffer) > 0) { }
    }

    /// <summary>A source that fails, once, the first read that would deliver the byte at <paramref name="failAt"/>.</summary>
    private sealed class FailsOnceStream(Stream inner, long failAt) : Stream
    {
        private long _position;
        private bool _failed;

        public override int Read(byte[] buffer, int offset, int count) => Read(buffer.AsSpan(offset, count));

        public override int Read(Span<byte> buffer)
        {
            if (!_failed && _position + buffer.Length > failAt)
            {
                var upTo = (int)(failAt - _position);

                if (upTo == 0)
                {
                    _failed = true;
                    throw new IOException("transient source failure");
                }

                buffer = buffer[..upTo];
            }

            var read = inner.Read(buffer);
            _position += read;
            return read;
        }

        public override int ReadByte()
        {
            Span<byte> one = stackalloc byte[1];
            return Read(one) == 0 ? -1 : one[0];
        }

        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();

        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override void Flush() { }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        protected override void Dispose(bool disposing)
        {
            if (disposing)
                inner.Dispose();

            base.Dispose(disposing);
        }
    }
}
