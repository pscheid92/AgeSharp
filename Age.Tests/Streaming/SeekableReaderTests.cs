using AgeSharp;
using AgeSharp.Streaming;
using Xunit;

namespace Age.Tests.Streaming;

/// <summary>
/// What <c>DecryptReader</c> returns for a binary file on a seekable stream: plaintext readable
/// from any position, with a length the final chunk authenticates, read synchronously or not.
/// </summary>
public class SeekableReaderTests
{
    private const int Chunk = StreamEncryption.ChunkSize;
    private static readonly byte[] Plaintext = Enumerable.Range(0, 3 * Chunk + 100).Select(i => (byte)(i * 31 + 7)).ToArray();

    [Fact]
    public void ReadsFromAnyPosition()
    {
        using var alice = X25519Identity.Generate();
        using var reader = Open(alice, Plaintext);

        foreach (var at in new long[] { 3 * Chunk + 50, 0, Chunk - 3, 2 * Chunk, Chunk - 3 })
        {
            reader.Position = at;
            var buffer = new byte[100];
            var read = reader.ReadAtLeast(buffer, buffer.Length, throwOnEndOfStream: false);

            Assert.Equal(Plaintext.AsSpan((int)at, read).ToArray(), buffer[..read]);
            Assert.Equal(at + read, reader.Position);
        }
    }

    // A stream that has shrunk to less than its header while it was opened has no payload, by however much.
    [Theory]
    [InlineData(1)]
    [InlineData(3L << 30)]
    public async Task APayloadOfLessThanNothing_IsEmpty(long missing)
    {
        var start = 4L << 30;

        Assert.StartsWith("payload is empty", Assert.Throws<AgeAuthenticationException>(() =>
            SeekableDecryptStream.Open(SomeKey(), new Sized(start, () => start - missing))).Message, StringComparison.Ordinal);
        await Assert.ThrowsAsync<AgeAuthenticationException>(async () =>
            await SeekableDecryptStream.OpenAsync(SomeKey(), new Sized(start, () => start - missing), default));
    }

    [Fact]
    public async Task AStreamThatCannotSayItsLength_FailsAndTheKeyIsReleased()
    {
        var failure = new IOException("no length");
        var stream = new Sized(0, () => throw failure);

        // The portable cipher does not say that it was disposed; the platform's does.
        var disposed = SomeKey();
        disposed.Dispose();
        var usingADisposedKey = WhatUsing(disposed);

        foreach (var open in new Func<PayloadKey, Task>[]
                 {
                     key => Task.FromResult(SeekableDecryptStream.Open(key, stream)),
                     key => SeekableDecryptStream.OpenAsync(key, stream, default).AsTask(),
                 })
        {
            var key = SomeKey();

            Assert.Same(failure, await Assert.ThrowsAsync<IOException>(() => open(key)));
            Assert.Equal(usingADisposedKey, WhatUsing(key));
        }
    }

    private static Type? WhatUsing(PayloadKey key) =>
        Record.Exception(() => StreamEncryption.EncryptChunk(key.Cipher, 0, true, [], new byte[StreamEncryption.TagSize]))?.GetType();

    private static PayloadKey SomeKey() => PayloadKey.Derive(FileKey.From(new byte[FileKey.Size]), new byte[16]);

    private sealed class Sized(long position, Func<long> length) : MemoryStream
    {
        public override long Position { get; set; } = position;
        public override long Length => length();
    }

    // A copy forgets the chunk it ended on, so whatever is read next is decrypted again.
    [Fact]
    public void AfterACopy_EveryChunkCanBeReadAgain()
    {
        using var alice = X25519Identity.Generate();
        using var reader = Open(alice, Plaintext);

        for (var at = 50; at < Plaintext.Length; at += Chunk)
        {
            reader.Position = 0;
            reader.CopyTo(Stream.Null);

            reader.Position = at;
            var buffer = new byte[50];
            reader.ReadExactly(buffer);
            Assert.Equal(Plaintext.AsSpan(at, buffer.Length).ToArray(), buffer);
        }
    }

    [Fact]
    public void SeekingFromEachOrigin()
    {
        using var alice = X25519Identity.Generate();
        using var reader = Open(alice, Plaintext);

        Assert.Equal(10, reader.Seek(10, SeekOrigin.Begin));
        Assert.Equal(15, reader.Seek(5, SeekOrigin.Current));
        Assert.Equal(Plaintext.Length - 1, reader.Seek(-1, SeekOrigin.End));
        Assert.Equal(Plaintext[^1], reader.ReadByte());
        Assert.Equal(-1, reader.ReadByte());

        Assert.Throws<ArgumentOutOfRangeException>(() => reader.Seek(-1, SeekOrigin.Begin));
        Assert.Throws<ArgumentOutOfRangeException>(() => reader.Seek(0, (SeekOrigin)7));
        Assert.Throws<ArgumentOutOfRangeException>(() => reader.Position = -1);
    }

    [Fact]
    public void PastTheEnd_ReadsNothing()
    {
        using var alice = X25519Identity.Generate();
        using var reader = Open(alice, Plaintext);

        reader.Position = Plaintext.Length + 10;

        Assert.Equal(0, reader.Read(new byte[10]));
        reader.CopyTo(Stream.Null);
        Assert.Equal(Plaintext.Length + 10, reader.Position);
    }

    [Fact]
    public async Task ReadsAsynchronously_WithoutAnySynchronousRead()
    {
        using var alice = X25519Identity.Generate();
        var file = new Recipients(alice.Recipient).Encrypt(Plaintext);

        await using var reader = await new Identities(alice).DecryptReaderAsync(new SeekableAsyncOnlyStream(file));
        Assert.Equal(Plaintext.Length, reader.Length);

        reader.Position = Chunk + 5;
        var buffer = new byte[Chunk];
        Assert.Equal(buffer.Length, await reader.ReadAtLeastAsync(buffer, buffer.Length));
        Assert.Equal(Plaintext.AsSpan(Chunk + 5, Chunk).ToArray(), buffer);

        reader.Position = 0;
        var output = new MemoryStream();
        await reader.CopyToAsync(new AsyncOnlyStream(output));
        Assert.Equal(Plaintext, output.ToArray());

        reader.Position = 3;
        Assert.Equal(4, await reader.ReadAsync(buffer, 0, 4, CancellationToken.None));
        Assert.Equal(Plaintext[3..7], buffer[..4]);
    }

    [Fact]
    public void TheFinalChunk_IsAuthenticatedWhenOpening()
    {
        using var alice = X25519Identity.Generate();
        var file = new Recipients(alice.Recipient).Encrypt(Plaintext);
        file[^1] ^= 1;

        Assert.Throws<AgeAuthenticationException>(() => new Identities(alice).DecryptReader(new MemoryStream(file)));
    }

    [Fact]
    public async Task TheFinalChunk_IsAuthenticatedWhenOpening_Asynchronously()
    {
        using var alice = X25519Identity.Generate();
        var file = new Recipients(alice.Recipient).Encrypt(Plaintext);
        file[^1] ^= 1;

        await Assert.ThrowsAsync<AgeAuthenticationException>(async () => await new Identities(alice).DecryptReaderAsync(new MemoryStream(file)));
    }

    [Fact]
    public void AnEmptyPayload_IsRefusedWhenOpening()
    {
        using var alice = X25519Identity.Generate();
        var file = new Recipients(alice.Recipient).Encrypt(Plaintext);

        var ex = Assert.Throws<AgeAuthenticationException>(() => new Identities(alice).DecryptReader(new MemoryStream(file[..ChunkStart(file, 0)])));
        Assert.Contains("payload is empty", ex.Message, StringComparison.Ordinal);
    }

    // Boundaries follow from the position, so a failed read is not final: it leaves the position
    // where it was, and a retry reads the same chunk again. Nothing of the failed read is lost.
    [Fact]
    public void AFailedRead_LeavesThePositionWhereItWas()
    {
        using var alice = X25519Identity.Generate();
        var file = new Recipients(alice.Recipient).Encrypt(Plaintext);
        file[ChunkStart(file, 1) + 3] ^= 1;

        using var reader = new Identities(alice).DecryptReader(new MemoryStream(file));
        reader.Position = Chunk - 10;

        Assert.Throws<AgeAuthenticationException>(() => reader.Read(new byte[100]));
        Assert.Equal(Chunk - 10, reader.Position);
        Assert.Throws<AgeAuthenticationException>(() => reader.Read(new byte[100]));

        reader.Position = 2 * Chunk;
        Assert.Equal(100, reader.Read(new byte[100]));
    }

    [Fact]
    public async Task AFailedAsyncRead_LeavesThePositionWhereItWas()
    {
        using var alice = X25519Identity.Generate();
        var file = new Recipients(alice.Recipient).Encrypt(Plaintext);
        file[ChunkStart(file, 1) + 3] ^= 1;

        using var reader = new Identities(alice).DecryptReader(new MemoryStream(file));
        reader.Position = Chunk - 10;

        // The ten bytes of the chunk before were read by then.
        await Assert.ThrowsAsync<AgeAuthenticationException>(async () => await reader.ReadAtLeastAsync(new byte[100], 100));
        Assert.Equal(Chunk - 10, reader.Position);
        await Assert.ThrowsAsync<AgeAuthenticationException>(async () => await reader.ReadAtLeastAsync(new byte[100], 100));

        reader.Position = 2 * Chunk;
        Assert.Equal(100, await reader.ReadAtLeastAsync(new byte[100], 100));
    }

    [Fact]
    public void AFileThatShrankUnderneath_IsAPayloadError()
    {
        using var alice = X25519Identity.Generate();
        var file = new Recipients(alice.Recipient).Encrypt(Plaintext);
        var stream = new MemoryStream();
        stream.Write(file);
        stream.Position = 0;

        using var reader = new Identities(alice).DecryptReader(stream);
        stream.SetLength(stream.Length - StreamEncryption.EncryptedChunkSize);
        reader.Position = 2 * Chunk;

        var ex = Assert.Throws<AgeAuthenticationException>(() => reader.Read(new byte[10]));
        Assert.Equal($"could not read full chunk at offset {ChunkStart(file, 2)}", ex.Message);
    }

    [Fact]
    public async Task AFileThatShrankUnderneath_IsAPayloadError_Asynchronously()
    {
        using var alice = X25519Identity.Generate();
        var file = new Recipients(alice.Recipient).Encrypt(Plaintext);
        var stream = new MemoryStream();
        stream.Write(file);
        stream.Position = 0;

        using var reader = new Identities(alice).DecryptReader(stream);
        stream.SetLength(stream.Length - StreamEncryption.EncryptedChunkSize);
        reader.Position = 2 * Chunk;

        var ex = await Assert.ThrowsAsync<AgeAuthenticationException>(async () => await reader.ReadAtLeastAsync(new byte[10], 10));
        Assert.Equal($"could not read full chunk at offset {ChunkStart(file, 2)}", ex.Message);
    }

    [Fact]
    public void RequiringArmor_RefusesASeekableBinaryFile()
    {
        using var alice = X25519Identity.Generate();
        var file = new Recipients(alice.Recipient).Encrypt(Plaintext);
        var options = new AgeDecryptOptions { RequireArmor = true };

        Assert.Throws<AgeFormatException>(() => new Identities(alice).DecryptReader(new MemoryStream(file), options));
    }

    [Fact]
    public async Task RequiringArmor_RefusesASeekableBinaryFile_Asynchronously()
    {
        using var alice = X25519Identity.Generate();
        var file = new Recipients(alice.Recipient).Encrypt(Plaintext);
        var options = new AgeDecryptOptions { RequireArmor = true };

        await Assert.ThrowsAsync<AgeFormatException>(async () => await new Identities(alice).DecryptReaderAsync(new MemoryStream(file), options));
    }

    [Fact]
    public void ADisposedReader_ReadsNoMore_AndLeavesTheStreamOpen()
    {
        using var alice = X25519Identity.Generate();
        var stream = new MemoryStream(new Recipients(alice.Recipient).Encrypt(Plaintext));
        var reader = new Identities(alice).DecryptReader(stream);

        reader.Dispose();
        reader.Dispose();

        Assert.False(reader.CanRead);
        Assert.False(reader.CanSeek);
        Assert.False(reader.CanWrite);
        Assert.Throws<ObjectDisposedException>(() => reader.Length);
        Assert.Throws<ObjectDisposedException>(() => reader.Position);
        Assert.Throws<ObjectDisposedException>(() => reader.Position = 0);
        Assert.Throws<ObjectDisposedException>(() => reader.Seek(0, SeekOrigin.Begin));
        Assert.Throws<ObjectDisposedException>(() => reader.Read(new byte[1]));
        Assert.Throws<ObjectDisposedException>(() => reader.CopyTo(Stream.Null));
        Assert.True(stream.CanRead);
    }

    [Fact]
    public async Task ADisposedReader_ReadsNoMore_Asynchronously()
    {
        using var alice = X25519Identity.Generate();
        var reader = new Identities(alice).DecryptReader(new MemoryStream(new Recipients(alice.Recipient).Encrypt(Plaintext)));
        await reader.DisposeAsync();

        await Assert.ThrowsAsync<ObjectDisposedException>(async () => await reader.ReadAtLeastAsync(new byte[1], 1));
        await Assert.ThrowsAsync<ObjectDisposedException>(() => reader.CopyToAsync(Stream.Null));
    }

    [Fact]
    public void ItOnlyReads()
    {
        using var alice = X25519Identity.Generate();
        using var reader = Open(alice, Plaintext);

        reader.Flush();
        Assert.Throws<NotSupportedException>(() => reader.SetLength(0));
        Assert.Throws<NotSupportedException>(() => reader.Write([1], 0, 1));
    }

    private static Stream Open(X25519Identity identity, byte[] plaintext) =>
        new Identities(identity).DecryptReader(new MemoryStream(new Recipients(identity.Recipient).Encrypt(plaintext)));

    private static int ChunkStart(byte[] file, int chunk) =>
        (int)AgeHeader.Read(new MemoryStream(file)).PayloadOffset!.Value + StreamEncryption.PayloadNonceSize + chunk * StreamEncryption.EncryptedChunkSize;

    // Seekable, but throws on every synchronous read.
    private sealed class SeekableAsyncOnlyStream(byte[] data) : Stream
    {
        private readonly MemoryStream _inner = new(data);

        public override bool CanRead => true;
        public override bool CanSeek => true;
        public override bool CanWrite => false;
        public override long Length => _inner.Length;

        public override long Position
        {
            get => _inner.Position;
            set => _inner.Position = value;
        }

        public override int Read(byte[] buffer, int offset, int count) => throw new InvalidOperationException("synchronous read");
        public override int Read(Span<byte> buffer) => throw new InvalidOperationException("synchronous read");
        public override int ReadByte() => throw new InvalidOperationException("synchronous read");

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) =>
            _inner.ReadAsync(buffer, cancellationToken);

        public override long Seek(long offset, SeekOrigin origin) => _inner.Seek(offset, origin);
        public override void Flush() { }
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }
}
