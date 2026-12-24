using System.Buffers;
using AgeSharp;
using Xunit;

namespace Age.Tests.Streaming;

/// <summary>
/// S4 / C12 — the payload streams rent from <see cref="ArrayPool{T}"/>, and
/// <see cref="Stream.Dispose()"/> carries no idempotence guard of its own. Calling
/// <c>Close()</c> and <c>Dispose()</c>, or nesting a <see cref="StreamReader"/> inside a
/// <c>using</c>, is ordinary caller code — and without a guard each pass returns the same
/// arrays again, so two later unrelated renters are handed one array.
/// </summary>
public class PooledBufferLifetimeTests
{
    private const int ChunkSize = 64 * 1024;

    private static (byte[] Ciphertext, X25519Identity Identity) Encrypted(int size = 4096)
    {
        var identity = X25519Identity.Generate();
        var plaintext = new byte[size];
        for (var i = 0; i < size; i++) plaintext[i] = (byte)(i * 31 % 251);

        using var input = new MemoryStream(plaintext);
        using var output = new MemoryStream();
        new Recipients(identity.Recipient).Encrypt(input, output);

        return (output.ToArray(), identity);
    }

    // DecryptReader reads a pipe and a seekable file through two different streams.
    private static Stream Source(byte[] file, bool pipe) =>
        pipe ? new NonSeekableStream(new MemoryStream(file)) : new MemoryStream(file);

    // Rent two buffers and see whether the pool hands back the same array twice — the
    // observable signature of a double Return.
    private static bool PoolHandsOutTheSameArrayTwice()
    {
        var a = ArrayPool<byte>.Shared.Rent(ChunkSize);
        var b = ArrayPool<byte>.Shared.Rent(ChunkSize);
        var aliased = ReferenceEquals(a, b);

        ArrayPool<byte>.Shared.Return(a);
        if (!aliased) ArrayPool<byte>.Shared.Return(b);

        return aliased;
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void DecryptReader_ClosedThenDisposed_DoesNotReturnPooledBuffersTwice(bool pipe)
    {
        var (ciphertext, identity) = Encrypted();
        using (identity)
        {
            var stream = new Identities(identity).DecryptReader(Source(ciphertext, pipe));
            using (var sink = new MemoryStream()) stream.CopyTo(sink);

            stream.Close();     // documented alias for Dispose()
            stream.Dispose();   // and disposing twice is legal
        }

        Assert.False(PoolHandsOutTheSameArrayTwice(),
            "ArrayPool handed the same array to two independent renters — a buffer was returned twice");
    }

    [Fact]
    public void EncryptReader_ClosedThenDisposed_DoesNotReturnPooledBuffersTwice()
    {
        using var identity = X25519Identity.Generate();

        var stream = new Recipients(identity.Recipient).EncryptReader(new MemoryStream(new byte[4096]));
        using (var sink = new MemoryStream()) stream.CopyTo(sink);

        stream.Close();
        stream.Dispose();

        Assert.False(PoolHandsOutTheSameArrayTwice(),
            "ArrayPool handed the same array to two independent renters — a buffer was returned twice");
    }

    [Fact]
    public void ArmoredEncryptReader_ClosedThenDisposed_DoesNotReturnPooledBuffersTwice()
    {
        using var identity = X25519Identity.Generate();

        var stream = new Recipients(identity.Recipient).EncryptReader(new MemoryStream(new byte[4096]), new AgeEncryptOptions { Armor = true });
        using (var sink = new MemoryStream()) stream.CopyTo(sink);

        stream.Close();
        stream.Dispose();

        Assert.False(PoolHandsOutTheSameArrayTwice(),
            "ArrayPool handed the same array to two independent renters — a buffer was returned twice");
    }

    // StreamReader.Dispose disposes the stream it wraps, so this idiomatic shape disposes twice
    // without the caller ever writing Dispose.
    [Fact]
    public void DecryptReader_WrappedInStreamReader_DoesNotReturnPooledBuffersTwice()
    {
        var (ciphertext, identity) = Encrypted();
        using (identity)
        {
            using (var stream = new Identities(identity).DecryptReader(new MemoryStream(ciphertext)))
            using (var reader = new StreamReader(stream))
                _ = reader.ReadToEnd();
        }

        Assert.False(PoolHandsOutTheSameArrayTwice(),
            "ArrayPool handed the same array to two independent renters — a buffer was returned twice");
    }

    // Disposed partway through a chunk, whose rest is still in a buffer that is the pool's again.
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task DecryptReader_UsedAfterDispose_Throws(bool pipe)
    {
        var (ciphertext, identity) = Encrypted();
        using (identity)
        {
            var stream = new Identities(identity).DecryptReader(Source(ciphertext, pipe));
            stream.ReadExactly(new byte[16]);
            stream.Dispose();

            Assert.Throws<ObjectDisposedException>(() => stream.Read(new byte[16], 0, 16));
            await Assert.ThrowsAsync<ObjectDisposedException>(async () => await stream.ReadExactlyAsync(new byte[16]));
            Assert.Throws<ObjectDisposedException>(() => stream.CopyTo(Stream.Null));
            await Assert.ThrowsAsync<ObjectDisposedException>(() => stream.CopyToAsync(Stream.Null));
        }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task EncryptReader_ReadAfterDispose_Throws(bool armored)
    {
        using var identity = X25519Identity.Generate();

        var stream = new Recipients(identity.Recipient).EncryptReader(new MemoryStream(new byte[64]), new AgeEncryptOptions { Armor = armored });
        stream.ReadExactly(new byte[16]);
        stream.Dispose();

        Assert.Throws<ObjectDisposedException>(() => stream.Read(new byte[16], 0, 16));
        await Assert.ThrowsAsync<ObjectDisposedException>(async () => await stream.ReadExactlyAsync(new byte[16]));
    }

    // A corrupted pool shows up as bogus authentication failures on files that are perfectly
    // well-formed, which is how this bug would actually be reported.
    [Fact]
    public void DoubleDispose_DoesNotCorruptLaterDecryptions()
    {
        var (ciphertext, identity) = Encrypted(200_000);
        using (identity)
        {
            var stream = new Identities(identity).DecryptReader(new MemoryStream(ciphertext));
            using (var sink = new MemoryStream()) stream.CopyTo(sink);
            stream.Close();
            stream.Dispose();

            using var input = new MemoryStream(ciphertext);
            using var output = new MemoryStream();
            new Identities(identity).Decrypt(input, output);

            Assert.Equal(200_000, output.Length);
        }
    }
}
