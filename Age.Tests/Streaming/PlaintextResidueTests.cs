using System.Text;
using AgeSharp;
using AgeSharp.Streaming;
using Xunit;

namespace Age.Tests.Streaming;

/// <summary>
/// Decrypted plaintext may only pass through buffers the library clears. Stream's own
/// <see cref="Stream.CopyTo(Stream)"/> and <see cref="Stream.CopyToAsync(Stream)"/> copy through a
/// pooled buffer and return it to <c>ArrayPool.Shared</c> uncleared, where the next renter
/// anywhere in the process receives the plaintext — so every plaintext stream copies its own way.
/// </summary>
public class PlaintextResidueTests
{
    private static readonly byte[] Marker = Encoding.ASCII.GetBytes("PLAINTEXT-RESIDUE-MARKER");

    [Fact]
    public void Decrypt_LeavesNoPlaintextInTheBuffersItWritesFrom()
    {
        using var identity = X25519Identity.Generate();
        var ciphertext = Encrypt(MarkedPlaintext(), identity.Recipient);

        var destination = new RecordingStream();
        new Identities(identity).Decrypt(new MemoryStream(ciphertext), destination);

        Assert.Equal(MarkedPlaintext(), destination.Received);
        Assert.DoesNotContain(destination.SourceArrays, HoldsPlaintext);
    }

    [Fact]
    public void DecryptDetached_LeavesNoPlaintextInTheBuffersItWritesFrom()
    {
        using var identity = X25519Identity.Generate();
        using var header = new MemoryStream();
        using var payload = new MemoryStream();
        new Recipients(identity.Recipient).EncryptDetached(new MemoryStream(MarkedPlaintext()), header, payload);
        header.Position = 0;
        payload.Position = 0;

        var destination = new RecordingStream();
        new Identities(identity).DecryptDetached(header, payload, destination);

        Assert.Equal(MarkedPlaintext(), destination.Received);
        Assert.DoesNotContain(destination.SourceArrays, HoldsPlaintext);
    }

    [Fact]
    public void Decrypt_Written_LeavesNoPlaintextInTheBuffersItWritesFrom()
    {
        using var identity = X25519Identity.Generate();
        var ciphertext = Encrypt(MarkedPlaintext(), identity.Recipient);

        var destination = new RecordingStream();
        new Identities(identity).Decrypt(file => file.Write(ciphertext), destination);

        Assert.Equal(MarkedPlaintext(), destination.Received);
        Assert.False(destination.SawAnEarlierChunk);
        Assert.DoesNotContain(destination.SourceArrays, HoldsPlaintext);
    }

    // DecryptReader reads a pipe and a seekable file through two different streams.
    [Theory]
    [InlineData(true, false)]
    [InlineData(true, true)]
    [InlineData(false, false)]
    [InlineData(false, true)]
    public async Task DecryptReader_Copy_LeavesNoPlaintextInTheBuffersItWritesFrom(bool pipe, bool async)
    {
        using var identity = X25519Identity.Generate();
        var ciphertext = Encrypt(MarkedPlaintext(), identity.Recipient);

        var destination = new RecordingStream();
        using (var decrypted = new Identities(identity).DecryptReader(Source(ciphertext, pipe)))
            await Copy(decrypted, destination, async);

        Assert.Equal(MarkedPlaintext(), destination.Received);
        Assert.False(destination.SawAnEarlierChunk);
        Assert.DoesNotContain(destination.SourceArrays, HoldsPlaintext);
    }

    // The disk is full, say: the chunk that could not be written is cleared all the same.
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void DecryptReader_CopyThatFails_LeavesNoPlaintextInTheBuffersItWritesFrom(bool pipe)
    {
        using var identity = X25519Identity.Generate();
        var ciphertext = Encrypt(MarkedPlaintext(), identity.Recipient);

        var destination = new RecordingStream { IsFull = true };
        using (var decrypted = new Identities(identity).DecryptReader(Source(ciphertext, pipe)))
            Assert.Throws<IOException>(() => decrypted.CopyTo(destination));

        Assert.Single(destination.SourceArrays);
        Assert.DoesNotContain(destination.SourceArrays, HoldsPlaintext);
    }

    // The function keeps the failure to itself, and so finds out when it returns.
    [Fact]
    public void DecryptingWhatAFunctionWrites_WhenAWriteFails_LeavesNoPlaintextInTheBuffersItWritesFrom()
    {
        using var identity = X25519Identity.Generate();
        var ciphertext = Encrypt(MarkedPlaintext(), identity.Recipient);

        var destination = new RecordingStream { IsFull = true };
        Assert.Throws<IOException>(() => new Identities(identity).Decrypt(
            stream => Assert.Throws<IOException>(() => stream.Write(ciphertext)), destination));

        Assert.Single(destination.SourceArrays);
        Assert.DoesNotContain(destination.SourceArrays, HoldsPlaintext);
    }

    // The copy still runs then, and clears its chunk when it ends.
    [Theory]
    [InlineData(true, false)]
    [InlineData(true, true)]
    [InlineData(false, false)]
    [InlineData(false, true)]
    public async Task DecryptReader_DisposedDuringACopy_LeavesNoPlaintextInTheBuffersItWritesFrom(bool pipe, bool async)
    {
        using var identity = X25519Identity.Generate();
        var decrypted = new Identities(identity).DecryptReader(Source(Encrypt(MarkedPlaintext(), identity.Recipient), pipe));

        var destination = new RecordingStream { Meanwhile = decrypted.Dispose };
        await Assert.ThrowsAsync<ObjectDisposedException>(() => Copy(decrypted, destination, async));

        Assert.Single(destination.SourceArrays);
        Assert.DoesNotContain(destination.SourceArrays, HoldsPlaintext);
    }

    [Theory]
    [InlineData(true, false)]
    [InlineData(true, true)]
    [InlineData(false, false)]
    [InlineData(false, true)]
    public async Task DecryptReader_Copy_AfterPartialRead_DeliversTheRest(bool pipe, bool async)
    {
        using var identity = X25519Identity.Generate();
        var plaintext = MarkedPlaintext();
        using var decrypted = new Identities(identity).DecryptReader(Source(Encrypt(plaintext, identity.Recipient), pipe));

        var head = new byte[10];
        decrypted.ReadExactly(head);

        var destination = new RecordingStream();
        await Copy(decrypted, destination, async);

        Assert.Equal(plaintext[..10], head);
        Assert.Equal(plaintext[10..], destination.Received);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task DecryptReader_Copy_AfterFailedRead_RethrowsTheFailure(bool async)
    {
        using var identity = X25519Identity.Generate();
        var ciphertext = Encrypt(MarkedPlaintext(), identity.Recipient);

        // Corrupt chunk 0, the one the first ReadByte decrypts. 16 is the payload nonce.
        var payloadStart = (int)AgeHeader.Read(new MemoryStream(ciphertext)).PayloadOffset!.Value + 16;
        ciphertext[payloadStart] ^= 0x01;

        using var decrypted = new Identities(identity).DecryptReader(new NonSeekableStream(new MemoryStream(ciphertext)));

        var first = Assert.Throws<AgeAuthenticationException>(() => decrypted.ReadByte());
        var copy = await Assert.ThrowsAsync<AgeAuthenticationException>(() => Copy(decrypted, new RecordingStream(), async));

        Assert.Same(first, copy);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task RandomAccess_Copy_LeavesNoPlaintextInTheBuffersItWritesFrom(bool async)
    {
        using var identity = X25519Identity.Generate();
        using var reader = new Identities(identity).DecryptReader(new MemoryStream(Encrypt(MarkedPlaintext(), identity.Recipient)));

        var destination = new RecordingStream();
        await Copy(reader.From(), destination, async);

        Assert.Equal(MarkedPlaintext(), destination.Received);
        Assert.DoesNotContain(destination.SourceArrays, HoldsPlaintext);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task RandomAccess_Copy_FromMidChunk_DeliversTheRestAndEndsAtTheEnd(bool async)
    {
        using var identity = X25519Identity.Generate();
        var plaintext = MarkedPlaintext();
        using var reader = new Identities(identity).DecryptReader(new MemoryStream(Encrypt(plaintext, identity.Recipient)));

        const int start = StreamEncryption.ChunkSize + 123;
        using var stream = reader.From(start);

        var destination = new RecordingStream();
        await Copy(stream, destination, async);

        Assert.Equal(plaintext[start..], destination.Received);
        Assert.Equal(stream.Length, stream.Position);
    }

    // What is encrypted is read into a buffer of the library's, which only disposing clears.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task EncryptReader_Disposed_LeavesNoPlaintextInTheBuffersItReadInto(bool armored)
    {
        using var identity = X25519Identity.Generate();
        var plaintext = new RecordingSource(MarkedPlaintext());

        await using (var encrypted = new Recipients(identity.Recipient).EncryptReader(plaintext, new AgeEncryptOptions { Armor = armored }))
            await encrypted.CopyToAsync(Stream.Null);

        Assert.NotEmpty(plaintext.Buffers);
        Assert.DoesNotContain(plaintext.Buffers, buffer => HoldsPlaintext(buffer.ToArray()));
    }

    // The source delivers after that, into a buffer that is still the read's.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task EncryptReader_DisposedDuringARead_LeavesNoPlaintextInTheBuffersItReadInto(bool armored)
    {
        using var identity = X25519Identity.Generate();
        var plaintext = new RecordingSource(MarkedPlaintext());
        var encrypted = new Recipients(identity.Recipient).EncryptReader(plaintext, new AgeEncryptOptions { Armor = armored });
        plaintext.Meanwhile = encrypted.Dispose;

        await Assert.ThrowsAsync<ObjectDisposedException>(() => encrypted.CopyToAsync(Stream.Null));

        Assert.Single(plaintext.Buffers);
        Assert.DoesNotContain(plaintext.Buffers, buffer => HoldsPlaintext(buffer.ToArray()));
    }

    private static Stream Source(byte[] file, bool pipe) =>
        pipe ? new NonSeekableStream(new MemoryStream(file)) : new MemoryStream(file);

    private static Task Copy(Stream source, Stream destination, bool async)
    {
        if (async)
            return source.CopyToAsync(destination);

        source.CopyTo(destination);
        return Task.CompletedTask;
    }

    // Spans more than two chunks, so the final chunk is short and every chunk is marked.
    private static byte[] MarkedPlaintext()
    {
        var plaintext = new byte[2 * StreamEncryption.ChunkSize + 1000];
        for (var i = 0; i + Marker.Length <= plaintext.Length; i += Marker.Length)
            Marker.CopyTo(plaintext, i);
        return plaintext;
    }

    private static byte[] Encrypt(byte[] plaintext, IRecipient recipient)
    {
        using var output = new MemoryStream();
        new Recipients(recipient).Encrypt(new MemoryStream(plaintext), output);
        return output.ToArray();
    }

    private static bool HoldsPlaintext(byte[] array) =>
        array.AsSpan().IndexOf(Marker) >= 0;

    /// <summary>A source that keeps the buffers it is asked to read into, to inspect later.</summary>
    private sealed class RecordingSource(byte[] contents) : MemoryStream(contents)
    {
        public List<Memory<byte>> Buffers { get; } = [];
        public Action? Meanwhile { get; set; }

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            Buffers.Add(buffer);
            Meanwhile?.Invoke();
            return base.ReadAsync(buffer, cancellationToken);
        }
    }

    /// <summary>
    /// A destination that, like many hand-written streams, overrides only the array overload of
    /// Write — so span and async writes reach it through Stream's own plumbing and are recorded
    /// too. Keeps a reference to every array it was handed, to inspect once copying is over.
    /// </summary>
    private sealed class RecordingStream : Stream
    {
        private readonly MemoryStream _received = new();

        public List<byte[]> SourceArrays { get; } = [];
        public byte[] Received => _received.ToArray();
        public bool IsFull { get; init; }
        public Action? Meanwhile { get; init; }

        // Whether a shorter chunk ever came in an array that still held the rest of a longer one.
        public bool SawAnEarlierChunk { get; private set; }

        public override void Write(byte[] buffer, int offset, int count)
        {
            lock (SourceArrays)
            {
                if (!SourceArrays.Contains(buffer))
                    SourceArrays.Add(buffer);

                if (IsFull)
                    throw new IOException("no space left on device");

                Meanwhile?.Invoke();

                SawAnEarlierChunk |= HoldsPlaintext(buffer[(offset + count)..]);
                _received.Write(buffer, offset, count);
            }
        }

        public override bool CanRead => false;
        public override bool CanSeek => false;
        public override bool CanWrite => true;
        public override long Length => throw new NotSupportedException();

        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override void Flush() { }
        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
    }
}
