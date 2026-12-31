using System.Security.Cryptography;

namespace AgeSharp.Streaming;

/// <summary>
/// The plaintext of a binary age file on a seekable stream, readable from any position: a
/// position maps to its chunk, which is read, decrypted and kept until a read needs another.
/// </summary>
/// <remarks>
/// <para>
/// Opening decrypts the final chunk, as the spec requires of a seekable reader: the layout alone
/// cannot tell a truncated file from a shorter one, so <see cref="Length"/> is reported only once
/// the final chunk has authenticated.
/// </para>
/// <para>
/// Chunk boundaries follow from the position, so a failed read does not poison the stream: the
/// position stays where the read began, and a retry reads the same chunk again. Every decrypted
/// chunk is cleared when the next replaces it and on dispose, or once a read that still runs then
/// has ended. The ciphertext stream is the caller's and is left open; reading moves its position.
/// </para>
/// </remarks>
internal sealed class SeekableDecryptStream : Stream
{
    private readonly Stream _ciphertext;
    private readonly PayloadKey _payloadKey;
    private readonly long _payloadStart;
    private readonly long _payloadLength;
    private readonly long _chunks;
    private readonly ReaderBuffers _buffers = new(StreamEncryption.ChunkSize, StreamEncryption.EncryptedChunkSize);
    private long _cachedChunk = -1;
    private int _cachedLength;
    private long _position;
    private long _length;

    private SeekableDecryptStream(PayloadKey payloadKey, Stream ciphertext, long payloadStart, long length)
    {
        _payloadKey = payloadKey;
        _ciphertext = ciphertext;
        _payloadStart = payloadStart;
        _payloadLength = length - payloadStart;
        _chunks = Math.Max(1, (_payloadLength + StreamEncryption.EncryptedChunkSize - 1) / StreamEncryption.EncryptedChunkSize);
    }

    /// <summary>Opens the payload that starts at <paramref name="ciphertext"/>'s position, authenticating its final chunk.</summary>
    /// <exception cref="AgeAuthenticationException">The payload is empty, truncated, or its final chunk fails authentication.</exception>
    public static SeekableDecryptStream Open(PayloadKey payloadKey, Stream ciphertext)
    {
        var stream = Over(payloadKey, ciphertext);

        try
        {
            stream.CheckLayout();
            stream.Decrypt(stream._chunks - 1, stream.ReadChunk(stream._chunks - 1));
            stream._length = stream.LengthFromFinalChunk();
            return stream;
        }
        catch
        {
            stream.Dispose();
            throw;
        }
    }

    /// <summary>The asynchronous <see cref="Open"/>.</summary>
    public static async ValueTask<SeekableDecryptStream> OpenAsync(PayloadKey payloadKey, Stream ciphertext, CancellationToken cancellationToken)
    {
        var stream = Over(payloadKey, ciphertext);

        try
        {
            stream.CheckLayout();
            stream.Decrypt(stream._chunks - 1, await stream.ReadChunkAsync(stream._chunks - 1, cancellationToken).ConfigureAwait(false));
            stream._length = stream.LengthFromFinalChunk();
            return stream;
        }
        catch
        {
            stream.Dispose();
            throw;
        }
    }

    // Asked before there is a stream that owns the key, so it is cleared here if the answer is an exception.
    private static SeekableDecryptStream Over(PayloadKey payloadKey, Stream ciphertext)
    {
        try
        {
            return new SeekableDecryptStream(payloadKey, ciphertext, ciphertext.Position, ciphertext.Length);
        }
        catch
        {
            payloadKey.Dispose();
            throw;
        }
    }

    // The same checks, in the same words, as reading in order makes.
    private void CheckLayout()
    {
        if (_payloadLength <= 0) // less than none in a stream that has shrunk
            throw StreamEncryption.EmptyPayload();

        if (ChunkLength(_chunks - 1) < StreamEncryption.TagSize)
            throw new AgeAuthenticationException("chunk too small for authentication tag");
    }

    private long LengthFromFinalChunk() =>
        _cachedLength == 0 && _chunks > 1
            ? throw new AgeAuthenticationException("final STREAM chunk is empty but there were preceding chunks")
            : (_chunks - 1) * StreamEncryption.ChunkSize + _cachedLength;

    public override bool CanRead => !_buffers.IsDisposed;
    public override bool CanSeek => !_buffers.IsDisposed;
    public override bool CanWrite => false;

    /// <summary>The plaintext length, authenticated by the final chunk.</summary>
    public override long Length => _buffers.IsDisposed ? throw new ObjectDisposedException(GetType().Name) : _length;

    public override long Position
    {
        get
        {
            _buffers.ThrowIfDisposed(this);
            return _position;
        }
        set
        {
            using var moving = _buffers.BeginRead(this); // a read that still ran would go on from there
            ArgumentOutOfRangeException.ThrowIfNegative(value);
            _position = value;
        }
    }

    public override long Seek(long offset, SeekOrigin origin)
    {
        using var moving = _buffers.BeginRead(this);

        var position = origin switch
        {
            SeekOrigin.Begin => offset,
            SeekOrigin.Current => _position + offset,
            SeekOrigin.End => _length + offset,
            _ => throw new ArgumentOutOfRangeException(nameof(origin)),
        };

        ArgumentOutOfRangeException.ThrowIfNegative(position, nameof(offset));
        return _position = position;
    }

    public override int Read(byte[] buffer, int offset, int count)
    {
        ValidateBufferArguments(buffer, offset, count);
        return Read(buffer.AsSpan(offset, count));
    }

    public override int Read(Span<byte> buffer)
    {
        using var reading = _buffers.BeginRead(this);

        var start = _position;

        try
        {
            var total = 0;

            while (total < buffer.Length && _position < _length)
            {
                var chunk = _position / StreamEncryption.ChunkSize;

                if (chunk != _cachedChunk)
                    Decrypt(chunk, ReadChunk(chunk));

                total += Serve(buffer[total..]);
            }

            return total;
        }
        catch
        {
            _position = start;
            throw;
        }
    }

    public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
    {
        ValidateBufferArguments(buffer, offset, count);
        return ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();
    }

    public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        using var reading = _buffers.BeginRead(this);
        cancellationToken.ThrowIfCancellationRequested();

        var start = _position;

        try
        {
            var total = 0;

            while (total < buffer.Length && _position < _length)
            {
                var chunk = _position / StreamEncryption.ChunkSize;

                if (chunk != _cachedChunk)
                    Decrypt(chunk, await ReadChunkAsync(chunk, cancellationToken).ConfigureAwait(false));

                total += Serve(buffer.Span[total..]);
            }

            return total;
        }
        catch
        {
            _position = start;
            throw;
        }
    }

    /// <summary>
    /// Writes from the position to the end straight from each decrypted chunk, which is cleared
    /// when the next replaces it. Stream's own CopyTo would copy through a pooled buffer and
    /// return it uncleared.
    /// </summary>
    public override void CopyTo(Stream destination, int bufferSize)
    {
        ValidateCopyToArguments(destination, bufferSize);
        using var reading = _buffers.BeginRead(this);

        while (_position < _length)
        {
            var chunk = _position / StreamEncryption.ChunkSize;

            if (chunk != _cachedChunk)
                Decrypt(chunk, ReadChunk(chunk));

            var (offset, count) = Remaining();
            destination.Write(_buffers.Plaintext, offset, count);
            _position += count;
        }

        ClearCache();
    }

    public override async Task CopyToAsync(Stream destination, int bufferSize, CancellationToken cancellationToken)
    {
        ValidateCopyToArguments(destination, bufferSize);
        using var reading = _buffers.BeginRead(this);

        while (_position < _length)
        {
            var chunk = _position / StreamEncryption.ChunkSize;

            if (chunk != _cachedChunk)
                Decrypt(chunk, await ReadChunkAsync(chunk, cancellationToken).ConfigureAwait(false));

            var (offset, count) = Remaining();
            await destination.WriteAsync(_buffers.Plaintext.AsMemory(offset, count), cancellationToken).ConfigureAwait(false);
            _position += count;
        }

        ClearCache();
    }

    // A copy runs to the end, so nothing it decrypted is read again unless the caller seeks back:
    // the last chunk is cleared rather than kept until dispose.
    private void ClearCache()
    {
        CryptographicOperations.ZeroMemory(_buffers.Plaintext.AsSpan(0, _cachedLength));
        _cachedChunk = -1;
        _cachedLength = 0;
    }

    // The cached chunk's plaintext from the position on.
    private (int Offset, int Count) Remaining()
    {
        var offset = (int)(_position % StreamEncryption.ChunkSize);
        return (offset, _cachedLength - offset);
    }

    private int Serve(Span<byte> buffer)
    {
        var (offset, available) = Remaining();
        var count = Math.Min(available, buffer.Length);
        _buffers.Plaintext.AsSpan(offset, count).CopyTo(buffer);
        _position += count;
        return count;
    }

    private int ChunkLength(long chunk) =>
        chunk == _chunks - 1
            ? (int)(_payloadLength - chunk * StreamEncryption.EncryptedChunkSize)
            : StreamEncryption.EncryptedChunkSize;

    private int ReadChunk(long chunk)
    {
        _buffers.ThrowIfDisposed(this); // while a copy wrote the previous chunk

        var length = ChunkLength(chunk);
        _ciphertext.Position = _payloadStart + chunk * StreamEncryption.EncryptedChunkSize;
        return Check(chunk, _ciphertext.ReadAtLeast(_buffers.Ciphertext.AsSpan(0, length), length, throwOnEndOfStream: false), length);
    }

    private async ValueTask<int> ReadChunkAsync(long chunk, CancellationToken cancellationToken)
    {
        _buffers.ThrowIfDisposed(this); // while a copy wrote the previous chunk

        var length = ChunkLength(chunk);
        _ciphertext.Position = _payloadStart + chunk * StreamEncryption.EncryptedChunkSize;
        var read = await _ciphertext.ReadAtLeastAsync(_buffers.Ciphertext.AsMemory(0, length), length, throwOnEndOfStream: false, cancellationToken).ConfigureAwait(false);
        return Check(chunk, read, length);
    }

    // The stream may have shrunk since it was opened.
    private int Check(long chunk, int read, int length) =>
        read == length
            ? length
            : throw new AgeAuthenticationException($"could not read full chunk at offset {_payloadStart + chunk * StreamEncryption.EncryptedChunkSize}");

    // Decrypts a chunk into the cache, replacing what was there, which is cleared first, so a
    // failure leaves nothing decrypted behind.
    private void Decrypt(long chunk, int length)
    {
        _buffers.ThrowIfDisposed(this); // while the chunk was read
        ClearCache();

        StreamEncryption.DecryptChunk(_payloadKey.Cipher, chunk, chunk == _chunks - 1, _buffers.Ciphertext.AsSpan(0, length), _buffers.Plaintext);

        _cachedChunk = chunk;
        _cachedLength = length - StreamEncryption.TagSize;
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            _buffers.Dispose();
            _payloadKey.Dispose();
        }

        base.Dispose(disposing);
    }

    public override void Flush() { }
    public override void SetLength(long value) => throw new NotSupportedException();
    public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
}
