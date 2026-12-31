using System.Runtime.ExceptionServices;
using System.Security.Cryptography;
using AgeSharp.Crypto.Aead;

namespace AgeSharp.Streaming;

internal sealed class DecryptStream(PayloadKey payloadKey, Stream ciphertext, bool ownsStream) : Stream
{
    private enum State
    {
        Chunks,
        Done
    }

    private const int CiphertextBufferSize = StreamEncryption.EncryptedChunkSize;
    private const int PlaintextBufferSize = StreamEncryption.ChunkSize;

    private State _state = State.Chunks;
    private ExceptionDispatchInfo? _failure;

    private readonly ReaderBuffers _buffers = new(PlaintextBufferSize, CiphertextBufferSize);
    private readonly IAeadCipher _cipher = payloadKey.Cipher;
    private int _plaintextLength;
    private int _plaintextOffset;
    private long _counter;

    public override bool CanRead => !_buffers.IsDisposed;
    public override bool CanSeek => false;
    public override bool CanWrite => false;
    public override long Length => throw CannotSeek();

    public override long Position
    {
        get => throw CannotSeek();
        set => throw CannotSeek();
    }

    public override int Read(byte[] buffer, int offset, int count)
    {
        ValidateBufferArguments(buffer, offset, count);
        return Read(buffer.AsSpan(offset, count));
    }

    // A chunk at most, as go-age reads: the next one may be long in coming.
    public override int Read(Span<byte> buffer)
    {
        using var reading = _buffers.BeginRead(this);
        ThrowIfFailed();

        if (NeedsAChunk(buffer.Length))
            NextChunk();

        return Serve(buffer);
    }

    public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
    {
        ValidateBufferArguments(buffer, offset, count);
        return ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();
    }

    // The same steps as Read, with the ciphertext read awaited: the only I/O this stream does.
    public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        using var reading = _buffers.BeginRead(this);
        ThrowIfFailed();
        cancellationToken.ThrowIfCancellationRequested(); // before anything is read, so the stream can be read on

        if (NeedsAChunk(buffer.Length))
            await NextChunkAsync(cancellationToken).ConfigureAwait(false);

        return Serve(buffer.Span);
    }

    // Only the last chunk can be empty, so one is always enough.
    private bool NeedsAChunk(int wanted) =>
        wanted > 0 && _plaintextOffset == _plaintextLength && _state != State.Done;

    private int Serve(Span<byte> buffer)
    {
        var count = Math.Min(_plaintextLength - _plaintextOffset, buffer.Length);
        _buffers.Plaintext.AsSpan(_plaintextOffset, count).CopyTo(buffer);
        _plaintextOffset += count;
        return count;
    }

    /// <summary>
    /// Writes each chunk straight from the plaintext buffer, which Dispose clears.
    /// <paramref name="bufferSize"/> is ignored: the chunk is the unit.
    /// </summary>
    /// <remarks>
    /// Stream's own CopyTo copies through a pooled buffer and returns it uncleared, so every
    /// decrypted chunk would outlive this stream in <c>ArrayPool.Shared</c>. The array overload of
    /// Write is deliberate for the same reason: Stream's span overload, which a destination may
    /// not override, copies into a pooled buffer too.
    /// </remarks>
    public override void CopyTo(Stream destination, int bufferSize)
    {
        ValidateCopyToArguments(destination, bufferSize);
        using var reading = _buffers.BeginRead(this);
        ThrowIfFailed();

        while (true)
        {
            if (_plaintextOffset < _plaintextLength)
            {
                destination.Write(_buffers.Plaintext, _plaintextOffset, _plaintextLength - _plaintextOffset);
                _plaintextOffset = _plaintextLength;
            }

            if (_state == State.Done)
                return;

            NextChunk();
        }
    }

    /// <summary>
    /// The async counterpart of <see cref="CopyTo(Stream, int)"/>, for the same reason: Stream's
    /// own CopyToAsync copies through a pooled buffer and returns it uncleared. Ciphertext is read
    /// asynchronously rather than through Stream's default ReadAsync, which blocks a pool thread.
    /// </summary>
    public override async Task CopyToAsync(Stream destination, int bufferSize, CancellationToken cancellationToken)
    {
        ValidateCopyToArguments(destination, bufferSize);
        using var reading = _buffers.BeginRead(this);
        ThrowIfFailed();

        while (true)
        {
            if (_plaintextOffset < _plaintextLength)
            {
                await destination.WriteAsync(_buffers.Plaintext, _plaintextOffset, _plaintextLength - _plaintextOffset, cancellationToken)
                    .ConfigureAwait(false);
                _plaintextOffset = _plaintextLength;
            }

            if (_state == State.Done)
                return;

            await NextChunkAsync(cancellationToken).ConfigureAwait(false);
        }
    }

    // Sticky, as in go-age: after a failure the next chunk boundary is unknown, and a stream
    // that kept reading would silently skip whatever failed to authenticate.
    private void ThrowIfFailed() => _failure?.Throw();

    private void NextChunk()
    {
        try
        {
            _buffers.ThrowIfDisposed(this); // while a copy wrote the previous chunk
            var length = ciphertext.ReadAtLeast(_buffers.Ciphertext.AsSpan(0, CiphertextBufferSize), CiphertextBufferSize, throwOnEndOfStream: false);

            if (DecryptChunk(length))
                RequireEnd(ciphertext.Read(_buffers.Ciphertext.AsSpan(0, 1)));
        }
        catch (Exception ex)
        {
            _failure = ExceptionDispatchInfo.Capture(ex);
            throw;
        }
    }

    private async ValueTask NextChunkAsync(CancellationToken cancellationToken)
    {
        try
        {
            _buffers.ThrowIfDisposed(this); // while a copy wrote the previous chunk
            var length = await ciphertext.ReadAtLeastAsync(
                _buffers.Ciphertext.AsMemory(0, CiphertextBufferSize), CiphertextBufferSize,
                throwOnEndOfStream: false, cancellationToken).ConfigureAwait(false);

            if (DecryptChunk(length))
                RequireEnd(await ciphertext.ReadAsync(_buffers.Ciphertext.AsMemory(0, 1), cancellationToken).ConfigureAwait(false));
        }
        catch (Exception ex)
        {
            // Cancellation included: a cancelled read may already have consumed ciphertext.
            _failure = ExceptionDispatchInfo.Capture(ex);
            throw;
        }
    }

    /// <summary>
    /// Decrypts the <paramref name="length"/> bytes just read. Fewer than a whole chunk are the last,
    /// since the input has ended. A whole one can be either: as go-age does, it is tried as one that
    /// others follow and then as the last, so that it need not wait for what comes after it.
    /// </summary>
    /// <returns>Whether the input must still be seen to end, as after a last chunk that is whole.</returns>
    private bool DecryptChunk(int length)
    {
        _buffers.ThrowIfDisposed(this); // while the chunk was read

        // After a chunk that was not marked as the last, although it was.
        if (length == 0)
            throw _counter == 0 ? StreamEncryption.EmptyPayload() : StreamEncryption.NotAuthentic(_counter - 1, isFinal: true);

        if (length < StreamEncryption.TagSize)
            throw new AgeAuthenticationException("chunk too small for authentication tag");

        var whole = length == StreamEncryption.EncryptedChunkSize;
        var chunk = _buffers.Ciphertext.AsSpan(0, length);
        var isFinal = !whole || !StreamEncryption.TryDecryptChunk(_cipher, _counter, isFinal: false, chunk, _buffers.Plaintext);

        if (isFinal && !StreamEncryption.TryDecryptChunk(_cipher, _counter, isFinal: true, chunk, _buffers.Plaintext))
            throw StreamEncryption.NotAuthentic(_counter, isFinal: !whole);

        var previousLength = _plaintextLength;
        _plaintextLength = length - StreamEncryption.TagSize;
        _plaintextOffset = 0;

        // If the new chunk is smaller than the previous one, zero the residual
        // tail so stale plaintext from the prior chunk doesn't linger.
        if (previousLength > _plaintextLength)
            CryptographicOperations.ZeroMemory(
                _buffers.Plaintext.AsSpan(_plaintextLength, previousLength - _plaintextLength));

        _counter++;

        if (!isFinal)
            return false;

        // The final chunk can be empty ONLY if it's the first (and only) chunk
        if (_plaintextLength == 0 && _counter > 1)
            throw new AgeAuthenticationException("final STREAM chunk is empty but there were preceding chunks");

        _state = State.Done;
        return whole;
    }

    // Before anything of the last chunk is handed out: one marked as the last, although it was not.
    private void RequireEnd(int bytesRead)
    {
        _buffers.ThrowIfDisposed(this); // while the end was waited for

        if (bytesRead > 0)
            throw StreamEncryption.NotAuthentic(_counter - 1, isFinal: false);
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            _buffers.Dispose();
            payloadKey.Dispose();
            if (ownsStream) ciphertext.Dispose();
        }

        base.Dispose(disposing);
    }

    public override void Flush()
    {
    }

    public override long Seek(long offset, SeekOrigin origin) =>
        throw CannotSeek();

    // DecryptReader seeks only in a binary file on a stream that seeks.
    private static NotSupportedException CannotSeek() =>
        new("this decrypted stream reads from start to end: random access needs a binary (not armored) file on a stream that can seek");

    public override void SetLength(long value) =>
        throw new NotSupportedException();

    public override void Write(byte[] buffer, int offset, int count) =>
        throw new NotSupportedException();
}
