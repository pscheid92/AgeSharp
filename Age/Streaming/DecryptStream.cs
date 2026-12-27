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

    // One encrypted chunk plus one look-ahead byte, which tells a full final chunk from a full
    // non-final one.
    private const int CiphertextBufferSize = StreamEncryption.EncryptedChunkSize + 1;
    private const int PlaintextBufferSize = StreamEncryption.ChunkSize;

    private State _state = State.Chunks;
    private ExceptionDispatchInfo? _failure;

    private readonly ReaderBuffers _buffers = new(PlaintextBufferSize, CiphertextBufferSize);
    private readonly IAeadCipher _cipher = payloadKey.Cipher;
    private int _plaintextLength;
    private int _plaintextOffset;
    private long _counter;
    private bool _hasSavedByte;

    public override bool CanRead => true;
    public override bool CanSeek => false;
    public override bool CanWrite => false;
    public override long Length => throw CannotSeek();

    public override long Position
    {
        get => throw CannotSeek();
        set => throw CannotSeek();
    }

    public override int Read(byte[] buffer, int offset, int count)
        => Read(buffer.AsSpan(offset, count));

    public override int Read(Span<byte> buffer)
    {
        using var reading = _buffers.BeginRead(this);
        ThrowIfFailed();

        var totalRead = 0;

        while (totalRead < buffer.Length)
        {
            if (_plaintextOffset < _plaintextLength)
            {
                var available = _plaintextLength - _plaintextOffset;
                var toCopy = Math.Min(available, buffer.Length - totalRead);
                _buffers.Plaintext.AsSpan(_plaintextOffset, toCopy).CopyTo(buffer[totalRead..]);
                _plaintextOffset += toCopy;
                totalRead += toCopy;
                continue;
            }

            if (_state == State.Done)
                return totalRead;

            NextChunk();
        }

        return totalRead;
    }

    public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
        ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

    // The same steps as Read, with the ciphertext read awaited: the only I/O this stream does.
    public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        using var reading = _buffers.BeginRead(this);
        ThrowIfFailed();

        var totalRead = 0;

        while (totalRead < buffer.Length)
        {
            if (_plaintextOffset < _plaintextLength)
            {
                var toCopy = Math.Min(_plaintextLength - _plaintextOffset, buffer.Length - totalRead);
                _buffers.Plaintext.AsSpan(_plaintextOffset, toCopy).CopyTo(buffer.Span[totalRead..]);
                _plaintextOffset += toCopy;
                totalRead += toCopy;
                continue;
            }

            if (_state == State.Done)
                return totalRead;

            await NextChunkAsync(cancellationToken).ConfigureAwait(false);
        }

        return totalRead;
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
            DecryptChunk(ReadFromCiphertext());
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
            DecryptChunk(await ReadFromCiphertextAsync(cancellationToken).ConfigureAwait(false));
        }
        catch (Exception ex)
        {
            // Cancellation included: a cancelled read may already have consumed ciphertext.
            _failure = ExceptionDispatchInfo.Capture(ex);
            throw;
        }
    }

    /// <summary>Decrypts the <paramref name="bytesRead"/> bytes the last ciphertext read left in the buffer.</summary>
    private void DecryptChunk(int bytesRead)
    {
        _buffers.ThrowIfDisposed(this); // while the chunk was read

        var prevPlaintextLength = _plaintextLength;

        // Only the first read can come back empty: after a chunk that is not the last, the byte
        // held back from it starts the next read. Were one ever to, the tag check below refuses it.
        if (bytesRead == 0 && _counter == 0)
            throw StreamEncryption.EmptyPayload();

        var isFinal = bytesRead <= StreamEncryption.EncryptedChunkSize;
        var chunkLen = Math.Min(bytesRead, StreamEncryption.EncryptedChunkSize);

        if (chunkLen < StreamEncryption.TagSize)
            throw new AgeAuthenticationException("chunk too small for authentication tag");

        // Save the look-ahead byte before decryption (it sits just past the chunk in the buffer)
        byte savedByte = 0;
        if (!isFinal)
            savedByte = _buffers.Ciphertext[StreamEncryption.EncryptedChunkSize];

        StreamEncryption.DecryptChunk(
            _cipher, _counter, isFinal,
            _buffers.Ciphertext.AsSpan(0, chunkLen),
            _buffers.Plaintext);
        _plaintextLength = chunkLen - StreamEncryption.TagSize;
        _plaintextOffset = 0;

        // If the new chunk is smaller than the previous one, zero the residual
        // tail so stale plaintext from the prior chunk doesn't linger.
        if (prevPlaintextLength > _plaintextLength)
            CryptographicOperations.ZeroMemory(
                _buffers.Plaintext.AsSpan(_plaintextLength, prevPlaintextLength - _plaintextLength));

        if (!isFinal)
        {
            _buffers.Ciphertext[0] = savedByte;
            _hasSavedByte = true;
        }

        _counter++;

        if (!isFinal)
            return;

        // The final chunk can be empty ONLY if it's the first (and only) chunk
        if (_plaintextLength == 0 && _counter > 1)
            throw new AgeAuthenticationException("final STREAM chunk is empty but there were preceding chunks");

        _state = State.Done;
    }

    private int ReadFromCiphertext()
    {
        // _buffers.Ciphertext[0] already contains the saved byte. As in EncryptStream, the flag is
        // cleared only once the read has succeeded.
        var total = _hasSavedByte ? 1 : 0;

        total += ciphertext.ReadAtLeast(_buffers.Ciphertext.AsSpan(total, CiphertextBufferSize - total), CiphertextBufferSize - total, throwOnEndOfStream: false);
        _hasSavedByte = false;

        return total;
    }

    private async ValueTask<int> ReadFromCiphertextAsync(CancellationToken cancellationToken)
    {
        var total = _hasSavedByte ? 1 : 0;

        total += await ciphertext.ReadAtLeastAsync(
            _buffers.Ciphertext.AsMemory(total, CiphertextBufferSize - total), CiphertextBufferSize - total,
            throwOnEndOfStream: false, cancellationToken).ConfigureAwait(false);
        _hasSavedByte = false;

        return total;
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
