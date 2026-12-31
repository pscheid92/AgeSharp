using System.Runtime.ExceptionServices;
using AgeSharp.Crypto.Aead;

namespace AgeSharp.Streaming;

internal sealed class EncryptStream(byte[] headerBytes, byte[] payloadNonce, PayloadKey payloadKey, Stream plaintext) : Stream
{
    private const int PlaintextBufferSize = StreamEncryption.ChunkSize + 1;
    private const int CiphertextBufferSize = StreamEncryption.EncryptedChunkSize;

    private ExceptionDispatchInfo? _failure;
    private readonly byte[] _preamble = [..headerBytes, ..payloadNonce];
    private int _preambleOffset;

    private readonly ReaderBuffers _buffers = new(PlaintextBufferSize, CiphertextBufferSize);
    private readonly IAeadCipher _cipher = payloadKey.Cipher;
    private int _chunkLength;
    private int _chunkOffset;
    private long _counter;
    private bool _emittedFinal;
    private bool _pendingByte;

    public override bool CanRead => !_buffers.IsDisposed;
    public override bool CanSeek => false;
    public override bool CanWrite => false;
    public override long Length => throw new NotSupportedException();

    public override long Position
    {
        get => throw new NotSupportedException();
        set => throw new NotSupportedException();
    }

    public override int Read(byte[] buffer, int offset, int count)
    {
        ValidateBufferArguments(buffer, offset, count);
        return Read(buffer.AsSpan(offset, count));
    }

    // What is ready, or else a chunk, as go-age reads: the next one may be long in coming.
    public override int Read(Span<byte> buffer)
    {
        using var reading = _buffers.BeginRead(this);
        ThrowIfFailed();

        try
        {
            if (NeedsAChunk(buffer.Length))
                EncryptChunk(ReadPlaintext());

            return EmitReady(buffer);
        }
        catch (Exception ex)
        {
            _failure = ExceptionDispatchInfo.Capture(ex);
            throw;
        }
    }

    public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
    {
        ValidateBufferArguments(buffer, offset, count);
        return ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();
    }

    // The same steps as Read, with the plaintext read awaited: the only I/O this stream does.
    public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        using var reading = _buffers.BeginRead(this);
        ThrowIfFailed();
        cancellationToken.ThrowIfCancellationRequested(); // before anything is read, so the stream can be read on

        try
        {
            if (NeedsAChunk(buffer.Length))
                EncryptChunk(await ReadPlaintextAsync(cancellationToken).ConfigureAwait(false));

            return EmitReady(buffer.Span);
        }
        catch (Exception ex)
        {
            _failure = ExceptionDispatchInfo.Capture(ex);
            throw;
        }
    }

    /// <summary>Whether <paramref name="count"/> bytes, or all that are left, can be read without reading plaintext.</summary>
    public bool HasReady(int count) => _emittedFinal || Ready >= count;

    private int Ready => _preamble.Length - _preambleOffset + _chunkLength - _chunkOffset;

    private bool NeedsAChunk(int wanted) => wanted > 0 && !HasReady(1);

    // A failed read has already consumed the look-ahead byte. Carrying on would encrypt the
    // plaintext without it, and the result would still authenticate — so fail every read.
    private void ThrowIfFailed() => _failure?.Throw();

    // Copies out what is already encrypted, the header and nonce first, without reading
    // plaintext. Stops when the buffer is full or the next chunk has to be read.
    private int EmitReady(Span<byte> dest)
    {
        var total = EmitBuffer(_preamble, ref _preambleOffset, dest);

        if (_preambleOffset == _preamble.Length)
            total += EmitBuffer(_buffers.Ciphertext.AsSpan(0, _chunkLength), ref _chunkOffset, dest[total..]);

        return total;
    }

    // bytesRead counts the look-ahead byte: ChunkSize + 1 means another chunk follows.
    private void EncryptChunk(int bytesRead)
    {
        _buffers.ThrowIfDisposed(this); // while the plaintext was read

        var isFinal = bytesRead <= StreamEncryption.ChunkSize;
        var chunkLen = Math.Min(bytesRead, StreamEncryption.ChunkSize);

        StreamEncryption.EncryptChunk(
            _cipher, _counter, isFinal,
            _buffers.Plaintext.AsSpan(0, chunkLen),
            _buffers.Ciphertext);
        _chunkLength = chunkLen + StreamEncryption.TagSize;
        _chunkOffset = 0;
        _counter++;

        if (isFinal)
        {
            _emittedFinal = true;
        }
        else
        {
            _buffers.Plaintext[0] = _buffers.Plaintext[StreamEncryption.ChunkSize];
            _pendingByte = true;
        }
    }

    private static int EmitBuffer(ReadOnlySpan<byte> source, ref int sourceOffset, Span<byte> dest)
    {
        var available = source.Length - sourceOffset;
        var toCopy = Math.Min(available, dest.Length);

        source.Slice(sourceOffset, toCopy).CopyTo(dest);
        sourceOffset += toCopy;

        return toCopy;
    }

    // Reads ChunkSize + 1 bytes, the extra one detecting the end. _buffers.Plaintext[0] already
    // holds the pending byte; the flag is cleared only once the read has succeeded, so a throw
    // leaves it describing the buffer truthfully.
    private int ReadPlaintext()
    {
        var pending = _pendingByte ? 1 : 0;
        var read = plaintext.ReadAtLeast(_buffers.Plaintext.AsSpan(pending, PlaintextBufferSize - pending), PlaintextBufferSize - pending, throwOnEndOfStream: false);
        _pendingByte = false;
        return pending + read;
    }

    private async ValueTask<int> ReadPlaintextAsync(CancellationToken cancellationToken)
    {
        var pending = _pendingByte ? 1 : 0;
        var read = await plaintext.ReadAtLeastAsync(_buffers.Plaintext.AsMemory(pending, PlaintextBufferSize - pending), PlaintextBufferSize - pending, throwOnEndOfStream: false, cancellationToken).ConfigureAwait(false);
        _pendingByte = false;
        return pending + read;
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            _buffers.Dispose();
            payloadKey.Dispose();
        }

        base.Dispose(disposing);
    }

    public override void Flush()
    {
    }

    public override long Seek(long offset, SeekOrigin origin) =>
        throw new NotSupportedException();

    public override void SetLength(long value) =>
        throw new NotSupportedException();

    public override void Write(byte[] buffer, int offset, int count) =>
        throw new NotSupportedException();
}
