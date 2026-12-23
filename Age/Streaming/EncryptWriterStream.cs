using System.Buffers;
using System.Security.Cryptography;
using AgeSharp.Crypto.Aead;
using AgeSharp.Format.Armor;

namespace AgeSharp.Streaming;

/// <summary>
/// The push half of encryption: plaintext written to it reaches the destination as an age file.
/// The header goes out with the first write, and a full chunk is held back until more plaintext
/// proves it is not the last, so that completing can mark the true final chunk.
/// </summary>
/// <remarks>
/// A failed write may have consumed plaintext the destination never received, so carrying on
/// after one would produce a file without it.
/// </remarks>
internal sealed class EncryptWriterStream(byte[] headerBytes, byte[] payloadNonce, PayloadKey payloadKey, Stream destination, ArmorWriterStream? armor)
    : PushStream((Stream?)armor ?? destination)
{
    private readonly byte[] _preamble = [.. headerBytes, .. payloadNonce];
    private readonly IAeadCipher _cipher = payloadKey.Cipher;
    private readonly byte[] _plaintext = ArrayPool<byte>.Shared.Rent(StreamEncryption.ChunkSize);
    private readonly byte[] _ciphertext = ArrayPool<byte>.Shared.Rent(StreamEncryption.EncryptedChunkSize);
    private int _length;
    private long _counter;
    private bool _preambleWritten;

    protected override void WriteCore(ReadOnlySpan<byte> buffer)
    {
        if (!_preambleWritten)
        {
            _preambleWritten = true;
            Destination.Write(_preamble);
        }

        while (!buffer.IsEmpty)
        {
            // A full chunk with more plaintext after it is not the last.
            if (_length == StreamEncryption.ChunkSize)
                Destination.Write(_ciphertext, 0, EncryptChunk(isFinal: false));

            buffer = Take(buffer);
        }
    }

    protected override async ValueTask WriteCoreAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken)
    {
        if (!_preambleWritten)
        {
            _preambleWritten = true;
            await Destination.WriteAsync(_preamble, cancellationToken).ConfigureAwait(false);
        }

        while (!buffer.IsEmpty)
        {
            if (_length == StreamEncryption.ChunkSize)
                await Destination.WriteAsync(_ciphertext.AsMemory(0, EncryptChunk(isFinal: false)), cancellationToken).ConfigureAwait(false);

            var rest = Take(buffer.Span);
            buffer = buffer[(buffer.Length - rest.Length)..];
        }
    }

    private ReadOnlySpan<byte> Take(ReadOnlySpan<byte> buffer)
    {
        var take = Math.Min(StreamEncryption.ChunkSize - _length, buffer.Length);
        buffer[..take].CopyTo(_plaintext.AsSpan(_length));
        _length += take;
        return buffer[take..];
    }

    // Encrypts the held plaintext into _ciphertext and returns its length.
    private int EncryptChunk(bool isFinal)
    {
        StreamEncryption.EncryptChunk(_cipher, _counter, isFinal, _plaintext.AsSpan(0, _length), _ciphertext);
        var length = _length + StreamEncryption.TagSize;
        _counter++;
        _length = 0;
        return length;
    }

    // The final chunk, then the end marker if armored.
    protected override void Complete()
    {
        if (!_preambleWritten)
            Destination.Write(_preamble);

        Destination.Write(_ciphertext, 0, EncryptChunk(isFinal: true));
        armor?.Finish();
    }

    protected override async ValueTask CompleteAsync(CancellationToken cancellationToken)
    {
        if (!_preambleWritten)
            await Destination.WriteAsync(_preamble, cancellationToken).ConfigureAwait(false);

        await Destination.WriteAsync(_ciphertext.AsMemory(0, EncryptChunk(isFinal: true)), cancellationToken).ConfigureAwait(false);

        if (armor is not null)
            await armor.FinishAsync(cancellationToken).ConfigureAwait(false);
    }

    protected override void Clear()
    {
        armor?.Dispose();
        payloadKey.Dispose();
        CryptographicOperations.ZeroMemory(_plaintext.AsSpan(0, StreamEncryption.ChunkSize));
        ArrayPool<byte>.Shared.Return(_plaintext);
        ArrayPool<byte>.Shared.Return(_ciphertext);
    }
}
