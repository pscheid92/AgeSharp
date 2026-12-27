using System.Buffers;
using System.Security.Cryptography;

namespace AgeSharp.Streaming;

/// <summary>
/// The two buffers a reader works in, rented from the shared pool. One read at a time has them, and
/// they go back once the reader is disposed and no read has them any more.
/// </summary>
/// <remarks>
/// A read can outlast its reader. Whoever began it stops waiting, after a timeout for example, and
/// disposes the reader while the read still waits for its source. If the buffers went back then, the
/// pool would hand them to others in the process: late data would overwrite what they keep there,
/// and a slow destination be sent it.
/// </remarks>
internal sealed class ReaderBuffers(int plaintextSize, int ciphertextSize)
{
    private const int Idle = 0;
    private const int Reading = 1;
    private const int Disposed = 2;

    private int _state = Idle;

    public byte[] Plaintext { get; } = ArrayPool<byte>.Shared.Rent(plaintextSize);

    public byte[] Ciphertext { get; } = ArrayPool<byte>.Shared.Rent(ciphertextSize);

    public bool IsDisposed => (Volatile.Read(ref _state) & Disposed) != 0;

    /// <summary>Gives the buffers to a read of <paramref name="reader"/>, which has them until it disposes the result.</summary>
    /// <exception cref="ObjectDisposedException">The reader is disposed.</exception>
    /// <exception cref="InvalidOperationException">Another read has them.</exception>
    public RunningRead BeginRead(Stream reader)
    {
        var before = Interlocked.CompareExchange(ref _state, Reading, Idle);
        ObjectDisposedException.ThrowIf((before & Disposed) != 0, reader);

        if (before == Reading)
            throw new InvalidOperationException("a read of this stream is still running: await it first");

        return new RunningRead(this);
    }

    /// <summary>For a read each time it has waited, and for every other use of <paramref name="reader"/>.</summary>
    /// <exception cref="ObjectDisposedException">The reader is disposed.</exception>
    public void ThrowIfDisposed(Stream reader) => ObjectDisposedException.ThrowIf(IsDisposed, reader);

    /// <summary>
    /// The reader is disposed. Only the first call counts: a stream may be closed and then disposed,
    /// and a buffer returned twice would be handed to two others.
    /// </summary>
    public void Dispose()
    {
        if (Interlocked.Or(ref _state, Disposed) == Idle)
            Return();
    }

    private void EndRead()
    {
        if (Interlocked.And(ref _state, ~Reading) == (Reading | Disposed))
            Return();
    }

    private void Return()
    {
        CryptographicOperations.ZeroMemory(Plaintext.AsSpan(0, plaintextSize));
        ArrayPool<byte>.Shared.Return(Plaintext);
        ArrayPool<byte>.Shared.Return(Ciphertext);
    }

    internal readonly struct RunningRead(ReaderBuffers buffers) : IDisposable
    {
        public void Dispose() => buffers.EndRead();
    }
}
