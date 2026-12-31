using System.Runtime.ExceptionServices;

namespace AgeSharp.Streaming;

/// <summary>
/// The stream a caller's function is given to write to. What it writes is completed when the
/// function returns, and only then: if it throws, its exception comes out and the end is never
/// written.
/// </summary>
/// <remarks>
/// <para>
/// Disposing does nothing. A <c>StreamWriter</c> or <c>GZipStream</c> on top disposes the stream
/// under it, and does so when its source has failed too, so being disposed says nothing about
/// whether the input is whole.
/// </para>
/// <para>
/// Fail-stop: once a write has thrown, every later write throws the same exception, and so does
/// completing, for a function that kept the failure to itself.
/// </para>
/// <para>
/// One write at a time. One that still runs when the function ends, as after a timeout, keeps the
/// buffers until it ends too: back in the shared pool, they would be handed to others in the
/// process, and a slow destination be sent what those keep there.
/// </para>
/// </remarks>
internal abstract class PushStream(Stream destination) : Stream
{
    private const int Idle = 0;
    private const int Writing = 1;
    private const int Released = 2;

    private int _state = Idle;
    private ExceptionDispatchInfo? _failure;

    protected Stream Destination { get; } = destination;

    /// <summary>Has <paramref name="write"/> write to this stream, once, and completes what it wrote if it returns.</summary>
    public void Receive(Action<Stream> write)
    {
        try
        {
            write(this);

            using var writing = StartWriting();
            Complete();
        }
        finally
        {
            Release();
        }
    }

    /// <summary>The asynchronous <see cref="Receive"/>.</summary>
    public async Task ReceiveAsync(Func<Stream, CancellationToken, Task> write, CancellationToken cancellationToken)
    {
        try
        {
            await write(this, cancellationToken).ConfigureAwait(false);

            using var writing = StartWriting();
            await CompleteAsync(cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            Release();
        }
    }

    protected abstract void WriteCore(ReadOnlySpan<byte> buffer);

    protected abstract ValueTask WriteCoreAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken);

    /// <summary>Everything has been written: writes the end.</summary>
    protected abstract void Complete();

    /// <summary>The asynchronous <see cref="Complete"/>.</summary>
    protected abstract ValueTask CompleteAsync(CancellationToken cancellationToken);

    /// <summary>Clears keys and buffers.</summary>
    protected abstract void Clear();

    public sealed override void Write(byte[] buffer, int offset, int count)
    {
        ValidateBufferArguments(buffer, offset, count);
        Write(buffer.AsSpan(offset, count));
    }

    public sealed override void Write(ReadOnlySpan<byte> buffer)
    {
        using var writing = StartWriting();

        try
        {
            WriteCore(buffer);
        }
        catch (Exception ex)
        {
            _failure = ExceptionDispatchInfo.Capture(ex);
            throw;
        }
    }

    public sealed override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
    {
        ValidateBufferArguments(buffer, offset, count);
        return WriteAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();
    }

    public sealed override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
    {
        using var writing = StartWriting();

        try
        {
            cancellationToken.ThrowIfCancellationRequested(); // the write may only fill a buffer, and not look
            await WriteCoreAsync(buffer, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            // Cancellation included: the destination may have taken part of a chunk.
            _failure = ExceptionDispatchInfo.Capture(ex);
            throw;
        }
    }

    public sealed override void Flush()
    {
        ObjectDisposedException.ThrowIf((Volatile.Read(ref _state) & Released) != 0, this);
        Destination.Flush();
    }

    public sealed override Task FlushAsync(CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf((Volatile.Read(ref _state) & Released) != 0, this);
        return Destination.FlushAsync(cancellationToken);
    }

    protected sealed override void Dispose(bool disposing) { }

    public sealed override ValueTask DisposeAsync() => ValueTask.CompletedTask;

    // For a write, and for completing: each has the buffers until it disposes the result.
    private RunningWrite StartWriting()
    {
        var before = Interlocked.CompareExchange(ref _state, Writing, Idle);
        ObjectDisposedException.ThrowIf((before & Released) != 0, this);

        // Another write would share its buffers, and completing would lose what it has yet to write.
        if (before == Writing)
        {
            _failure ??= ExceptionDispatchInfo.Capture(new InvalidOperationException(
                "a write to this stream is still running: await each one before the next, and before returning"));
            _failure.Throw();
        }

        var writing = new RunningWrite(this);

        if (_failure is not null)
        {
            writing.Dispose();
            _failure.Throw();
        }

        return writing;
    }

    // Whichever ends last, the function or a write it did not wait for, clears.
    private void FinishWriting()
    {
        if (Interlocked.And(ref _state, ~Writing) == (Writing | Released))
            Clear();
    }

    private void Release()
    {
        if (Interlocked.Or(ref _state, Released) == Idle)
            Clear();
    }

    private readonly struct RunningWrite(PushStream stream) : IDisposable
    {
        public void Dispose() => stream.FinishWriting();
    }

    public sealed override bool CanRead => false;
    public sealed override bool CanSeek => false;
    public sealed override bool CanWrite => true;
    public sealed override long Length => throw new NotSupportedException();

    public sealed override long Position
    {
        get => throw new NotSupportedException();
        set => throw new NotSupportedException();
    }

    public sealed override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    public sealed override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
    public sealed override void SetLength(long value) => throw new NotSupportedException();
}
