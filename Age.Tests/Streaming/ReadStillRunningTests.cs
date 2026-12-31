using System.Buffers;
using AgeSharp;
using Xunit;

namespace Age.Tests.Streaming;

/// <summary>
/// A reader that is disposed, read again or moved while a read of it still runs. Whoever began that
/// read may have stopped waiting for it, after a timeout for example, but it goes on until its source
/// or destination answers, and works in the reader's buffers until then.
/// </summary>
public class ReadStillRunningTests
{
    private const int Chunk = 64 * 1024;

    // What others keep in the buffers they rent. No run of it is in the plaintext or, but for one in 2^128, in an age file.
    private const byte Others = 0xEE;
    private static readonly byte[] RunOfOthers = [.. Enumerable.Repeat(Others, 16)];

    private static readonly X25519Identity Key = X25519Identity.Generate();
    private static readonly byte[] Plaintext = [.. Enumerable.Range(0, 3 * Chunk + 1000).Select(i => (byte)(i * 31 % 251))];
    private static readonly byte[] File = new Recipients(Key.Recipient).Encrypt(Plaintext);

    // Every reader, and what it reads. An armored file has the same one as a pipe.
    private static readonly Dictionary<string, (byte[] Source, Func<Stream, Stream> Open)> Readers = new()
    {
        ["encrypting"] = (Plaintext, source => new Recipients(Key.Recipient).EncryptReader(source)),
        ["encrypting, armored"] = (Plaintext, source => new Recipients(Key.Recipient).EncryptReader(source, new AgeEncryptOptions { Armor = true })),
        ["decrypting a file"] = (File, source => new Identities(Key).DecryptReader(source)),
        ["decrypting a pipe"] = (File, source => new Identities(Key).DecryptReader(new NonSeekableStream(source))),
    };

    // Every way to read from one. The synchronous ones run on another thread, which they block.
    private static readonly Dictionary<string, Func<Stream, Stall, Task>> Reads = new()
    {
        ["Read"] = (reader, io) => Task.Run(() =>
        {
            var buffer = new byte[2 * Chunk];
            io.Received.Write(buffer, 0, reader.ReadAtLeast(buffer, buffer.Length, throwOnEndOfStream: false));
        }),
        ["ReadAsync"] = async (reader, io) =>
        {
            var buffer = new byte[2 * Chunk];
            io.Received.Write(buffer, 0, await reader.ReadAtLeastAsync(buffer, buffer.Length, throwOnEndOfStream: false));
        },
        ["CopyTo"] = (reader, io) => Task.Run(() => reader.CopyTo(io.Destination)),
        ["CopyToAsync"] = (reader, io) => reader.CopyToAsync(io.Destination),
    };

    public static TheoryData<string, string> EveryRead
    {
        get
        {
            var rows = new TheoryData<string, string>();

            foreach (var reader in Readers.Keys)
                foreach (var read in Reads.Keys)
                    rows.Add(reader, read);

            return rows;
        }
    }

    // Once for each read of the source and write to the destination that it can be waiting for. Were
    // the buffers back in the pool, late data from the source would overwrite what others keep in
    // them, and a slow destination be sent it.
    [Theory]
    [MemberData(nameof(EveryRead))]
    public async Task ReaderDisposed_TheReadKeepsItsBuffers_AndGoesNoFurther(string reader, string read)
    {
        var at = 1;

        for (; ; at++)
        {
            var (io, stream) = Open(reader, stallAt: at);
            var running = Reads[read](stream, io);

            if (!await io.StallsIn(running))
                break;

            stream.Dispose();
            var others = RentedByOthers();
            io.Resume();
            var ended = await Record.ExceptionAsync(() => running);

            Assert.All(others, buffer => Assert.Equal(-1, buffer.AsSpan().IndexOfAnyExcept(Others)));
            Assert.Equal(-1, io.Received.ToArray().AsSpan().IndexOf(RunOfOthers));

            // A copy that had only its last write to wait for is complete.
            if (ended is null)
                Assert.Equal(Plaintext, io.Received.ToArray());
            else
                Assert.IsType<ObjectDisposedException>(ended);

            // A chunk that ends with the source takes one read more, to find the end.
            var more = io.Stalled == io.Source && io.Source.Position == io.Source.Length ? 1 : 0;
            Assert.InRange(io.Count, at, at + more);
        }

        Assert.True(at > 2, $"{read} waited {at - 1} times");
    }

    // Two reads would share the buffers, and the count of the chunks: the file could not be decrypted, and
    // two of its chunks could be encrypted under one nonce. A read whose position is moved would give
    // plaintext from another place. The first goes on as if nothing had happened.
    [Theory]
    [MemberData(nameof(EveryRead))]
    public async Task ReadAgainOrMoved_IsRefused(string reader, string read)
    {
        var encrypting = reader.StartsWith("encrypting", StringComparison.Ordinal);

        for (var at = 1; ; at++)
        {
            var (io, stream) = Open(reader, stallAt: at);
            using var _ = stream;
            var running = Reads[read](stream, io);

            if (!await io.StallsIn(running))
                break;

            // Stream's own copy, which the encrypting readers have, does not read while it writes.
            if (io.Stalled == io.Source || !encrypting)
            {
                foreach (var another in Reads.Values)
                {
                    var ex = await Assert.ThrowsAsync<InvalidOperationException>(() => another(stream, new Stall([])));
                    Assert.Equal("a read of this stream is still running: await it first", ex.Message);
                }

                if (stream.CanSeek)
                {
                    Assert.InRange(stream.Position, 0, Plaintext.Length); // a progress bar asks for it
                    Assert.Throws<InvalidOperationException>(() => stream.Position = Chunk + 1);
                    Assert.Throws<InvalidOperationException>(() => stream.Seek(Chunk + 1, SeekOrigin.Begin));
                }
            }

            io.Resume();
            await running;
            stream.CopyTo(io.Received);

            var received = io.Received.ToArray();
            Assert.Equal(Plaintext, encrypting ? new Identities(Key).Decrypt(received) : received);
        }
    }

    private static (Stall Io, Stream Reader) Open(string reader, int stallAt)
    {
        var (contents, open) = Readers[reader];
        var io = new Stall(contents);
        var stream = open(io.Source);
        io.At(stallAt);
        return (io, stream);
    }

    // The pool serves the thread that returned a buffer first, so this has to run on the one that disposed the reader.
    private static List<byte[]> RentedByOthers()
    {
        var rented = new List<byte[]>();

        for (var i = 0; i < 4; i++)
            foreach (var size in (int[])[Chunk, Chunk + 1])
                rented.Add(ArrayPool<byte>.Shared.Rent(size));

        foreach (var buffer in rented)
            Array.Fill(buffer, Others);

        return rented;
    }

    /// <summary>
    /// A source and a destination of which one read or write, counted over both, does not end before
    /// <see cref="Resume"/>. Only then does it touch the buffer it was given, as late data would.
    /// </summary>
    private sealed class Stall
    {
        private readonly TaskCompletionSource _stalled = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly TaskCompletionSource _resumed = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private int _at;

        public Stall(byte[] contents)
        {
            Source = new Slow(this, new MemoryStream(contents));
            Destination = new Slow(this, Received);
        }

        public Stream Source { get; }
        public Stream Destination { get; }
        public MemoryStream Received { get; } = new();

        /// <summary>The reads and writes begun since <see cref="At"/>.</summary>
        public int Count { get; private set; }

        /// <summary>The one of the two that does not answer.</summary>
        public Stream? Stalled { get; private set; }

        public void At(int at) => (Count, _at) = (0, at);

        /// <summary>True once <paramref name="read"/> waits for that read or write, false if it ends without.</summary>
        public async Task<bool> StallsIn(Task read) => await Task.WhenAny(_stalled.Task, read) == _stalled.Task;

        public void Resume() => _resumed.SetResult();

        private Task Begin(Stream stream)
        {
            if (++Count != _at)
                return Task.CompletedTask;

            Stalled = stream;
            _stalled.SetResult();
            return _resumed.Task;
        }

        private sealed class Slow(Stall stall, MemoryStream contents) : Stream
        {
            public override int Read(Span<byte> buffer)
            {
                stall.Begin(this).Wait();
                return contents.Read(buffer);
            }

            public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
            {
                await stall.Begin(this).ConfigureAwait(false);
                return contents.Read(buffer.Span);
            }

            public override void Write(ReadOnlySpan<byte> buffer)
            {
                stall.Begin(this).Wait();
                contents.Write(buffer);
            }

            public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
            {
                await stall.Begin(this).ConfigureAwait(false);
                contents.Write(buffer.Span);
            }

            public override int Read(byte[] buffer, int offset, int count) => Read(buffer.AsSpan(offset, count));
            public override void Write(byte[] buffer, int offset, int count) => Write(buffer.AsSpan(offset, count));

            public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
                ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

            public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
                WriteAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

            public override bool CanRead => true;
            public override bool CanSeek => true;
            public override bool CanWrite => true;
            public override long Length => contents.Length;
            public override long Position { get => contents.Position; set => contents.Position = value; }
            public override long Seek(long offset, SeekOrigin origin) => contents.Seek(offset, origin);
            public override void SetLength(long value) => throw new NotSupportedException();
            public override void Flush() { }
        }
    }
}
