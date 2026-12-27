using System.Buffers;
using System.Security.Cryptography;
using AgeSharp;
using Xunit;

namespace Age.Tests.Streaming;

/// <summary>
/// A function that is given a stream to write to, and ends while a write of it still runs. It may
/// have stopped waiting for that write, after a timeout for example, but the write goes on until the
/// destination answers, and works in the stream's buffers until then.
/// </summary>
public class WriteStillRunningTests
{
    private const int Chunk = 64 * 1024;

    // What others keep in the buffers they rent. No run of it is in the plaintext or in an age file, but for one in 2^100.
    private const byte Others = 0xEE;
    private static readonly byte[] RunOfOthers = [.. Enumerable.Repeat(Others, 16)];

    private static readonly X25519Identity Key = X25519Identity.Generate();
    private static readonly byte[] Plaintext = RandomNumberGenerator.GetBytes(3 * Chunk + 1000);
    private static readonly byte[] File = new Recipients(Key.Recipient).Encrypt(Plaintext);

    // Every stream that a function writes to, and what is written to it.
    private static readonly Dictionary<string, (byte[] Input, Action<Action<Stream>, Stream> Run)> Streams = new()
    {
        ["encrypting"] = (Plaintext, (write, destination) => new Recipients(Key.Recipient).Encrypt(write, destination)),
        ["encrypting, armored"] = (Plaintext, (write, destination) => new Recipients(Key.Recipient).Encrypt(write, destination, new AgeEncryptOptions { Armor = true })),
        ["decrypting"] = (File, (write, destination) => new Identities(Key).Decrypt(write, destination)),
        ["encrypting asynchronously"] = (Plaintext, (write, destination) => new Recipients(Key.Recipient).EncryptAsync(Async(write), destination).GetAwaiter().GetResult()),
        ["decrypting asynchronously"] = (File, (write, destination) => new Identities(Key).DecryptAsync(Async(write), destination).GetAwaiter().GetResult()),
    };

    // Both ways to write to one. The synchronous one runs on another thread, which it blocks.
    private static readonly Dictionary<string, Func<Stream, byte[], Task>> Writes = new()
    {
        ["Write"] = (stream, data) => Task.Run(() => stream.Write(data)),
        ["WriteAsync"] = (stream, data) => stream.WriteAsync(data).AsTask(),
    };

    public static TheoryData<string, string> EveryWrite
    {
        get
        {
            var rows = new TheoryData<string, string>();

            foreach (var stream in Streams.Keys)
                foreach (var write in Writes.Keys)
                    rows.Add(stream, write);

            return rows;
        }
    }

    // Once for each write to the destination that it can be waiting for, up to a few chunks' worth of armor lines.
    [Theory]
    [MemberData(nameof(EveryWrite))]
    public async Task TheFunctionGaveUp_TheWriteKeepsItsBuffers_AndClearsThem(string stream, string write)
    {
        var (input, run) = Streams[stream];
        var at = 1;

        for (; at <= 20; at++)
        {
            var destination = new Stalling(at);
            Task? running = null;

            Assert.Throws<TimeoutException>(() => run(writer =>
            {
                running = Writes[write](writer, input);
                destination.WaitUntilItStalls(running);
                throw new TimeoutException();
            }, destination));

            // On the thread that would have returned the buffers: the pool serves it with them first.
            var others = RentedByOthers();

            if (!destination.HasStalled)
                break;

            destination.Resume();
            await running!;

            Assert.All(others, buffer => Assert.Equal(-1, buffer.AsSpan().IndexOfAnyExcept(Others)));
            Assert.Equal(-1, destination.Received.ToArray().AsSpan().IndexOf(RunOfOthers));

            // A rented array may be longer, and the pool does not clear new ones: past a chunk, they can
            // hold what is left of any dead object, another test's output among them.
            foreach (var buffer in destination.WrittenFrom)
                for (var chunk = 0; chunk < Plaintext.Length; chunk += Chunk)
                    Assert.Equal(-1, buffer.AsSpan(0, Math.Min(buffer.Length, Chunk)).IndexOf(Plaintext.AsSpan(chunk, 16)));
        }

        Assert.True(at > 2, $"{write} waited {at - 1} times");
    }

    // What it has yet to write would be missing from a file that is complete.
    [Theory]
    [MemberData(nameof(EveryWrite))]
    public async Task TheFunctionReturned_IsRefused(string stream, string write)
    {
        var (input, run) = Streams[stream];
        var destination = new Stalling(at: 2);
        Task? running = null;

        var ex = Assert.Throws<InvalidOperationException>(() => run(writer =>
        {
            running = Writes[write](writer, input);
            destination.WaitUntilItStalls(running);
        }, destination));

        Assert.StartsWith("a write to this stream is still running", ex.Message, StringComparison.Ordinal);
        destination.Resume();
        await running!;
    }

    // It would share the buffers. The function hides that it was refused, so completing the file is too.
    [Theory]
    [MemberData(nameof(EveryWrite))]
    public void AnotherWriteMeanwhile_IsRefused(string stream, string write)
    {
        var (input, run) = Streams[stream];
        var destination = new Stalling(at: 2);
        var refusals = new List<Exception?>();

        var ex = Assert.Throws<InvalidOperationException>(() => run(writer =>
        {
            var running = Writes[write](writer, input);
            destination.WaitUntilItStalls(running);

            foreach (var another in Writes.Values)
                refusals.Add(Record.ExceptionAsync(() => another(writer, [1])).GetAwaiter().GetResult());

            destination.Resume();
            running.GetAwaiter().GetResult();
        }, destination));

        Assert.All(refusals, refusal => Assert.Same(ex, refusal));
    }

    private static Func<Stream, CancellationToken, Task> Async(Action<Stream> write) => (stream, _) =>
    {
        write(stream);
        return Task.CompletedTask;
    };

    private static List<byte[]> RentedByOthers()
    {
        var rented = new List<byte[]>();

        for (var i = 0; i < 4; i++)
            foreach (var size in (int[])[Chunk, Chunk + 100])
                rented.Add(ArrayPool<byte>.Shared.Rent(size));

        foreach (var buffer in rented)
            Array.Fill(buffer, Others);

        return rented;
    }

    /// <summary>A destination of which one write does not end before <see cref="Resume"/>, and only then takes what it was given.</summary>
    private sealed class Stalling(int at) : MemoryStream
    {
        private readonly TaskCompletionSource _stalled = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly TaskCompletionSource _resumed = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private int _count;

        public MemoryStream Received { get; } = new();

        /// <summary>The arrays it was given to write from, where it can see them.</summary>
        public List<byte[]> WrittenFrom { get; } = [];

        public bool HasStalled => _stalled.Task.IsCompleted;

        public void WaitUntilItStalls(Task write) => Task.WaitAny(_stalled.Task, write);

        public void Resume() => _resumed.SetResult();

        private Task Begin()
        {
            if (++_count != at)
                return Task.CompletedTask;

            _stalled.SetResult();
            return _resumed.Task;
        }

        public override void Write(byte[] buffer, int offset, int count)
        {
            WrittenFrom.Add(buffer);
            Write(buffer.AsSpan(offset, count));
        }

        public override void Write(ReadOnlySpan<byte> buffer)
        {
            Begin().Wait();
            Received.Write(buffer);
        }

        public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            if (System.Runtime.InteropServices.MemoryMarshal.TryGetArray(buffer, out var array))
                WrittenFrom.Add(array.Array!);

            await Begin().ConfigureAwait(false);
            Received.Write(buffer.Span);
        }
    }
}
