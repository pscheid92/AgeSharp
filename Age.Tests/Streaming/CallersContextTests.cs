using AgeSharp;
using AgeSharp.Streaming;
using Xunit;

namespace Age.Tests.Streaming;

/// <summary>
/// The library does not come back to the context it was called on. A caller that waits there for
/// one of its tasks, as a window's event handler may, would otherwise wait for itself.
/// </summary>
public class CallersContextTests
{
    private static readonly X25519Identity Alice = X25519Identity.Generate();
    private static readonly Recipients To = new(Alice.Recipient);
    private static readonly Identities With = new(Alice);
    private static readonly AgeEncryptOptions Armored = new() { Armor = true };

    // Two chunks in binary. Armor is read and written line by line, so little of it.
    private static readonly byte[] Plaintext = new byte[StreamEncryption.ChunkSize + 1];
    private static readonly byte[] Short = new byte[100];
    private static readonly byte[] Binary = To.Encrypt(Plaintext);
    private static readonly byte[] WholeChunk = To.Encrypt(new byte[StreamEncryption.ChunkSize]);
    private static readonly byte[] Text = To.Encrypt(Short, Armored);

    private static readonly Dictionary<string, Func<Pause, Task>> Ways = new()
    {
        ["EncryptAsync"] = io => To.EncryptAsync(io.Pipe(Plaintext), io.Pipe([])),
        ["EncryptAsync, armored"] = io => To.EncryptAsync(io.Pipe(Short), io.Pipe([]), Armored),
        ["EncryptAsync, written"] = io => To.EncryptAsync((writer, _) => writer.WriteAsync(Plaintext).AsTask(), io.Pipe([])),
        ["EncryptAsync, nothing written"] = io => To.EncryptAsync((_, _) => Task.CompletedTask, io.Pipe([])),
        ["EncryptAsync, written, armored"] = io => To.EncryptAsync((writer, _) => writer.WriteAsync(Short).AsTask(), io.Pipe([]), Armored),
        ["EncryptDetachedAsync"] = io => To.EncryptDetachedAsync(io.Pipe(Plaintext), io.Pipe([]), io.Pipe([])),
        ["DecryptAsync"] = io => With.DecryptAsync(io.Pipe(Binary), io.Pipe([])),
        ["DecryptAsync, a whole last chunk"] = io => With.DecryptAsync(io.Pipe(WholeChunk), io.Pipe([])),
        ["DecryptAsync, armored"] = io => With.DecryptAsync(io.Pipe(Text), io.Pipe([])),
        ["DecryptAsync, written"] = io => With.DecryptAsync((writer, _) => writer.WriteAsync(Binary).AsTask(), io.Pipe([])),
        ["DecryptAsync, written, armored"] = io => With.DecryptAsync((writer, _) => writer.WriteAsync(Text).AsTask(), io.Pipe([])),
        ["DecryptDetachedAsync"] = io => With.DecryptDetachedAsync(io.Pipe(Binary[..PayloadOffset]), io.Pipe(Binary[PayloadOffset..]), io.Pipe([])),
        ["DecryptReaderAsync, from a pipe"] = io => ReadAll(io.Pipe(Binary), io),
        ["DecryptReaderAsync, seekable"] = io => ReadAll(io.File(Binary), io),
        ["AgeHeader.ReadAsync"] = io => AgeHeader.ReadAsync(io.Pipe(Binary)).AsTask(),
        ["Armor.EncodeAsync"] = io => Armor.EncodeAsync(io.Pipe(Short), io.Pipe([])),
        ["Armor.EncodeAsync, of nothing"] = io => Armor.EncodeAsync(io.Pipe([]), io.Pipe([])),
        ["Armor.DecodeAsync"] = io => Armor.DecodeAsync(io.Pipe(Text), io.Pipe([])),
    };

    private static int PayloadOffset => (int)AgeHeader.Read(new MemoryStream(Binary)).PayloadOffset!.Value;

    public static TheoryData<string> AsynchronousWays => [.. Ways.Keys];

    // Run once for each read and write a way makes, and that one ends late: up to there it runs
    // on the caller's context, and what follows must not be sent back to it.
    [Theory]
    [MemberData(nameof(AsynchronousWays))]
    public async Task WhicheverReadOrWriteEndsLate_NothingComesBackToTheCallersContext(string way)
    {
        var at = 0;
        bool endedLate;

        do
        {
            var io = new Pause(++at);
            var context = new CallersContext();
            var before = SynchronizationContext.Current;
            Task task;

            SynchronizationContext.SetSynchronizationContext(context);

            try
            {
                task = Ways[way](io);
            }
            finally
            {
                SynchronizationContext.SetSynchronizationContext(before);
            }

            endedLate = !task.IsCompleted;
            io.End();
            await task;

            Assert.True(context.Sent == 0, $"read or write {at} was followed by {context.Sent} returns to the context");
        }
        while (endedLate);

        Assert.True(at > 1, "nothing was read or written");
    }

    private static async Task ReadAll(Stream ciphertext, Pause io)
    {
        var reader = await With.DecryptReaderAsync(ciphertext).ConfigureAwait(false);

        await using (reader.ConfigureAwait(false))
        {
            await reader.ReadExactlyAsync(new byte[10]).ConfigureAwait(false);
            await reader.CopyToAsync(io.Pipe([])).ConfigureAwait(false);
        }
    }

    /// <summary>A context that counts what is sent back to it, and runs that elsewhere.</summary>
    private sealed class CallersContext : SynchronizationContext
    {
        private int _sent;

        public int Sent => Volatile.Read(ref _sent);

        public override void Post(SendOrPostCallback d, object? state)
        {
            Interlocked.Increment(ref _sent);
            base.Post(d, state);
        }
    }

    /// <summary>Streams of which one read or write, counted over all of them, does not end before <see cref="End"/>.</summary>
    private sealed class Pause(int at)
    {
        private readonly TaskCompletionSource _ended = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private int _count;

        public Stream File(byte[] contents) => new Paused(contents, this);

        public Stream Pipe(byte[] contents) => new AsyncOnlyStream(File(contents));

        public void End() => _ended.SetResult();

        private Task Next() => ++_count == at ? _ended.Task : Task.CompletedTask;

        private sealed class Paused : MemoryStream
        {
            private readonly Pause _pause;

            public Paused(byte[] contents, Pause pause)
            {
                base.Write(contents);
                Position = 0;
                _pause = pause;
            }

            public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
            {
                await _pause.Next().ConfigureAwait(false);
                return base.Read(buffer.Span);
            }

            public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
            {
                await _pause.Next().ConfigureAwait(false);
                base.Write(buffer.Span);
            }

            public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
                ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

            public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
                WriteAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

            public override async Task FlushAsync(CancellationToken cancellationToken) =>
                await _pause.Next().ConfigureAwait(false);
        }
    }
}
