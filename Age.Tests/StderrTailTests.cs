using System.Text;
using AgeSharp;
using Xunit;

namespace Age.Tests;

/// <summary>
/// What a plugin writes to stderr is read to the end, so that the plugin never blocks on a full
/// pipe, and its last lines are kept for the error that reports its failure. Kept in a fixed
/// amount of memory: the lines used to be gathered whole by the framework's line reader, so one
/// line without an end grew the client by as much as the plugin cared to write.
/// </summary>
public class StderrTailTests
{
    // --- the bound ------------------------------------------------------------------------------

    [Fact]
    public void ALineWithoutAnEnd_IsKeptOnlyAsFarAsItIsShown()
    {
        const long flood = 64_000_000;
        var tail = new StderrTail();
        var before = GC.GetAllocatedBytesForCurrentThread();

        // The stream answers at once, so the whole drain runs here, on this thread, and what
        // this thread allocated is what the drain allocated.
        var drained = tail.DrainAsync(new Flood(flood), Encoding.UTF8, CancellationToken.None);

        var allocated = GC.GetAllocatedBytesForCurrentThread() - before;
        Assert.True(drained.IsCompletedSuccessfully);
        Assert.Equal([new string('x', StderrTail.LongestLine)], tail.Lines());
        Assert.InRange(allocated, 0, 1_000_000);
    }

    [Fact]
    public void ManyLongLines_AreEachCut_AndOnlyTheLastAreKept()
    {
        var tail = new StderrTail();
        var line = new string('y', 10_000);

        for (var i = 0; i < 1000; i++)
            tail.Append($"{i:d4}{line}\n");

        var kept = tail.Lines();
        Assert.Equal(StderrTail.MostLines, kept.Length);
        Assert.All(kept, l => Assert.Equal(StderrTail.LongestLine, l.Length));
        Assert.StartsWith("0980", kept[0], StringComparison.Ordinal);
        Assert.StartsWith("0999", kept[^1], StringComparison.Ordinal);
    }

    // A line is kept one character further than it is shown, so that it is seen to have been cut.
    [Fact]
    public void ACutLine_IsShownAsCut()
    {
        var tail = new StderrTail();
        tail.Append(new string('x', 5000) + "\nlast words\n");

        Assert.Equal(
            $"the plugin exited; plugin stderr:\n{new string('x', UntrustedText.Limit)}…\nlast words",
            PluginConnection.WithStderr("the plugin exited", tail.Lines()));
    }

    // --- where a line ends: at LF, at CR, and at the two together, as before ---------------------

    public static TheoryData<string, string[]> Lines => new()
    {
        { "", [] },
        { "one\ntwo\n", ["one", "two"] },
        { "one\r\ntwo\r\n", ["one", "two"] },
        { "one\rtwo\r", ["one", "two"] },
        { "one\n\ntwo\n", ["one", "", "two"] },
        { "one\r\n\r\ntwo\r\n", ["one", "", "two"] },
        { "one\n\rtwo\n", ["one", "", "two"] },
        { "\n", [""] },
        // The end of the output ends a line too, and a line break at the end adds no empty line.
        { "one\ntwo", ["one", "two"] },
        { "no line break at all", ["no line break at all"] },
    };

    [Theory]
    [MemberData(nameof(Lines))]
    public void LinesEndAsTheyDid(string written, string[] expected)
    {
        var whole = new StderrTail();
        whole.Append(written);
        Assert.Equal(expected, whole.Lines());

        // However the pipe cuts it up: a CR and its LF may arrive apart.
        var piecemeal = new StderrTail();

        foreach (var c in written)
            piecemeal.Append([c]);

        Assert.Equal(expected, piecemeal.Lines());
    }

    [Fact]
    public void OnlyTheLastLinesAreKept_TheUnfinishedOneAmongThem()
    {
        var tail = new StderrTail();

        for (var i = 1; i <= 25; i++)
            tail.Append($"line {i}\n");

        Assert.Equal(Enumerable.Range(6, 20).Select(i => $"line {i}"), tail.Lines());

        tail.Append("dying");

        Assert.Equal([.. Enumerable.Range(7, 19).Select(i => $"line {i}"), "dying"], tail.Lines());
    }

    // --- reading the pipe -----------------------------------------------------------------------

    [Fact]
    public async Task ACharacterOfSeveralBytes_ArrivingAByteAtATime_IsReadWhole()
    {
        var tail = new StderrTail();
        var text = "Schlüssel nicht gefunden — 🔑\nzweite Zeile\n";

        await tail.DrainAsync(new Trickle(Encoding.UTF8.GetBytes(text)), Encoding.UTF8, CancellationToken.None);

        Assert.Equal(["Schlüssel nicht gefunden — 🔑", "zweite Zeile"], tail.Lines());
    }

    // When the client is done with the plugin it closes the pipe under the drain. That ends the
    // drain; it is nobody's error, and what was read is still there.
    [Theory]
    [InlineData(typeof(IOException))]
    [InlineData(typeof(ObjectDisposedException))]
    [InlineData(typeof(OperationCanceledException))]
    public async Task APipeThatBreaksOrIsClosed_EndsTheDrainQuietly(Type failure)
    {
        var tail = new StderrTail();
        var broken = new Trickle("last words\nand then"u8.ToArray())
        {
            AtTheEnd = failure == typeof(ObjectDisposedException)
                ? new ObjectDisposedException("pipe")
                : (Exception)Activator.CreateInstance(failure)!,
        };

        await tail.DrainAsync(broken, Encoding.UTF8, CancellationToken.None);

        Assert.Equal(["last words", "and then"], tail.Lines());
    }

    [Fact]
    public async Task ACancelledDrain_Ends()
    {
        var tail = new StderrTail();
        using var cancellation = new CancellationTokenSource();
        using var silent = new Silent();

        var drained = tail.DrainAsync(silent, Encoding.UTF8, cancellation.Token);
        Assert.False(drained.IsCompleted);

        await cancellation.CancelAsync();
        await drained.WaitAsync(TimeSpan.FromSeconds(10));

        Assert.Empty(tail.Lines());
    }

    /// <summary>So many bytes of <c>x</c> and no line break, answered at once and from no memory of its own.</summary>
    private sealed class Flood(long length) : ReadOnlyStream
    {
        private long _left = length;

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            var count = (int)Math.Min(buffer.Length, _left);
            buffer.Span[..count].Fill((byte)'x');
            _left -= count;
            return new ValueTask<int>(count);
        }
    }

    /// <summary>The bytes one at a time, and then the end, or a failure in its place.</summary>
    private sealed class Trickle(byte[] bytes) : ReadOnlyStream
    {
        private int _position;

        public Exception? AtTheEnd { get; init; }

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            await Task.Yield();

            if (_position == bytes.Length)
                return AtTheEnd is null ? 0 : throw AtTheEnd;

            buffer.Span[0] = bytes[_position++];
            return 1;
        }
    }

    /// <summary>A pipe nobody writes to: a read ends only when it is cancelled.</summary>
    private sealed class Silent : ReadOnlyStream
    {
        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            await Task.Delay(Timeout.Infinite, cancellationToken);
            return 0;
        }
    }

    private abstract class ReadOnlyStream : Stream
    {
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

        public abstract override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default);

        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException("the drain reads asynchronously");
        public override void Flush() { }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }
}
