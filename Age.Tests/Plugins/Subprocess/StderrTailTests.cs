using System.Text;
using AgeSharp;
using AgeSharp.Internal;
using AgeSharp.Plugins.Protocol;
using Xunit;

namespace Age.Tests.Plugins.Subprocess;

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

        // The drain runs here, on this thread, so what this thread allocated is what the
        // drain allocated.
        tail.Drain(new Flood(flood), Encoding.UTF8);

        var allocated = GC.GetAllocatedBytesForCurrentThread() - before;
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
    public void ACharacterOfSeveralBytes_ArrivingAByteAtATime_IsReadWhole()
    {
        var tail = new StderrTail();
        var text = "Schlüssel nicht gefunden — 🔑\nzweite Zeile\n";

        tail.Drain(new Trickle(Encoding.UTF8.GetBytes(text)), Encoding.UTF8);

        Assert.Equal(["Schlüssel nicht gefunden — 🔑", "zweite Zeile"], tail.Lines());
    }

    // The drain runs on a thread of its own, where an exception that got out would end the
    // process. So a pipe that breaks ends the drain, whatever it breaks with; it is nobody's
    // error, and what was read is still there.
    [Theory]
    [InlineData(typeof(IOException))]
    [InlineData(typeof(ObjectDisposedException))]
    [InlineData(typeof(InvalidOperationException))]
    public void APipeThatBreaks_EndsTheDrainQuietly(Type failure)
    {
        var tail = new StderrTail();
        var broken = new Trickle("last words\nand then"u8.ToArray())
        {
            AtTheEnd = failure == typeof(ObjectDisposedException)
                ? new ObjectDisposedException("pipe")
                : (Exception)Activator.CreateInstance(failure)!,
        };

        tail.Drain(broken, Encoding.UTF8);

        Assert.Equal(["last words", "and then"], tail.Lines());
    }

    // The pipe is the drain's to close, and nobody else's: closing it from another thread
    // waits for the read that is under way, for as long as something holds stderr open.
    [Theory]
    [InlineData(false, false)]
    [InlineData(true, false)]
    [InlineData(false, true)]
    public void TheDrainClosesThePipe_HoweverItEnds(bool breaks, bool closingFails)
    {
        var tail = new StderrTail();
        var pipe = new Trickle("last words\n"u8.ToArray())
        {
            AtTheEnd = breaks ? new IOException("broken pipe") : null,
            OnClose = closingFails ? new IOException("close failed") : null,
        };

        tail.Drain(pipe, Encoding.UTF8);

        Assert.True(pipe.Closed);
        Assert.Equal(["last words"], tail.Lines());
    }

    // When the client is done with the plugin, something the plugin started may still hold
    // stderr open. The drain then ends at the next thing it reads, not at the end of stderr.
    [Fact]
    public void AStoppedDrain_EndsAtTheNextThingItReads()
    {
        var tail = new StderrTail();
        var endless = new Endless { DuringTheThirdRead = tail.Stop };

        tail.Drain(endless, Encoding.UTF8);

        Assert.Equal(3, endless.Reads);
        Assert.True(endless.Closed);
    }

    /// <summary>So many bytes of <c>x</c> and no line break, answered at once and from no memory of its own.</summary>
    private sealed class Flood(long length) : ReadOnlyStream
    {
        private long _left = length;

        public override int Read(Span<byte> buffer)
        {
            var count = (int)Math.Min(buffer.Length, _left);
            buffer[..count].Fill((byte)'x');
            _left -= count;
            return count;
        }
    }

    /// <summary>The bytes one at a time, and then the end, or a failure in its place.</summary>
    private sealed class Trickle(byte[] bytes) : ReadOnlyStream
    {
        private int _position;

        public Exception? AtTheEnd { get; init; }

        public override int Read(Span<byte> buffer)
        {
            if (_position == bytes.Length)
                return AtTheEnd is null ? 0 : throw AtTheEnd;

            buffer[0] = bytes[_position++];
            return 1;
        }
    }

    /// <summary>A pipe something writes to for ever.</summary>
    private sealed class Endless : ReadOnlyStream
    {
        public int Reads { get; private set; }
        public Action? DuringTheThirdRead { get; init; }

        public override int Read(Span<byte> buffer)
        {
            if (++Reads == 3)
                DuringTheThirdRead?.Invoke();

            buffer[0] = (byte)'.';
            return 1;
        }
    }

    private abstract class ReadOnlyStream : Stream
    {
        public bool Closed { get; private set; }
        public Exception? OnClose { get; init; }

        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

        public abstract override int Read(Span<byte> buffer);

        public override int Read(byte[] buffer, int offset, int count) => Read(buffer.AsSpan(offset, count));
        public override void Flush() { }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        protected override void Dispose(bool disposing)
        {
            Closed = true;

            if (OnClose is not null)
                throw OnClose;
        }
    }
}
