using System.Text;
using AgeSharp.Internal;

namespace AgeSharp.Plugins.Protocol;

/// <summary>
/// The last lines a plugin wrote to stderr, for the error that reports its failure: when a
/// plugin dies, they are the only account of why.
/// </summary>
/// <remarks>
/// stderr has to be read to its end whatever is in it, or the plugin blocks once the pipe is
/// full. What is read is the plugin's to choose, so it is kept in a fixed amount of memory: so
/// many lines, each as far as an error shows it. The rest is read and dropped, as go-age drops
/// all of it.
/// </remarks>
internal sealed class StderrTail
{
    /// <summary>How many lines are kept.</summary>
    public const int MostLines = 20;

    /// <summary>
    /// How much of a line is kept: one character more than an error shows, so that a line
    /// which was cut is shown as cut.
    /// </summary>
    public const int LongestLine = UntrustedText.Limit + 1;

    private readonly Lock _lock = new();
    private readonly Queue<string> _lines = new();

    // The line being written: its first characters, and whether the last character was a CR,
    // whose LF, if one follows, belongs to the same line break.
    private readonly char[] _line = new char[LongestLine];
    private int _kept;
    private bool _afterCarriageReturn;

    private volatile bool _stopped;

    /// <summary>
    /// Reads the plugin's stderr to its end, keeping the last lines, and closes it. It blocks
    /// the thread it is called on for as long as stderr is open.
    /// </summary>
    /// <remarks>
    /// Read with plain blocking reads, on a thread of the caller's that does nothing else. An
    /// asynchronous read is finished by the thread pool, and a pool with no thread free finishes
    /// it too late for the error that wanted the lines.
    /// <para>
    /// A blocking read cannot be ended from outside: closing the pipe under it waits for the
    /// read. So the pipe is closed here and nowhere else, when the read comes back: at the end
    /// of stderr, or at the first thing read after <see cref="Stop"/>.
    /// </para>
    /// <para>
    /// Bytes, decoded here: a read of the pipe returns as soon as the plugin has written
    /// anything, and the decoder carries a character that arrives in two reads.
    /// </para>
    /// </remarks>
    public void Drain(Stream stderr, Encoding encoding)
    {
        try
        {
            var bytes = new byte[4096];
            var chars = new char[encoding.GetMaxCharCount(bytes.Length)];
            var decoder = encoding.GetDecoder();

            while (!_stopped)
            {
                var read = stderr.Read(bytes);

                if (read == 0)
                    return;

                Append(chars.AsSpan(0, decoder.GetChars(bytes, 0, read, chars, 0, flush: false)));
            }
        }
        catch
        {
            // The pipe broke: what was read is what there is. Whatever the failure, it ends
            // here, as an exception that leaves a thread of its own takes the process with it.
        }
        finally
        {
            try
            {
                stderr.Dispose();
            }
            catch
            {
                // As above.
            }
        }
    }

    /// <summary>
    /// The client is done with the plugin: the drain ends at the next thing it reads rather
    /// than at the end of stderr. That may be late: something the plugin started may hold
    /// stderr open and say nothing.
    /// </summary>
    public void Stop() => _stopped = true;

    /// <summary>Takes in what the plugin wrote next. A line ends at LF, at CR, or at the two together.</summary>
    public void Append(ReadOnlySpan<char> text)
    {
        lock (_lock)
        {
            foreach (var c in text)
            {
                var afterCarriageReturn = _afterCarriageReturn;
                _afterCarriageReturn = c == '\r';

                switch (c)
                {
                    case '\n' when afterCarriageReturn:
                        break;
                    case '\n' or '\r':
                        _lines.Enqueue(new string(_line, 0, _kept));
                        _kept = 0;

                        if (_lines.Count > MostLines)
                            _lines.Dequeue();

                        break;
                    default:
                        if (_kept < LongestLine)
                            _line[_kept++] = c;

                        break;
                }
            }
        }
    }

    /// <summary>
    /// The last lines, oldest first. A line the plugin has not ended is the last of them: a
    /// plugin's last words need not end in a line break.
    /// </summary>
    public string[] Lines()
    {
        lock (_lock)
        {
            if (_kept == 0)
                return [.. _lines];

            return [.. _lines.Skip(_lines.Count - (MostLines - 1)), new string(_line, 0, _kept)];
        }
    }
}
