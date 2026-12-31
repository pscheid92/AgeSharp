using System.Security.Cryptography;
using System.Text;
using AgeSharp.Internal;

namespace AgeSharp.Format.Headers;

/// <summary>
/// Splits header bytes into lines, fed one byte at a time and never touching a stream: what a
/// header line may contain, how large the header may grow, where it ends, and the raw bytes the
/// MAC covers. Where the bytes come from (a synchronous read, an asynchronous one) is the
/// reader's business.
/// </summary>
/// <remarks>
/// The plugin protocol's lines are split by the same rules (<see cref="ForStanzasAlone"/>),
/// without the two things that belong to a header: no bytes are kept, since nothing is MAC'd and
/// a line may hold a file key, and no total applies, since a session has no fixed length.
/// </remarks>
internal sealed class HeaderLineFramer
{
    // Cleared when it is given up, and when its line is taken or refused, not only emptied: in the
    // plugin protocol a line may be a file key.
    private byte[] _line = new byte[128];
    private int _length;
    private readonly MemoryStream? _raw;
    private readonly int _maxHeaderBytes;

    public HeaderLineFramer(int maxHeaderBytes = AgeLimits.MaxHeaderBytes)
    {
        _maxHeaderBytes = maxHeaderBytes;
        _raw = new MemoryStream();
    }

    private HeaderLineFramer()
    {
    }

    /// <summary>A framer for lines that are not a header's: nothing recorded, no total.</summary>
    public static HeaderLineFramer ForStanzasAlone() => new();

    /// <summary>Every byte fed so far, line endings included: what the MAC is computed over.</summary>
    public ReadOnlySpan<byte> RawBytes =>
        _raw is null ? default : _raw.GetBuffer().AsSpan(0, (int)_raw.Length);

    /// <summary>Takes the next byte, and returns the line it completes, without its LF, or null.</summary>
    /// <exception cref="AgeFormatException">
    /// The byte is a CR or not ASCII, or the header would exceed its bound (<see cref="AgeDecryptOptions.MaxHeaderBytes"/>).
    /// As in go-age, a line has no bound of its own beyond the header's.
    /// </exception>
    public string? Feed(byte b)
    {
        if (_raw is not null)
        {
            if (_raw.Length >= _maxHeaderBytes)
                throw Refused($"header exceeds {_maxHeaderBytes} bytes");

            _raw.WriteByte(b);
        }

        if (b == (byte)'\n')
        {
            var line = Encoding.ASCII.GetString(_line, 0, _length);
            Forget();
            return line;
        }

        switch (b)
        {
            case (byte)'\r':
                throw Refused("CR characters are not allowed");
            case > 127:
                throw Refused($"non-ASCII byte 0x{b:X2} in header");
        }

        if (_length == _line.Length)
            Grow();

        _line[_length++] = b;
        return null;
    }

    private void Grow()
    {
        var larger = new byte[2 * _line.Length];
        _line.CopyTo(larger, 0);
        CryptographicOperations.ZeroMemory(_line);
        _line = larger;
    }

    /// <summary>Clears the line collected so far, for whoever refuses it before it ends.</summary>
    public void Forget()
    {
        CryptographicOperations.ZeroMemory(_line);
        _length = 0;
    }

    /// <summary>Ends the input: null at a line boundary.</summary>
    /// <exception cref="AgeFormatException">The input ended partway through a line.</exception>
    public string? FinishAtEnd() =>
        _length == 0 ? null : throw Refused("unexpected end of stream (no trailing newline)");

    /// <summary>
    /// Whether <paramref name="line"/>, the one just taken, ends the header, for whoever collects
    /// a header before parsing it. The MAC line does, the first that starts with <c>---</c>:
    /// stanza lines start with <c>-&gt; </c>, and body lines are base64. So does a first line, with
    /// nothing before it, that is not the version line: the file is refused for it, whatever follows.
    /// </summary>
    public bool HeaderEndsWith(string line) =>
        line.StartsWith("---", StringComparison.Ordinal)
        || (line != VersionLine.V1 && RawBytes.Length == line.Length + 1);

    // The rule a line breaks is what is wrong with a header, unless it does not even start as one:
    // then the input is something else, and that is what is said. Of lines that are not a header's
    // no bytes are kept, so for them it is always the rule.
    private AgeFormatException Refused(string brokenRule)
    {
        Forget();
        return VersionLine.RefusedUnfinished(RawBytes) ?? new AgeFormatException(brokenRule);
    }
}
