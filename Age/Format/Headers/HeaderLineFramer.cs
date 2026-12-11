using System.Runtime.InteropServices;
using System.Text;
using AgeSharp.Internal;

namespace AgeSharp.Format.Headers;

/// <summary>
/// Splits header bytes into lines, fed one byte at a time and never touching a stream: what a
/// header line may contain, how large the header may grow, and the raw bytes the MAC covers.
/// Where the bytes come from (a synchronous read, an asynchronous one) is the reader's business.
/// </summary>
/// <remarks>
/// The plugin protocol's lines are split by the same rules (<see cref="ForStanzasAlone"/>),
/// without the two things that belong to a header: no bytes are kept, since nothing is MAC'd and
/// a line may hold a file key, and no total applies, since a session has no fixed length.
/// </remarks>
internal sealed class HeaderLineFramer
{
    private readonly List<byte> _line = [];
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
                throw new AgeFormatException($"header exceeds {_maxHeaderBytes} bytes");

            _raw.WriteByte(b);
        }

        if (b == (byte)'\n')
        {
            // Cleared, not only emptied: in the plugin protocol a line may be a file key.
            var bytes = CollectionsMarshal.AsSpan(_line);
            var line = Encoding.ASCII.GetString(bytes);
            bytes.Clear();
            _line.Clear();
            return line;
        }

        switch (b)
        {
            case (byte)'\r':
                throw new AgeFormatException("CR characters are not allowed");
            case > 127:
                throw new AgeFormatException($"non-ASCII byte 0x{b:X2} in header");
        }

        _line.Add(b);
        return null;
    }

    /// <summary>Ends the input: null at a line boundary.</summary>
    /// <exception cref="AgeFormatException">The input ended partway through a line.</exception>
    public string? FinishAtEnd() =>
        _line.Count == 0 ? null : throw new AgeFormatException("unexpected end of stream (no trailing newline)");
}
