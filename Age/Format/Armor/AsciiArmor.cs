using System.Buffers;
using System.Text;
using AgeSharp.Internal;

namespace AgeSharp.Format.Armor;

internal static class AsciiArmor
{
    private const string BeginMarker = "-----BEGIN AGE ENCRYPTED FILE-----";

    // Valid armor has at most this much whitespace before its begin marker: blank lines worth
    // MaxArmorWhitespaceBytes (each counting its length plus one, so up to twice that in raw
    // bytes with CRLF), then the marker line's own indent, within one line's bound, with a
    // line's room to spare: 4 KiB at the defaults. Past this, the input is armor or nothing (a
    // binary file starts with its version line), and the armor reader says which rule it breaks.
    // No more than 1 GiB, whatever the options, so that a lookahead twice as long still fits an int.
    private static int MaxWhitespaceLookahead(AgeDecryptOptions options) =>
        (int)Math.Min(2L * AgeLimits.MaxArmorWhitespaceBytes + 2L * options.MaxArmorLineBytes, 1 << 30);

    private static readonly byte[] Marker = Encoding.ASCII.GetBytes(BeginMarker);

    /// <summary>How far armor detection looks first: the length of the begin marker.</summary>
    public static int InitialLookahead => Marker.Length;

    /// <summary>
    /// The input to read age's binary format from: the input itself, or what its armor decodes
    /// to. Detects armor by looking ahead, not by seeking, so it works on a pipe, and looks only
    /// as far as it needs: past leading whitespace and the length of the begin marker.
    /// </summary>
    /// <exception cref="AgeFormatException">
    /// The input is armored and its begin marker is malformed, or armor is required and the
    /// input is not armored.
    /// </exception>
    public static (Stream Binary, bool IsArmored) Open(Stream input, AgeDecryptOptions? options = null)
    {
        options ??= AgeDecryptOptions.Default;
        var peekable = new PeekableStream(input);
        var lookahead = Marker.Length;
        bool? armored;

        while ((armored = Decide(peekable.Peek(lookahead), ref lookahead, options)) is null) { }

        if (armored.Value)
            return (Dearmor(peekable, options), true);

        return options.RequireArmor ? throw NotArmored() : (peekable, false);
    }

    /// <summary>The asynchronous <see cref="Open"/>.</summary>
    /// <exception cref="AgeFormatException">As for <see cref="Open"/>.</exception>
    public static async ValueTask<(Stream Binary, bool IsArmored)> OpenAsync(Stream input, AgeDecryptOptions options, CancellationToken cancellationToken)
    {
        var peekable = new PeekableStream(input);
        var lookahead = Marker.Length;
        bool? armored;

        while ((armored = Decide((await peekable.PeekAsync(lookahead, cancellationToken).ConfigureAwait(false)).Span, ref lookahead, options)) is null) { }

        if (armored.Value)
            return (await DearmorAsync(peekable, cancellationToken, options).ConfigureAwait(false), true);

        return options.RequireArmor ? throw NotArmored() : (peekable, false);
    }

    public static AgeFormatException NotArmored() =>
        new("input is not ASCII-armored, and armor is required");

    /// <summary>Whether a seekable stream holds armor at its position, which is left where it was.</summary>
    public static bool IsArmored(Stream seekable, AgeDecryptOptions options)
    {
        var position = seekable.Position;

        try
        {
            var peekable = new PeekableStream(seekable);
            var lookahead = Marker.Length;
            bool? armored;

            while ((armored = Decide(peekable.Peek(lookahead), ref lookahead, options)) is null) { }

            return armored.Value;
        }
        finally
        {
            seekable.Position = position;
        }
    }

    /// <summary>The asynchronous <see cref="IsArmored"/>.</summary>
    public static async ValueTask<bool> IsArmoredAsync(Stream seekable, AgeDecryptOptions options, CancellationToken cancellationToken)
    {
        var position = seekable.Position;

        try
        {
            var peekable = new PeekableStream(seekable);
            var lookahead = Marker.Length;
            bool? armored;

            while ((armored = Decide((await peekable.PeekAsync(lookahead, cancellationToken).ConfigureAwait(false)).Span, ref lookahead, options)) is null) { }

            return armored.Value;
        }
        finally
        {
            seekable.Position = position;
        }
    }

    /// <summary>
    /// Whether <paramref name="prefix"/>, the first <paramref name="lookahead"/> bytes or fewer
    /// if the input ended, starts armor; or null, with <paramref name="lookahead"/> raised, if
    /// more must be read to tell.
    /// </summary>
    public static bool? Decide(ReadOnlySpan<byte> prefix, ref int lookahead, AgeDecryptOptions options)
    {
        var whitespace = LeadingWhitespace(prefix);
        var inputEnded = prefix.Length < lookahead;
        var bound = MaxWhitespaceLookahead(options);

        if (whitespace == prefix.Length)
        {
            // Whitespace to the end of what could be read: not armor if the input ended,
            // armor if there is too much of it to be anything else.
            if (inputEnded)
                return false;

            if (prefix.Length >= bound)
                return true;

            lookahead *= 2;
            return null;
        }

        if (whitespace >= bound)
            return true;

        if (inputEnded || prefix.Length - whitespace >= Marker.Length)
            return prefix[whitespace..].StartsWith(Marker);

        // The whitespace left too little of the lookahead to hold the marker, or a character of
        // it is cut in two where the lookahead ends.
        lookahead = whitespace + Marker.Length;
        return null;
    }

    /// <summary>
    /// Whether a line holds nothing but the whitespace allowed around armor: what Unicode calls
    /// whitespace, in UTF-8, as go-age takes it (<c>bytes.TrimSpace</c>).
    /// </summary>
    public static bool IsWhitespace(ReadOnlySpan<byte> line) =>
        LeadingWhitespace(line) == line.Length;

    // How many bytes of whitespace there are before anything else.
    private static int LeadingWhitespace(ReadOnlySpan<byte> bytes)
    {
        var length = 0;

        while (Rune.DecodeFromUtf8(bytes[length..], out var character, out var size) == OperationStatus.Done && Rune.IsWhiteSpace(character))
            length += size;

        return length;
    }

    /// <summary>
    /// The bytes an armored input decodes to, read as the returned stream is read. The begin
    /// marker is read here, so input that is not armor is refused at once.
    /// </summary>
    /// <exception cref="AgeFormatException">The input does not start like armor.</exception>
    public static Stream Dearmor(Stream input, AgeDecryptOptions? options = null)
    {
        var dearmored = new DearmorStream(input, (options ?? AgeDecryptOptions.Default).MaxArmorLineBytes);
        dearmored.ReadBegin();
        return dearmored;
    }

    /// <summary>The asynchronous <see cref="Dearmor"/>.</summary>
    /// <exception cref="AgeFormatException">The input does not start like armor.</exception>
    public static async ValueTask<Stream> DearmorAsync(Stream input, CancellationToken cancellationToken, AgeDecryptOptions? options = null)
    {
        var dearmored = new DearmorStream(input, (options ?? AgeDecryptOptions.Default).MaxArmorLineBytes);
        await dearmored.ReadBeginAsync(cancellationToken).ConfigureAwait(false);
        return dearmored;
    }
}
