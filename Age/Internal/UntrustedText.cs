using System.Globalization;
using System.Text;

namespace AgeSharp.Internal;

/// <summary>
/// Text an error message repeats from a file, a key or a plugin, made fit to be shown: what
/// cannot be seen is written out, and what is long is cut. go-age does the first with
/// <c>%q</c>.
/// </summary>
/// <remarks>
/// A message ends up on a terminal or in a log. Left as it came, the sender's escape sequences
/// would run there (clear the screen, draw a prompt, set the window title), and a line as long
/// as the header may be would make a message as long. Letters of any script are kept: a
/// plugin's error may be in any language.
/// </remarks>
internal static class UntrustedText
{
    /// <summary>How much of a text is shown before it is cut.</summary>
    public const int Limit = 120;

    /// <summary>
    /// The text in double quotes, with what cannot be seen written out and its own quotes and
    /// backslashes escaped, so that where it ends is never in doubt. Cut text says how long it was.
    /// </summary>
    public static string Quote(ReadOnlySpan<char> text, int limit = Limit)
    {
        var quoted = new StringBuilder("\"");
        Append(quoted, text, limit, quoting: true);
        quoted.Append('"');

        if (text.Length > limit)
            quoted.Append(CultureInfo.InvariantCulture, $" ({text.Length} characters)");

        return quoted.ToString();
    }

    /// <summary>
    /// The first bytes of what need not be text, in double quotes: ASCII as
    /// <see cref="Quote"/> has it, and a byte outside it written out by its value.
    /// </summary>
    public static string QuoteStart(ReadOnlySpan<byte> bytes, int limit)
    {
        var quoted = new StringBuilder("\"");

        foreach (var b in bytes[..Math.Min(bytes.Length, limit)])
        {
            if (b < 0x80)
                Append(quoted, [(char)b], limit: 1, quoting: true);
            else
                quoted.Append(CultureInfo.InvariantCulture, $"\\x{b:x2}");
        }

        return quoted.Append('"').ToString();
    }

    /// <summary>
    /// The text with what cannot be seen written out, for a message that is itself someone
    /// else's sentence (a library's, a plugin's) rather than a value to set in quotes.
    /// </summary>
    public static string Escape(ReadOnlySpan<char> text, int limit = Limit)
    {
        var escaped = new StringBuilder();
        Append(escaped, text, limit, quoting: false, keepLines: false);
        return escaped.ToString();
    }

    /// <summary>
    /// As <see cref="Escape"/>, but line breaks (LF) and tabs are kept as they are, for a
    /// plugin's error, which may take several lines: go-age keeps those two and replaces every
    /// other control character (term.Sanitize, since v1.4.0).
    /// </summary>
    public static string EscapeKeepingLines(ReadOnlySpan<char> text, int limit = Limit)
    {
        var escaped = new StringBuilder();
        Append(escaped, text, limit, quoting: false, keepLines: true);
        return escaped.ToString();
    }

    private static void Append(StringBuilder to, ReadOnlySpan<char> text, int limit, bool quoting, bool keepLines = false)
    {
        foreach (var c in text[..Math.Min(text.Length, limit)])
        {
            switch (c)
            {
                case '"' or '\\' when quoting:
                    to.Append('\\').Append(c);
                    break;
                case '\n' or '\t' when keepLines:
                    to.Append(c);
                    break;
                case '\n':
                    to.Append("\\n");
                    break;
                case '\r':
                    to.Append("\\r");
                    break;
                case '\t':
                    to.Append("\\t");
                    break;
                case var _ when CanBeSeen(c):
                    to.Append(c);
                    break;
                case < 'Ā':
                    to.Append(CultureInfo.InvariantCulture, $"\\x{(int)c:x2}");
                    break;
                default:
                    to.Append(CultureInfo.InvariantCulture, $"\\u{(int)c:x4}");
                    break;
            }
        }

        if (text.Length > limit)
            to.Append('…');
    }

    // Not a control character, and not one of the kinds that change how the text around them
    // is laid out or that stand for nothing: direction overrides and zero-width characters
    // (format), line and paragraph separators, halves of a surrogate pair, private use,
    // unassigned.
    private static bool CanBeSeen(char c) =>
        char.GetUnicodeCategory(c) is not (UnicodeCategory.Control or UnicodeCategory.Format
            or UnicodeCategory.LineSeparator or UnicodeCategory.ParagraphSeparator
            or UnicodeCategory.Surrogate or UnicodeCategory.PrivateUse or UnicodeCategory.OtherNotAssigned);
}
