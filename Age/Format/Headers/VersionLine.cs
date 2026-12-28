using System.Text;
using AgeSharp.Internal;

namespace AgeSharp.Format.Headers;

/// <summary>
/// The first line of an age file, which says that it is one, and of which version. A file that
/// starts with anything else is refused here, in words that say what it is instead: another
/// version, armor where it does not belong, or no age file at all.
/// </summary>
/// <remarks>
/// The first line is shown, as go-age shows it ("unexpected intro"), but no more of it than a
/// version line has: it may be anything, and errors end up in logs. A line that holds an identity,
/// as when a key is given where the file belongs, is not shown at all.
/// </remarks>
internal static class VersionLine
{
    /// <summary>The version line of the format AgeSharp reads and writes.</summary>
    public const string V1 = "age-encryption.org/v1";

    // The version line of every version starts with it (age.md).
    private const string AnyVersion = "age-encryption.org/";

    private const string BeginMarker = "-----BEGIN AGE ENCRYPTED FILE-----";

    // As much as a version line has, with its LF, as in go-age.
    private static readonly int MostShown = V1.Length + 1;

    /// <summary>The error for a first line, read to its end, that is not <see cref="V1"/>.</summary>
    public static AgeFormatException Refused(string line) =>
        line.StartsWith(AnyVersion, StringComparison.Ordinal)
            ? new AgeFormatException($"unsupported version: {KeyText.QuoteLine(line)}")
            : NoVersionLine(line, $"its first line is {UntrustedText.Quote(line, MostShown)}");

    /// <summary>
    /// The error for a header of which only the start could be read: up to a byte no header line
    /// may hold (the last one given), up to its bound, or to the end of the input. Null if it
    /// starts as an age file does, as far as it goes: then what broke it off is what is wrong.
    /// </summary>
    public static AgeFormatException? RefusedUnfinished(ReadOnlySpan<byte> start)
    {
        var line = Encoding.ASCII.GetString(start);

        if (line.StartsWith(AnyVersion, StringComparison.Ordinal) || AnyVersion.StartsWith(line, StringComparison.Ordinal))
            return null;

        return NoVersionLine(line, $"it starts with {UntrustedText.QuoteStart(start, MostShown)}");
    }

    private static AgeFormatException NoVersionLine(string line, string howItStarts)
    {
        // Armor reaches here only as a detached header, which is binary by definition.
        if (line.TrimStart().StartsWith(BeginMarker, StringComparison.Ordinal))
            return new AgeFormatException("input is ASCII-armored where a binary age header was expected; a detached header is never armored");

        return new AgeFormatException(KeyText.HoldsAnIdentity(line)
            ? "not an age file: its first line holds what looks like an identity (a secret key), so it is not shown"
            : $"not an age file: {howItStarts}, not \"{V1}\"");
    }
}
