using System.Text.RegularExpressions;

namespace Age.Fuzz;

/// <summary>
/// One or two small changes to a text made of lines. Most are made where the text, a line or a row of
/// dashes starts or ends, as that is where the formats have their rules.
/// </summary>
/// <remarks>
/// <see cref="Mutator"/> makes up to eight changes of any size, to find input that breaks a parser.
/// These are for comparing two parsers that both hold: the closer a text is to a right one, the
/// likelier it is that one of them still reads it.
/// </remarks>
internal static class Alterations
{
    private const string Base64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

    // White space, what one parser may take for white space, and what the formats are made of.
    // The runs of 1,023 to 1,025 are on either side of what go-age passes over around armor.
    private static readonly string[] Tokens =
    [
        " ", "\t", "\n", "\r", "\r\n", "\n\n", " \n", "\t\r\n", "\v", "\f", "\0", "\u007f", "\u0085", "\u00a0", "\u00c2\u00a0", "\u00ff",
        new string(' ', 1023), new string('\n', 1024), new string('\n', 1025),
        "-", "--", "-----", "=", "==", "+", "/", "_", "*", "#", ":", "0", "1", "A", "AAAA",
    ];

    public static string Alter(string text, Random random, params string[] tokens)
    {
        for (var changes = random.Next(1, 3); changes > 0; changes--)
            text = Change(text, random, [.. Tokens, .. tokens]);
        return text;
    }

    private static string Change(string text, Random random, string[] tokens)
    {
        var places = Regex.Matches(text, "^|$|(?=-----)|(?<=-----)", RegexOptions.Multiline);
        var nth = random.Next(4) == 0 ? random.Next(2) * (places.Count - 1) : random.Next(places.Count);
        var at = places[nth].Index;
        var later = places[Math.Min(nth + random.Next(1, 5), places.Count - 1)].Index;

        // One time in two not quite there, or anywhere.
        at = random.Next(8) switch
        {
            < 4 => at,
            < 7 => Math.Clamp(at + random.Next(-2, 3), 0, text.Length),
            _ => random.Next(text.Length + 1),
        };
        later = Math.Max(at, later);

        var token = random.Pick(tokens);
        var next = Math.Min(at + 1, text.Length);

        return random.Next(16) switch
        {
            < 7 => text.Insert(at, token),
            7 => text[..at] + token + text[next..],
            8 or 9 => text.Remove(at, next - at),
            10 or 11 => text[..at] + Next(text[at..next]) + text[next..],
            12 => text[..later] + text[at..], // twice
            13 => text.Remove(at, later - at),
            14 => text[..at] + text[later..] + text[at..later],
            _ => text.Replace("\n", tokens[random.Next(8)]),
        };
    }

    public static T Pick<T>(this Random random, params T[] from) => from[random.Next(from.Length)];

    // The next character of the base64 alphabet: as the last one of a base64 text it often stands
    // for the same bytes, with bits set that must not be.
    private static string Next(string character) =>
        character is [var c] && Base64.IndexOf(c) is var i and >= 0 ? Base64[(i + 1) % 64].ToString() : character;
}
