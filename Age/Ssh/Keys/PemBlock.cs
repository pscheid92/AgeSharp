using System.Security.Cryptography;

namespace AgeSharp.Ssh.Keys;

/// <summary>
/// The PEM block of an SSH private key file: the label on its <c>-----BEGIN</c> and
/// <c>-----END</c> lines, its headers, which only the legacy encrypted format has, and what its
/// base64 holds.
/// </summary>
/// <remarks>
/// Found and read as Go's <c>pem.Decode</c> does it for go-age. The two lines and the base64
/// between them must be exact; whatever else the text holds is passed over, a broken block too.
/// (Go passes over all of them but one: it stops looking where a block's headers run into an END
/// line that has a colon.)
/// </remarks>
internal sealed class PemBlock(string label, IReadOnlyList<(string Name, string Value)> headers, byte[] content) : IDisposable
{
    private const string Begin = "-----BEGIN ";
    private const string End = "\n-----END ";
    private const string Dashes = "-----";

    /// <summary>The label, such as <c>RSA PRIVATE KEY</c>.</summary>
    public string Label => label;

    /// <summary>The headers in the file's order, without white space around their names and values.</summary>
    public IReadOnlyList<(string Name, string Value)> Headers => headers;

    /// <summary>
    /// What the base64 holds: in an unprotected key file the private key, so
    /// <see cref="Dispose"/> clears it.
    /// </summary>
    public byte[] Content => content;

    /// <summary>
    /// Whether a header says that the content is encrypted. x/crypto's ssh package asks this for
    /// go-age, of a block with any label.
    /// </summary>
    public bool HasLegacyEncryption =>
        headers.Any(header => header.Name == "Proc-Type" && header.Value.Contains("ENCRYPTED", StringComparison.Ordinal));

    /// <summary>
    /// Whether a line of the text starts with <c>-----BEGIN</c>: it is meant as a key file then,
    /// even if it has no whole block.
    /// </summary>
    public static bool HasBeginLine(string text) =>
        text.StartsWith("-----BEGIN", StringComparison.Ordinal) || text.Contains("\n-----BEGIN", StringComparison.Ordinal);

    /// <summary>Clears <see cref="Content"/>.</summary>
    public void Dispose() => CryptographicOperations.ZeroMemory(content);

    /// <summary>The first block in the text.</summary>
    /// <exception cref="FormatException">The text has no block.</exception>
    public static PemBlock Read(string text) =>
        Find(text) ?? throw new FormatException(HasBeginLine(text)
            ? "invalid PEM: a key file's -----BEGIN and -----END lines must each stand on a line of their own and name the same label, " +
              "with only base64 between them"
            : "no PEM block: a key file's -----BEGIN line must start at the beginning of a line");

    /// <summary>The first block in the text, or null when it has none.</summary>
    public static PemBlock? Find(ReadOnlySpan<char> text)
    {
        // A block ends at the first END line and starts at the last BEGIN before it. If these two
        // do not make a block, the search goes on after them.
        while (text.IndexOf(End) is var end and >= 0)
        {
            var afterEnd = text[(end + End.Length)..];
            var begin = text[..end].LastIndexOf(Begin);

            if (begin >= 0 && (begin == 0 || text[begin - 1] == '\n')
                && ReadBlock(text[(begin + Begin.Length)..(end + 1)], afterEnd) is { } block)
                return block;

            text = afterEnd;
        }

        return null;
    }

    // The block between a BEGIN and an END, both given from the label on, or null if it is none.
    private static PemBlock? ReadBlock(ReadOnlySpan<char> text, ReadOnlySpan<char> afterEnd)
    {
        var label = NextLine(ref text);

        if (!label.EndsWith(Dashes) || !NextLine(ref afterEnd).SequenceEqual(label))
            return null;

        // Each line that has a colon, up to the first that has none.
        var headers = new List<(string, string)>();

        for (var rest = text; NextLine(ref rest) is var line && line.IndexOf(':') is var colon and >= 0; text = rest)
            headers.Add((line[..colon].Trim().ToString(), line[(colon + 1)..].Trim().ToString()));

        // The END line does not end the headers: a line break of its own must.
        if (headers.Count > 0 && text.IsEmpty)
            return null;

        // Go and .NET read base64 alike: spaces, tabs and line breaks may be anywhere in it, and
        // nothing else.
        var buffer = new byte[text.Length / 4 * 3];
        var isBase64 = Convert.TryFromBase64Chars(text, buffer, out var length);
        var content = buffer[..length];
        CryptographicOperations.ZeroMemory(buffer);

        return isBase64 ? new PemBlock(label[..^Dashes.Length].ToString(), headers, content) : null;
    }

    // Takes a line off the text: without its line break, LF or CRLF, and spaces and tabs before that.
    private static ReadOnlySpan<char> NextLine(ref ReadOnlySpan<char> text)
    {
        var lineFeed = text.IndexOf('\n');
        var line = lineFeed < 0 ? text : text[..lineFeed];
        text = lineFeed < 0 ? default : text[(lineFeed + 1)..];

        if (lineFeed >= 0 && line.EndsWith('\r'))
            line = line[..^1];

        return line.TrimEnd(" \t");
    }
}
