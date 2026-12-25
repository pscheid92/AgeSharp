using System.Security.Cryptography;
using AgeSharp.Crypto.Encodings;
using AgeSharp.Format.Headers;
using AgeSharp.Internal;

namespace AgeSharp;

/// <summary>
/// One entry in an age file header's recipient list. A stanza carries the
/// wrapped file key for a single recipient, plus recipient-specific metadata.
/// </summary>
/// <remarks>
/// Stanzas are the extensibility primitive used by custom <see cref="AgeSharp.IRecipient"/>
/// and <see cref="AgeSharp.IIdentity"/> implementations to communicate
/// wrapped keys through the age wire format. The <see cref="Type"/> tag
/// identifies the recipient kind (<c>"X25519"</c>, <c>"scrypt"</c>, <c>"ssh-ed25519"</c>,
/// <c>"ssh-rsa"</c>, <c>"mlkem768x25519"</c>, or any custom tag).
/// </remarks>
public sealed class Stanza
{
    internal const int ColumnsPerLine = 64;

    private readonly string[] _args;
    private readonly byte[] _body;

    /// <summary>
    /// Writes an encoded body as the spec's <c>*full-line final-line</c> (age.md:132): zero or
    /// more full 64-column lines, then one final line of 0-63 characters.
    /// </summary>
    /// <remarks>
    /// The final line is unconditional, which is what makes an empty body and a body that is an
    /// exact multiple of 64 both terminate with an empty line — no trailing special case.
    /// </remarks>
    internal static void WriteBody(TextWriter writer, ReadOnlySpan<char> encoded)
    {
        while (encoded.Length >= ColumnsPerLine)
        {
            writer.Write(encoded[..ColumnsPerLine]);
            writer.Write('\n');
            encoded = encoded[ColumnsPerLine..];
        }

        writer.Write(encoded);
        writer.Write('\n');
    }

    /// <summary>
    /// Constructs a stanza with the given type, arguments, and body. The
    /// <paramref name="args"/> and <paramref name="body"/> arrays are
    /// defensively copied; later mutations to the caller's arrays do not
    /// affect this stanza.
    /// </summary>
    /// <param name="type">The recipient type tag (e.g. "X25519"). Must be printable ASCII.</param>
    /// <param name="args">Recipient-specific arguments (e.g. an ephemeral public key). Each argument must be printable ASCII.</param>
    /// <param name="body">The wrapped key material and any recipient-specific binary payload.</param>
    /// <exception cref="ArgumentNullException"><paramref name="type"/>, <paramref name="args"/>, or <paramref name="body"/> is null.</exception>
    /// <exception cref="ArgumentException">
    /// <paramref name="type"/> or an argument is empty or contains a character outside
    /// printable ASCII (0x21–0x7E) — spaces and newlines would corrupt the header framing.
    /// </exception>
    public Stanza(string type, string[] args, byte[] body)
    {
        ArgumentNullException.ThrowIfNull(type);
        ArgumentNullException.ThrowIfNull(args);
        ArgumentNullException.ThrowIfNull(body);

        ThrowIfInvalidArgument(type, nameof(type));
        foreach (var arg in args)
            ThrowIfInvalidArgument(arg, nameof(args));

        Type = type;
        _args = [.. args];
        _body = [.. body];
    }

    /// <summary>The recipient type tag (e.g. <c>"X25519"</c>, <c>"scrypt"</c>).</summary>
    public string Type { get; }

    /// <summary>Recipient-specific arguments, in the order they appear in the stanza.</summary>
    public IReadOnlyList<string> Args => _args;

    /// <summary>The stanza body — usually the wrapped file key plus any recipient-specific binary payload.</summary>
    public ReadOnlyMemory<byte> Body => _body;

    internal void WriteTo(Stream stream)
    {
        var writer = new StreamWriter(stream, leaveOpen: true) { NewLine = "\n" };
        writer.Write("-> ");
        writer.Write(Type);

        foreach (var arg in _args)
        {
            writer.Write(' ');
            writer.Write(arg);
        }

        writer.Write('\n');
        writer.Flush();

        WriteBody(writer, Base64Unpadded.Encode(_body));
        writer.Flush();
    }

    /// <summary>The next stanza of a header: its opening line and its body.</summary>
    internal static Stanza Parse(HeaderReader reader) =>
        Parse(reader.ReadLine() ?? throw new AgeFormatException("unexpected end of header while reading stanza"), reader);

    /// <summary>A stanza of a header whose opening line has been read: the rest is its body.</summary>
    internal static Stanza Parse(string openingLine, HeaderReader reader)
    {
        var (type, args, body) = Read(
            openingLine,
            () => reader.ReadLine() ?? throw new AgeFormatException("unexpected end of header while reading stanza body"),
            reader.Options.MaxStanzaArguments);

        return new Stanza(type, args, body);
    }

    /// <summary>
    /// Reads one stanza, wherever it comes from: a file's header, or the plugin protocol, which
    /// frames what it says as stanzas too. The rules are age's and the same for both, as go-age
    /// reads both with one parser.
    /// </summary>
    /// <param name="openingLine">The stanza's first line, without its line ending.</param>
    /// <param name="nextLine">
    /// The line after the last one read, without its line ending. Where its input has ended, it
    /// says so by throwing, in its own words.
    /// </param>
    /// <param name="maxArguments">The most arguments the stanza may have.</param>
    /// <exception cref="AgeFormatException">The lines do not make a stanza.</exception>
    /// <exception cref="FormatException">A body line is not canonical unpadded base64.</exception>
    internal static (string Type, string[] Args, byte[] Body) Read(string openingLine, Func<string> nextLine, int maxArguments)
    {
        if (!openingLine.StartsWith("-> ", StringComparison.Ordinal))
            throw new AgeFormatException($"expected stanza prefix '-> ', got: {UntrustedText.Quote(openingLine)}");

        var parts = openingLine[3..].Split(' ');

        if (string.IsNullOrEmpty(parts[0]))
            throw new AgeFormatException("stanza must have at least a type");

        var type = parts[0];
        var args = parts[1..];

        if (args.Length > maxArguments)
            throw new AgeFormatException($"stanza has more than {maxArguments} arguments");

        ThrowIfMalformed(type);

        foreach (var arg in args)
            ThrowIfMalformed(arg);

        return (type, args, ReadBody(nextLine));
    }

    /// <summary>
    /// Reads the <c>*full-line final-line</c> that <see cref="WriteBody"/> writes: full 64-column
    /// lines until one comes up short, which ends the body and may be empty.
    /// </summary>
    /// <remarks>
    /// The lines it decodes are cleared once joined, or when reading fails: in the plugin
    /// protocol a body may be a file key, or a secret the user typed.
    /// </remarks>
    private static byte[] ReadBody(Func<string> nextLine)
    {
        var chunks = new List<byte[]>();

        try
        {
            string line;

            do
            {
                line = nextLine();

                if (line.Length > ColumnsPerLine)
                    throw new AgeFormatException($"stanza body line exceeds {ColumnsPerLine} characters");

                chunks.Add(Base64Unpadded.Decode(line));
            }
            while (line.Length == ColumnsPerLine);

            return Concat(chunks);
        }
        finally
        {
            Clear(chunks);
        }
    }

    /// <summary>
    /// Clears the decoded lines.
    /// </summary>
    /// <remarks>
    /// Not a loop in the <c>finally</c> of <see cref="ReadBody"/>, because of a bug in the interpreter
    /// that .NET runs on in the browser: when it optimized a method in the middle of such a loop, the
    /// method returned garbage. One file with a long stanza, or many with short ones, crashed the page.
    /// Fixed in .NET 10.0.16 and 11.0.1 (https://github.com/dotnet/runtime/pull/135625).
    /// </remarks>
    private static void Clear(List<byte[]> chunks)
    {
        foreach (var chunk in chunks)
            CryptographicOperations.ZeroMemory(chunk);
    }

    /// <summary>
    /// Joins the decoded lines into one exactly-sized array.
    /// </summary>
    /// <remarks>
    /// Deliberately not <c>List&lt;byte&gt;</c> or <c>SelectMany().ToArray()</c>, both of which
    /// would be shorter: those grow by reallocating, and every abandoned backing array keeps a
    /// copy of the wrapped file key that nothing can reach to clear. Same reasoning as
    /// <see cref="AgeSharp.Crypto.Encodings.Bech32"/>, which sizes its output exactly for the same reason.
    /// </remarks>
    private static byte[] Concat(List<byte[]> chunks)
    {
        var total = chunks.Sum(c => c.Length);
        var body = new byte[total];
        var pos = 0;

        foreach (var chunk in chunks)
        {
            chunk.CopyTo(body, pos);
            pos += chunk.Length;
        }

        return body;
    }

    /// <summary>
    /// The spec's <c>argument = 1*VCHAR</c> (age.md:130): non-empty printable ASCII. Returns the
    /// index of the first character outside 0x21-0x7E, or -1 if there is none.
    /// </summary>
    /// <remarks>
    /// Shared with <see cref="AgeSharp.AgePlugin"/>, which applies the same rule to the
    /// labels a recipient declares.
    /// </remarks>
    internal static int IndexOfNonVChar(ReadOnlySpan<char> s) =>
        s.IndexOfAnyExceptInRange('!', '~');

    /// <summary>Why a stanza string is unacceptable, or null if it is fine.</summary>
    private static string? InvalidReason(string? s)
    {
        if (string.IsNullOrEmpty(s))
            return "stanza type/argument cannot be empty";

        var invalid = IndexOfNonVChar(s);

        return invalid >= 0
            ? $"invalid character in stanza type/argument: 0x{(int)s[invalid]:X2}"
            : null;
    }

    /// <summary>The string came off the wire, so a bad one means the file is malformed.</summary>
    private static void ThrowIfMalformed(string s)
    {
        if (InvalidReason(s) is { } reason)
            throw new AgeFormatException(reason);
    }

    /// <summary>The string came from the caller, so a bad one means they passed a bad argument.</summary>
    private static void ThrowIfInvalidArgument(string? s, string paramName)
    {
        if (InvalidReason(s) is { } reason)
            throw new ArgumentException(reason, paramName);
    }
}