using System.Buffers;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using AgeSharp.Crypto.Encodings;
using AgeSharp.Format.Headers;
using AgeSharp.Internal;

namespace AgeSharp.Plugins.Protocol;

/// <summary>
/// Stanzas over a pair of pipes, as the plugin protocol frames them: read from one side's
/// output, written to the other's input. The client (<see cref="PluginConnection"/>) and the
/// plugin (<see cref="AgePlugin"/>) both speak through one.
/// </summary>
internal sealed class StanzaChannel
{
    private readonly TextReader _reader;
    private readonly Stream? _output;
    private readonly TextWriter? _writer;
    private readonly string _peer;

    /// <param name="reader">The peer's output.</param>
    /// <param name="output">The peer's input, written as bytes.</param>
    /// <param name="peer">Who is at the other end, as errors name it: "plugin" or "client".</param>
    public StanzaChannel(TextReader reader, Stream output, string peer)
    {
        _reader = reader;
        _output = output;
        _peer = peer;
    }

    // The test seam's: text, for tests that script one side.
    public StanzaChannel(TextReader reader, TextWriter writer, string peer)
    {
        _reader = reader;
        _writer = writer;
        _peer = peer;
    }

    /// <summary>Writes one stanza, laid out in buffers that are cleared once it is written.</summary>
    public void Write(string type, string[] args, byte[] body)
    {
        // The whole stanza, laid out as the wire has it, in buffers that are cleared once it is
        // written: the body may be a file key, or a secret the user typed.
        var encodedLength = Base64Unpadded.MaxEncodedLength(body.Length);
        var encoded = ArrayPool<char>.Shared.Rent(encodedLength);
        var line = ArrayPool<byte>.Shared.Rent(StanzaLength(type, args, encodedLength));

        try
        {
            var length = Base64Unpadded.Encode(body, encoded);
            var written = Lay(type, args, encoded.AsSpan(0, length), line);

            if (_output is not null)
            {
                _output.Write(line, 0, written);
                _output.Flush();
            }
            else
            {
                _writer!.Write(Encoding.ASCII.GetString(line, 0, written));
                _writer.Flush();
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(encoded.AsSpan()));
            CryptographicOperations.ZeroMemory(line);
            ArrayPool<char>.Shared.Return(encoded);
            ArrayPool<byte>.Shared.Return(line);
        }
    }

    // "-> type args\n", then the body in 64-column lines, the last shorter (empty for a body
    // that fills its lines), each ended by a newline.
    private static int StanzaLength(string type, string[] args, int encodedLength) =>
        3 + type.Length + args.Sum(a => 1 + a.Length) + 1 + encodedLength + encodedLength / Stanza.ColumnsPerLine + 1;

    private static int Lay(string type, string[] args, ReadOnlySpan<char> encoded, Span<byte> into)
    {
        var at = Ascii("-> ", into);
        at += Ascii(type, into[at..]);

        foreach (var arg in args)
        {
            into[at++] = (byte)' ';
            at += Ascii(arg, into[at..]);
        }

        into[at++] = (byte)'\n';

        while (encoded.Length >= Stanza.ColumnsPerLine)
        {
            at += Ascii(encoded[..Stanza.ColumnsPerLine], into[at..]);
            into[at++] = (byte)'\n';
            encoded = encoded[Stanza.ColumnsPerLine..];
        }

        at += Ascii(encoded, into[at..]);
        into[at++] = (byte)'\n';
        return at;
    }

    // Types, arguments and base64 are ASCII by the stanza rules, so a character is a byte.
    private static int Ascii(ReadOnlySpan<char> text, Span<byte> into)
    {
        for (var i = 0; i < text.Length; i++)
            into[i] = (byte)text[i];

        return text.Length;
    }

    // A stanza forwarded to a plugin has two arguments more than it had in its header: the
    // file's index and its own type. So what a header may hold can always be forwarded.
    private const int MaxArguments = AgeLimits.MaxStanzaArguments + 2;

    private readonly HeaderLineFramer _lines = HeaderLineFramer.ForStanzasAlone();

    /// <summary>The peer's next stanza, or null where its output ends.</summary>
    /// <remarks>
    /// Read by the header's own parser and line rules (<see cref="Stanza.Read"/>,
    /// <see cref="HeaderLineFramer"/>), as go-age reads both with one: a line ends at LF only,
    /// and holds no CR and nothing outside ASCII.
    /// </remarks>
    /// <exception cref="AgePluginException">The peer wrote something that is not a stanza.</exception>
    /// <exception cref="EndOfStreamException">The peer's output ended partway through a stanza.</exception>
    public (string Type, string[] Args, byte[] Body)? Read()
    {
        try
        {
            return ReadLine() is { } openingLine
                ? Stanza.Read(openingLine, () => ReadLine() ?? throw EndedPartway("stanza"), MaxArguments)
                : null;
        }
        catch (Exception ex) when (ex is AgeFormatException or FormatException)
        {
            // The parser's words, with who sent the stanza in front: here a malformed one is the
            // peer's mistake, not a file's.
            throw new AgePluginException($"{_peer} sent a malformed stanza: {ex.Message}", ex);
        }
    }

    // The next line without its LF, or null where the output ends between lines. Read a
    // character at a time: ReadLine would take a CR for a line ending and hide it.
    private string? ReadLine()
    {
        while (true)
        {
            var c = _reader.Read();

            if (c < 0)
                return AtEnd();

            // Before it is narrowed to a byte: U+0141 would otherwise pass for an 'A'.
            if (c > 127)
            {
                _lines.Forget();
                throw new AgePluginException($"{_peer} sent a character outside ASCII: U+{c:X4}");
            }

            if (_lines.Feed((byte)c) is { } line)
                return line;
        }
    }

    private string? AtEnd()
    {
        try
        {
            return _lines.FinishAtEnd();
        }
        catch (AgeFormatException)
        {
            throw EndedPartway("line");
        }
    }

    // Not a malformed stanza but a peer that is gone, which each side reports in its own way:
    // the client with the plugin's stderr, the plugin as a client that went away.
    private EndOfStreamException EndedPartway(string what) =>
        new($"the {_peer}'s output ended partway through a {what}");
}
