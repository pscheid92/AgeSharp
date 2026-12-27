using System.Text;
using AgeSharp;
using AgeSharp.Internal;
using Xunit;

namespace Age.Tests.Errors;

/// <summary>
/// Input that is no age file is called that, whatever else it is, and in the same words on every
/// way of reading: what the first line says is settled there, not by a line further on. A key
/// given where the file belongs is in <see cref="SecretKeysInErrorsTests"/>.
/// </summary>
public class NotAnAgeFileTests
{
    // What the file is, the file, and what the error says of its start.
    public static TheoryData<string, Func<byte[]>, string> OtherFiles => new()
    {
        { "a PNG", () => [0x89, .. "PNG\r\n\x1A\n"u8, 0, 0, 0, 0x0D], """it starts with "\x89" """ },
        { "a JPEG", () => [0xFF, 0xD8, 0xFF, 0xE0, 0, 0x10], """it starts with "\xff" """ },
        { "a gzip file", () => [0x1F, 0x8B, 8, 0], """it starts with "\x1f\x8b" """ },
        { "a ZIP file with an LF before its first CR", () => [.. "PK\x03\x04\n\0\r\n"u8], """its first line is "PK\x03\x04" """ },
        { "a PDF, whose second line is not ASCII", () => [.. "%PDF-1.7\n%"u8, 0xE2, 0xE3, (byte)'\n'], """its first line is "%PDF-1.7" """ },
        { "UTF-8 text", () => "Grüße\n"u8.ToArray(), """it starts with "Gr\xc3" """ },
        { "UTF-8 text on the second line", () => "Hello\nGrüße\n"u8.ToArray(), """its first line is "Hello" """ },
        { "UTF-16 text", () => [0xFF, 0xFE, .. Encoding.Unicode.GetBytes("hello\n")], """it starts with "\xff" """ },
        { "text without a line end", () => "hello world"u8.ToArray(), """it starts with "hello world" """ },
        { "text with CRLF line ends", () => "hello world\r\nbye\r\n"u8.ToArray(), """it starts with "hello world\r" """ },
        { "text with a CR on the second line", () => "hello\nworld\r\n"u8.ToArray(), """its first line is "hello" """ },
        { "text with quotes in it", () => "say \"hi\""u8.ToArray(), """it starts with "say \"hi\"" """ },
        { "a word an age file starts with, on a line of its own", () => "age\r\n"u8.ToArray(), """it starts with "age\r" """ },
        // As go-age, no more of it than an age file's own first line has: "age-encryption.org/v1\n".
        { "one long line", () => Encoding.ASCII.GetBytes("abcdefghijklmnopqrstuvwxyz"), """it starts with "abcdefghijklmnopqrstuv" """ },
        { "a long first line", () => Encoding.ASCII.GetBytes("abcdefghijklmnopqrstuvwxyz\n"), """its first line is "abcdefghijklmnopqrstuv…" (26 characters)""" },
        { "a first line as long as an age file's", () => Encoding.ASCII.GetBytes("abcdefghijklmnopqrstuv\n"), """its first line is "abcdefghijklmnopqrstuv" """ },
        { "one line longer than a header may be", () => Lines(AgeLimits.MaxHeaderBytes + 10, lineEnd: 'a'), """it starts with "aaaaaaaaaaaaaaaaaaaaaa" """ },
        { "more lines than a header may hold", () => Lines(AgeLimits.MaxHeaderBytes + 10, lineEnd: '\n'), """its first line is "aaaaaaaaa" """ },
        { "an empty first line", () => "\nhello\n"u8.ToArray(), """its first line is "" """ },
    };

    [Theory]
    [MemberData(nameof(OtherFiles))]
    public async Task AFileOfAnotherKind_IsCalledThat_HoweverItIsRead(string what, Func<byte[]> file, string start)
    {
        await EveryWayRefuses(what, file(), $"not an age file: {start.TrimEnd()}, not \"age-encryption.org/v1\"");
    }

    // What starts as an age file does is one, damaged or cut off, and its error says how.
    [Theory]
    [InlineData("age-encryption.org/v1\r\n-> X25519 abc\r\n", "CR characters are not allowed")]
    [InlineData("age-encryption.org/v1\n-> X25519 abc\r\n", "CR characters are not allowed")]
    [InlineData("age-encryption.org/v1\u00E9\n", "non-ASCII byte 0xE9 in header")]
    [InlineData("age-encryption.org/v2\n", "unsupported version: \"age-encryption.org/v2\"")]
    [InlineData("age-encryption.org/v1", "unexpected end of stream (no trailing newline)")]
    [InlineData("age-encryption.org/", "unexpected end of stream (no trailing newline)")]
    [InlineData("age-enc", "unexpected end of stream (no trailing newline)")]
    [InlineData("a", "unexpected end of stream (no trailing newline)")]
    public async Task ADamagedAgeFile_IsNotCalledAnotherKind(string file, string message)
    {
        await EveryWayRefuses(file, Encoding.Latin1.GetBytes(file), message);
    }

    // The bound set by the caller, met inside the first line.
    [Theory]
    [InlineData("age-encryption.org/v1\n-> X25519 abc\n", "header exceeds 10 bytes")]
    [InlineData("hello world, this is not age\n", "not an age file: it starts with \"hello worl\", not \"age-encryption.org/v1\"")]
    public void AFirstLineOverTheBound_IsCalledWhatItIs(string file, string message)
    {
        using var identity = X25519Identity.Generate();

        var ex = Assert.Throws<AgeFormatException>(() =>
            new Identities(identity).Decrypt(Encoding.ASCII.GetBytes(file), new AgeDecryptOptions { MaxHeaderBytes = 10 }));

        Assert.Equal(message, ex.Message);
    }

    // Whoever sends it may never end it (a socket, a terminal), so nothing waits for more than
    // the line that settles it.
    [Fact]
    public async Task ItsFirstLineIsEnough_NothingAfterItIsWaitedFor()
    {
        using var identity = X25519Identity.Generate();
        var with = new Identities(identity);
        var line = "The first line of something else entirely\n"u8.ToArray();
        var wroteOn = false;

        Assert.Throws<AgeFormatException>(() => with.Decrypt(new OnlyThis(line), Stream.Null));
        Assert.Throws<AgeFormatException>(() => AgeHeader.Read(new OnlyThis(line)));
        await Assert.ThrowsAsync<AgeFormatException>(() => with.DecryptAsync(new OnlyThis(line), Stream.Null));
        await Assert.ThrowsAsync<AgeFormatException>(() => with.DecryptDetachedAsync(new OnlyThis(line), Stream.Null, Stream.Null));
        await Assert.ThrowsAsync<AgeFormatException>(async () => await AgeHeader.ReadAsync(new OnlyThis(line)));
        Assert.Throws<AgeFormatException>(() => with.Decrypt(writer => { writer.Write(line); wroteOn = true; }, Stream.Null));

        Assert.False(wroteOn);
    }

    // Has nothing after its bytes, and no end either: to read on is to wait for ever.
    private sealed class OnlyThis(byte[] bytes) : MemoryStream(bytes, writable: false)
    {
        public override int ReadByte() => Position < Length ? base.ReadByte() : throw Waited();
        public override int Read(Span<byte> buffer) => Position < Length ? base.Read(buffer) : throw Waited();
        public override int Read(byte[] buffer, int offset, int count) => Position < Length ? base.Read(buffer, offset, count) : throw Waited();

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) =>
            Position < Length ? base.ReadAsync(buffer, cancellationToken) : throw Waited();

        private static InvalidOperationException Waited() => new("read past the first line");
    }

    // --- helpers ------------------------------------------------------------------------------

    private static async Task EveryWayRefuses(string what, byte[] file, string message)
    {
        using var identity = X25519Identity.Generate();
        var said = new List<string>();

        foreach (var (way, read) in WaysToRead.All(new Identities(identity)))
        {
            var ex = await Assert.ThrowsAsync<AgeFormatException>(() => read(file));

            if (ex.Message != message)
                said.Add($"{way}: {ex.Message}");
        }

        Assert.True(said.Count == 0, $"{what}: expected\n{message}\nand got\n{string.Join('\n', said)}");
    }

    private static byte[] Lines(int length, char lineEnd) =>
        [.. Enumerable.Range(1, length).Select(i => (byte)(i % 10 == 0 ? lineEnd : 'a'))];
}
