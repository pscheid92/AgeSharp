using System.Text;
using AgeSharp;
using AgeSharp.Crypto.Encodings;
using AgeSharp.Format.Headers;
using Xunit;

namespace Age.Tests.Interop;

/// <summary>
/// Inputs on which AgeSharp once decided differently from go-age, now decided as go-age does: a
/// file that one opens, the other opens; a malformed one, both refuse.
/// </summary>
public class GoAgeAlignmentTests
{
    // --- ssh-ed25519 ------------------------------------------------------------------------

    // go-age checks the ephemeral share before it compares the tag (agessh.go, unwrap), so a
    // malformed stanza is malformed whichever key it names.
    [Theory]
    [InlineData("not-base64!")]
    [InlineData("AAAA")]
    public void AMalformedShare_IsMalformed_EvenForAnotherKey(string share)
    {
        using var identity = SshIdentity.Parse(SshKeys.Ed25519Pem());
        var stanza = new Stanza("ssh-ed25519", ["AAAAAA", share], new byte[32]);

        Assert.Throws<AgeFormatException>(() => identity.TryUnwrap([stanza], new byte[FileKey.Size]));
    }

    // go-age does not check the body's length: one that is not a wrapped file key fails to
    // decrypt, which is "not for this identity".
    [Theory]
    [InlineData(31)]
    [InlineData(33)]
    [InlineData(0)]
    public void ABodyOfTheWrongLength_IsNotAMatch(int length)
    {
        using var identity = (SshEd25519Identity)SshIdentity.Parse(SshKeys.Ed25519Pem());
        var stanza = Assert.Single(identity.Recipient.Wrap(new byte[FileKey.Size]));
        var cut = new Stanza(stanza.Type, [.. stanza.Args], stanza.Body.ToArray().AsSpan(0, Math.Min(length, 32)).ToArray().Concat(new byte[Math.Max(0, length - 32)]).ToArray());

        Assert.False(identity.TryUnwrap([cut], new byte[FileKey.Size]));
    }

    // A key too small for OAEP with SHA-256, which needs 66 bytes. No tool makes one, but go-age reads
    // it, and reports no match.
    [Theory]
    [InlineData(512, 64)]
    [InlineData(512, 63)]
    [InlineData(504, 63)]
    [InlineData(1024, 128)]
    public void AnRsaKeyTooSmallForItsPadding_IsNotAMatch(int bits, int body)
    {
        var key = SshKeys.NewRsaKey(bits);
        using var identity = SshIdentity.Parse(SshKeys.RsaOpenSshPem(key));
        var tag = AgeSharp.Ssh.Keys.SshKeyParser.ComputeTag(Convert.FromBase64String(SshKeys.RsaAuthorizedKey(key).Split(' ')[1]));

        for (var i = 0; i < 20; i++)
        {
            var bytes = new byte[body];
            new Random(i).NextBytes(bytes);
            bytes[0] = 0;
            Assert.False(identity.TryUnwrap([new Stanza("ssh-rsa", [tag], bytes)], new byte[FileKey.Size]));
        }
    }

    // go-age agrees on the secret first, so a share that gives none is malformed whatever the body.
    [Theory]
    [InlineData(0)]
    [InlineData(32)]
    public void AShareOfLowOrder_IsMalformed_WhateverTheBody(int length)
    {
        using var identity = (SshEd25519Identity)SshIdentity.Parse(SshKeys.Ed25519Pem());
        var stanza = Assert.Single(identity.Recipient.Wrap(new byte[FileKey.Size]));
        var zero = new Stanza(stanza.Type, [stanza.Args[0], new string('A', 43)], new byte[length]);

        Assert.Throws<AgeFormatException>(() => identity.TryUnwrap([zero, stanza], new byte[FileKey.Size]));
    }

    // So a file whose first stanza is such a body still opens with the stanza after it.
    [Fact]
    public void AFileWithAShortBodyBeforeTheRealStanza_Opens()
    {
        using var identity = (SshEd25519Identity)SshIdentity.Parse(SshKeys.Ed25519Pem());
        var stanza = Assert.Single(identity.Recipient.Wrap(new byte[FileKey.Size]));
        var cut = new Stanza(stanza.Type, [.. stanza.Args], stanza.Body.ToArray()[..31]);

        Assert.False(identity.TryUnwrap([cut], new byte[FileKey.Size]));
        Assert.True(identity.TryUnwrap([cut, stanza], new byte[FileKey.Size]));
    }

    // --- Armor --------------------------------------------------------------------------------

    // go-age requires the begin line exactly (armor.go: string(line) != Header); whitespace may
    // stand on lines of its own before it, not in front of it.
    [Theory]
    [InlineData("  ")]
    [InlineData("\t")]
    public void AnIndentedBeginLine_IsRefused(string indent)
    {
        using var key = X25519Identity.Generate();
        var armored = Encoding.ASCII.GetString(new Recipients(key.Recipient).Encrypt("hi"u8.ToArray(), new AgeEncryptOptions { Armor = true }));
        var indented = Encoding.ASCII.GetBytes(indent + armored);

        Assert.Throws<AgeFormatException>(() => new Identities(key).Decrypt(indented));
        Assert.Throws<AgeFormatException>(() => Armor.Decode(new MemoryStream(indented), new MemoryStream()));

        using var pushed = new MemoryStream();
        Assert.Throws<AgeFormatException>(() => new Identities(key).Decrypt(writer => writer.Write(indented), pushed));
    }

    // Whitespace on lines of its own before the begin marker, and anything after the end marker,
    // is what Unicode calls whitespace, in UTF-8 (armor.go: bytes.TrimSpace), counted in bytes.
    // What stands before the armor, what after it, and whether it opens.
    public static TheoryData<string, byte[], byte[], bool> AroundTheArmor()
    {
        var cases = new TheoryData<string, byte[], byte[], bool>();

        foreach (var (name, character) in new[]
                 {
                     ("a space", " "), ("a vertical tab", "\v"), ("a form feed", "\f"), ("a CR", "\r"), ("a next line", "\u0085"),
                     ("a no-break space", "\u00A0"), ("an ogham space", "\u1680"), ("an em space", "\u2003"),
                     ("a line separator", "\u2028"), ("a paragraph separator", "\u2029"), ("an ideographic space", "\u3000"),
                 })
        {
            cases.Add($"{name} on a line before", Encoding.UTF8.GetBytes(character + "\n"), [], true);
            cases.Add($"{name} on a CRLF line before", Encoding.UTF8.GetBytes(character + "\r\n"), [], true);
            cases.Add($"{name} in front of the begin marker", Encoding.UTF8.GetBytes(character), [], false);
            cases.Add($"{name} after", [], Encoding.UTF8.GetBytes(character), true);
            cases.Add($"{name} on a line after", [], Encoding.UTF8.GetBytes(character + "\n"), true);
        }

        foreach (var (name, bytes) in new (string, byte[])[]
                 {
                     ("a byte order mark", [0xEF, 0xBB, 0xBF]), ("a zero-width space", [0xE2, 0x80, 0x8B]), ("a NUL", [0]),
                     ("a file separator", [0x1C]), ("a next line in Latin-1", [0x85]), ("a no-break space in Latin-1", [0xA0]),
                     ("an ideographic space cut off", [0xE3, 0x80]), ("a letter", [(byte)'x']), ("a letter after an em space", [0xE2, 0x80, 0x83, (byte)'x']),
                 })
        {
            cases.Add($"{name} on a line before", [.. bytes, (byte)'\n'], [], false);
            cases.Add($"{name} after", [], bytes, false);
            cases.Add($"{name} on a line after", [], [.. bytes, (byte)'\n'], false);
        }

        // Up to 1024 bytes before, each line's end counted as one, and fewer than 1024 after: an
        // ideographic space is three of them.
        var spaces = Encoding.UTF8.GetBytes(new string('\u3000', 341));
        cases.Add("1024 bytes before", [.. spaces, (byte)'\n'], [], true);
        cases.Add("1025 bytes before", [.. spaces, (byte)'\n', (byte)'\n'], [], false);
        cases.Add("1023 bytes after", [], spaces, true);
        cases.Add("1024 bytes after", [], [.. spaces, (byte)'\n'], false);

        return cases;
    }

    [Theory]
    [MemberData(nameof(AroundTheArmor))]
    public async Task WhatStandsAroundTheArmor_IsWhitespaceAsUnicodeHasIt(string what, byte[] before, byte[] after, bool opens)
    {
        using var key = X25519Identity.Generate();
        byte[] file = [.. before, .. Armored(key), .. after];

        foreach (var (way, read) in WaysToRead.Decrypting(new Identities(key)).Append(WaysToRead.DecodingArmor))
        {
            var refusal = await Record.ExceptionAsync(() => read(file));

            Assert.True(opens ? refusal is null : refusal is AgeFormatException, $"{what}, {way}: {refusal?.Message ?? "opened"}");
        }

        if (opens)
            Assert.Equal(Plaintext, new Identities(key).Decrypt(file));
    }

    [SkippableTheory]
    [MemberData(nameof(AroundTheArmor))]
    public void Interop_WhatStandsAroundTheArmor_IsTheSameToGoAge(string what, byte[] before, byte[] after, bool opens)
    {
        Skip.IfNot(AgeCli.Available, "age CLI not found on PATH");
        using var key = X25519Identity.Generate();
        byte[] file = [.. before, .. Armored(key), .. after];

        var refusal = Record.Exception(() => Assert.Equal(Plaintext, AgeCli.Decrypt(key.ToSecretString() + "\n", file)));

        Assert.True(opens ? refusal is null : refusal is InvalidOperationException, $"{what}: {refusal?.Message ?? "opened"}");
    }

    // Armor is told from a binary file by looking ahead, and a character may be cut in two where
    // the look ends. So the same three bytes, in front of the armor at every distance.
    [Fact]
    public async Task ACharacterCutInTwoWhereTheLookAheadEnds_IsReadWhole()
    {
        using var key = X25519Identity.Generate();

        foreach (var (way, read) in WaysToRead.Decrypting(new Identities(key)))
        {
            for (var at = 0; at <= 280; at++)
            {
                byte[] file = [.. Enumerable.Repeat((byte)'\n', at), .. "\u3000\n"u8, .. Armored(key)];
                Assert.True(await Record.ExceptionAsync(() => read(file)) is null, $"{way}: a character {at} bytes in");
            }
        }
    }

    private static readonly byte[] Plaintext = "whitespace around armor"u8.ToArray();

    private static byte[] Armored(X25519Identity key) =>
        new Recipients(key.Recipient).Encrypt(Plaintext, new AgeEncryptOptions { Armor = true });

    // --- Key files ----------------------------------------------------------------------------

    // A line ends at LF, or at the end of the file, with one CR before it (Go's bufio.ScanLines).
    // A CR more is part of the line: such a line is no key, and not empty. A comment may end in
    // anything. What the file looks like around its key, and whether it is read.
    public static TheoryData<string, Func<string, string>, bool> KeyFiles => new()
    {
        { "LF", key => $"{key}\n", true },
        { "CRLF", key => $"{key}\r\n", true },
        { "a CR at the end of the file", key => $"{key}\r", true },
        { "CR and CRLF", key => $"{key}\r\r\n", false },
        { "two CRs at the end of the file", key => $"{key}\r\r", false },
        { "an empty CRLF line", key => $"\r\n{key}\n", true },
        { "a line of one CR", key => $"\r\r\n{key}\n", false },
        { "a comment that ends in CR and CRLF", key => $"# mine\r\r\n{key}\n", true },
    };

    [Theory]
    [MemberData(nameof(KeyFiles))]
    public void AKeyFilesLines_EndAsGoReadsThem(string what, Func<string, string> file, bool read)
    {
        using var classic = X25519Identity.Generate();
        using var postQuantum = MlKem768X25519Identity.Generate();

        foreach (var (parser, parse) in new (string, Action)[]
                 {
                     ("Identities.Parse", () => Identities.Parse(file(classic.ToSecretString())).Dispose()),
                     ("Recipients.Parse", () => Recipients.Parse(file(classic.Recipient.ToString()))),
                     ("Recipients.ParsePostQuantum", () => Recipients.ParsePostQuantum(file(postQuantum.Recipient.ToString()!))),
                 })
        {
            var refusal = Record.Exception(parse);

            Assert.True(read ? refusal is null : refusal is FormatException, $"{what}, {parser}: {refusal?.Message ?? "read"}");
        }
    }

    [SkippableTheory]
    [MemberData(nameof(KeyFiles))]
    public void Interop_AKeyFilesLines_EndTheSameToGoAge(string what, Func<string, string> file, bool read)
    {
        Skip.IfNot(AgeCli.Available, "age CLI not found on PATH");
        using var key = X25519Identity.Generate();
        var ciphertext = new Recipients(key.Recipient).Encrypt(Plaintext);

        foreach (var (option, use) in new (string, Action)[]
                 {
                     ("-i", () => AgeCli.Decrypt(file(key.ToSecretString()), ciphertext)),
                     ("-R", () => AgeCli.EncryptToRecipientsFile(Plaintext, file(key.Recipient.ToString()))),
                 })
        {
            var refusal = Record.Exception(use);

            Assert.True(read ? refusal is null : refusal is InvalidOperationException, $"{what}, {option}: {refusal?.Message ?? "read"}");
        }
    }

    // An SSH key is read up to the line's first CR (x/crypto: ParseAuthorizedKey), so such a line
    // is read however many it ends in.
    public static TheoryData<string, string> SshLineEnds => new()
    {
        { "", "\n" }, { "", "\r\n" }, { "", "\r\r\n" }, { "", "\r\r\r\n" },
        { " me@example", "\r\r\n" }, { " me@example\rmore", "\r\n" },
    };

    [Theory]
    [MemberData(nameof(SshLineEnds))]
    public void AnSshKeyInARecipientsFile_IsReadUpToACr(string comment, string lineEnd)
    {
        using var identity = SshIdentity.Parse(SshKeys.Ed25519Pem());

        var parsed = Assert.Single(Recipients.Parse(SshLine(identity) + comment + lineEnd));

        Assert.Equal(Plaintext, new Identities(identity).Decrypt(new Recipients(parsed).Encrypt(Plaintext)));
    }

    [SkippableTheory]
    [MemberData(nameof(SshLineEnds))]
    public void Interop_AnSshKeyInARecipientsFile_IsReadUpToACrByGoAge(string comment, string lineEnd)
    {
        Skip.IfNot(AgeCli.Available, "age CLI not found on PATH");
        using var identity = SshIdentity.Parse(SshKeys.Ed25519Pem());

        var file = AgeCli.EncryptToRecipientsFile(Plaintext, SshLine(identity) + comment + lineEnd);

        Assert.Equal(Plaintext, new Identities(identity).Decrypt(file));
    }

    // The key's type and the key, without a comment.
    private static string SshLine(IIdentityWithRecipient identity) =>
        string.Join(' ', identity.Recipient.ToString()!.Split(' ')[..2]);

    // --- Bech32 -------------------------------------------------------------------------------

    // go-age folds ASCII letters only (internal/bech32): Unicode case folding turns U+212A KELVIN
    // SIGN into k, which made "AGE-SECRET-KEY-1…" read as a valid key here.
    [Fact]
    public void AKeyWithANonAsciiLetter_IsRefused()
    {
        using var key = X25519Identity.Generate();
        var kelvin = key.ToSecretString().Replace("KEY", "KEY");

        Assert.Throws<FormatException>(() => X25519Identity.Parse(kelvin));
        Assert.Throws<FormatException>(() => Identities.Parse(kelvin));
        Assert.Throws<FormatException>(() => Bech32.Decode("age1Kqqqqqqqq"));
    }
}
