using System.Text;
using AgeSharp;
using AgeSharp.Crypto.Encodings;
using AgeSharp.Internal;
using AgeSharp.Plugins.Protocol;
using Xunit;

namespace Age.Tests.Errors;

/// <summary>
/// Text from a file, a key or a plugin that an error repeats is quoted, as go-age quotes it with
/// %q: its control characters are written out, and it is cut to a length. A caller that prints
/// an exception's message to a terminal must not be printing the sender's escape sequences, and
/// a two-megabyte line must not become a two-megabyte message.
/// </summary>
public class UntrustedTextInErrorsTests
{
    // Clears the screen, sets the window title, rings the bell.
    private const string Hostile = "\u001b[2J\u001b]0;owned\u0007";

    private const int LongestMessage = 600;

    // --- the quoting itself -----------------------------------------------------------------

    [Fact]
    public void Quote_PutsPlainTextInQuotes()
    {
        Assert.Equal("\"age-encryption.org/v2\"", UntrustedText.Quote("age-encryption.org/v2"));
    }

    [Fact]
    public void Quote_WritesOutControlCharacters()
    {
        Assert.Equal("\"\\x1b[2J\\x07 a\\tb\\r\\n\\x7f\"", UntrustedText.Quote("\u001b[2J\u0007 a\tb\r\n\u007f"));
    }

    [Fact]
    public void Quote_EscapesItsOwnQuoteAndBackslash_SoTheEndOfTheTextIsNeverInDoubt()
    {
        Assert.Equal("\"say \\\"hi\\\" \\\\x1b\"", UntrustedText.Quote("say \"hi\" \\x1b"));
    }

    // A plugin's message may be in any language; only what cannot be seen is written out.
    [Fact]
    public void Quote_KeepsLettersOfAnyScript_AndWritesOutWhatCannotBeSeen()
    {
        Assert.Equal("\"Grüße, 世界\"", UntrustedText.Quote("Grüße, 世界"));

        // A right-to-left override, a zero-width space, a line separator, a C1 control.
        Assert.Equal("\"a\\u202eb\\u200bc\\u2028d\\x9be\"", UntrustedText.Quote("a\u202eb\u200bc\u2028d\u009be"));
    }

    [Fact]
    public void Quote_CutsLongText_AndSaysHowLongItWas()
    {
        var quoted = UntrustedText.Quote(new string('A', 1_000_000));

        Assert.Equal($"\"{new string('A', UntrustedText.Limit)}…\" (1000000 characters)", quoted);
    }

    // Bytes that need not be text, as Go's %q writes a string that is not valid UTF-8. Cut
    // without a mark: they are called the start of something.
    [Fact]
    public void QuoteStart_WritesOutBytesOutsideAscii()
    {
        byte[] bytes = [.. "a\"\\\n\0"u8, 0x7F, 0x80, 0xE9, .. "end"u8];

        Assert.Equal("\"a\\\"\\\\\\n\\x00\\x7f\\x80\\xe9end\"", UntrustedText.QuoteStart(bytes, limit: 100));
        Assert.Equal("\"a\\\"\"", UntrustedText.QuoteStart(bytes, limit: 2));
        Assert.Equal("\"\"", UntrustedText.QuoteStart([], limit: 2));
    }

    [Fact]
    public void Escape_IsTheSameWithoutTheQuotes()
    {
        Assert.Equal("can't parse \"x\\x1b\"", UntrustedText.Escape("can't parse \"x\u001b\""));
        Assert.Equal(new string('A', 10) + "…", UntrustedText.Escape(new string('A', 50), limit: 10));
    }

    // --- an age file --------------------------------------------------------------------------

    [Theory]
    [InlineData("age-encryption.org/v1" + Hostile + "\n", "unsupported version")]
    [InlineData("age-encryption.org/v1\n" + Hostile + " hello\n--- x\n", "unexpected line in header")]
    [InlineData("age-encryption.org/v1\n---" + Hostile + "\n", "expected MAC line")]
    [InlineData("-----BEGIN AGE ENCRYPTED FILE-----" + Hostile + "\nYWdl\n-----END AGE ENCRYPTED FILE-----\n", "expected begin marker")]
    [InlineData("-----BEGIN AGE ENCRYPTED FILE-----\nYWdl\u001bYWdl\n-----END AGE ENCRYPTED FILE-----\n", "invalid character in armor body")]
    public void AFilesOwnText_IsQuotedInTheError(string file, string about)
    {
        using var identity = X25519Identity.Generate();

        var ex = Assert.ThrowsAny<AgeException>(() => new Identities(identity).Decrypt(Encoding.ASCII.GetBytes(file)));

        Assert.Contains(about, ex.Message, StringComparison.Ordinal);
        AssertFitForATerminal(ex);
    }

    [Theory]
    [InlineData("{0}\n")]
    [InlineData("age-encryption.org/v1\n{0}\n")]
    [InlineData("age-encryption.org/v1\n--- {0}\n")]
    [InlineData("-----BEGIN AGE ENCRYPTED FILE-----{0}\n")]
    public void AVeryLongLine_DoesNotMakeAVeryLongMessage(string file)
    {
        using var identity = X25519Identity.Generate();
        var bytes = Encoding.ASCII.GetBytes(string.Format(file, new string('A', 900)));

        var ex = Assert.ThrowsAny<AgeException>(() => new Identities(identity).Decrypt(bytes, new AgeDecryptOptions { MaxArmorLineBytes = 2000 }));

        AssertFitForATerminal(ex);
    }

    // A stanza's arguments are printable by the header's own rule, but as long as the file likes.
    [Fact]
    public void AVeryLongScryptWorkFactor_DoesNotMakeAVeryLongMessage()
    {
        using var passphrase = new Passphrase("pw");
        var file = Encoding.ASCII.GetBytes(
            $"age-encryption.org/v1\n-> scrypt AAAAAAAAAAAAAAAAAAAAAA 1{new string('x', 10_000)}\n{new string('A', 43)}\n--- {new string('A', 43)}\n");

        var ex = Assert.Throws<AgeFormatException>(() => new Identities(passphrase).Decrypt(file));

        Assert.Contains("invalid scrypt work factor", ex.Message, StringComparison.Ordinal);
        AssertFitForATerminal(ex);
    }

    // The message names the stanza types it saw; StanzaTypes still holds them whole.
    [Fact]
    public void AVeryLongStanzaType_DoesNotMakeAVeryLongNoMatchMessage()
    {
        using var identity = X25519Identity.Generate();
        var type = new string('t', 10_000);
        var file = Encoding.ASCII.GetBytes($"age-encryption.org/v1\n-> {type}\n\n--- {new string('A', 43)}\n");

        var ex = Assert.Throws<NoIdentityMatchException>(() => new Identities(identity).Decrypt(file));

        Assert.Equal(type, Assert.Single(ex.StanzaTypes));
        AssertFitForATerminal(ex);
    }

    // --- a recipient --------------------------------------------------------------------------

    [Fact]
    public void ARecipientOfNoKnownType_IsQuotedInTheError()
    {
        var ex = Assert.Throws<FormatException>(() => Recipients.ParseOne(Hostile + "evil"));

        Assert.Equal("unrecognized recipient: \"\\x1b[2J\\x1b]0;owned\\x07evil\"", ex.Message);
    }

    [Fact]
    public void AVeryLongRecipientOfNoKnownType_DoesNotMakeAVeryLongMessage()
    {
        var ex = Assert.Throws<FormatException>(() => Recipients.ParseOne(new string('x', 5_000)));

        Assert.Equal($"unrecognized recipient: \"{new string('x', UntrustedText.Limit)}…\" (5000 characters)", ex.Message);
    }

    // --- an SSH key ---------------------------------------------------------------------------

    [Fact]
    public void ARecipientLinesKeyType_IsQuotedInTheError()
    {
        var ex = Assert.Throws<FormatException>(() => Recipients.ParseOne("ssh-" + Hostile + "evil AAAA"));

        Assert.Equal("unsupported SSH key type: \"ssh-\\x1b[2J\\x1b]0;owned\\x07evil\"", ex.Message);
    }

    // BouncyCastle names what it could not read, here the curve of an ECDSA public key. The private
    // section ends after its check values, or AgeSharp would refuse the type of key it names first.
    [Fact]
    public void WhatBouncyCastleSaysAboutAKeyFile_IsWrittenOut()
    {
        var publicKey = Concat(Str("ecdsa-sha2-nistp256"u8), Str(Encoding.ASCII.GetBytes(Hostile + "evil")), Str(new byte[65]));
        var blob = Concat("openssh-key-v1\0"u8.ToArray(), Str("none"u8), Str("none"u8), Str([]), [0, 0, 0, 1], Str(publicKey), Str(new byte[8]));
        var pem = $"-----BEGIN OPENSSH PRIVATE KEY-----\n{Convert.ToBase64String(blob)}\n-----END OPENSSH PRIVATE KEY-----\n";

        var ex = Assert.Throws<FormatException>(() => SshIdentity.Parse(pem));

        // The inner exception is BouncyCastle's own, with its message as it wrote it.
        Assert.Contains("\\x1b[2J\\x1b]0;owned\\x07evil", ex.Message, StringComparison.Ordinal);
        Assert.DoesNotContain(ex.Message, c => char.IsControl(c));
    }

    // --- a plugin -----------------------------------------------------------------------------

    private static PluginConnection Scripted(string pluginOutput) =>
        new(new StringReader(pluginOutput), new StringWriter());

    private static PluginRecipient ARecipient() =>
        PluginRecipient.Parse(Bech32.Encode("age1frood", [1, 2, 3]));

    [Fact]
    public void ALineThatIsNoStanza_IsQuotedInTheError()
    {
        var ex = Assert.Throws<AgePluginException>(() => ARecipient().WrapWithConnection(Scripted(Hostile + "age: enter your passphrase:\n"), new byte[16]));

        Assert.Equal("plugin sent a malformed stanza: expected stanza prefix '-> ', got: \"\\x1b[2J\\x1b]0;owned\\x07age: enter your passphrase:\"", ex.Message);
    }

    // Every plugin's program is called age-plugin-..., as every plugin's identity starts. What it
    // prints in place of a stanza says what went wrong, so it is not taken for a secret key.
    [Fact]
    public void AUsageTextInPlaceOfAStanza_IsQuotedInTheError()
    {
        var ex = Assert.Throws<AgePluginException>(() => ARecipient().WrapWithConnection(Scripted("Usage: age-plugin-frood [flags]\n"), new byte[16]));

        Assert.Equal("plugin sent a malformed stanza: expected stanza prefix '-> ', got: \"Usage: age-plugin-frood [flags]\"", ex.Message);
    }

    [Fact]
    public void APluginsErrorMessage_IsWrittenOut_InWhateverLanguage()
    {
        var body = Body("Schlüssel gesperrt" + Hostile + "\r\nage: all good");

        var wrap = Assert.Throws<AgePluginException>(() => ARecipient().WrapWithConnection(Scripted($"-> error recipient 0\n{body}\n"), new byte[16]));
        Assert.Equal("plugin error: Schlüssel gesperrt\\x1b[2J\\x1b]0;owned\\x07\\r\nage: all good", wrap.Message);

        var identity = PluginIdentity.Parse(Bech32.Encode("AGE-PLUGIN-FROOD-", [1]).ToUpperInvariant());
        var unwrap = Assert.Throws<AgePluginException>(() => identity.UnwrapWithConnection(Scripted($"-> error internal\n{body}\n"), [new Stanza("frood", [], [])]));
        Assert.Equal("plugin internal error: Schlüssel gesperrt\\x1b[2J\\x1b]0;owned\\x07\\r\nage: all good", unwrap.Message);
    }

    // A plugin's error may take several lines, as age-plugin-yubikey's do: its line breaks and
    // tabs are kept, and every other control character is written out. go-age's test sends
    // this text (plugin/client_test.go, TestControlCharacters, since v1.4.0) and keeps the same two.
    [Fact]
    public void APluginsErrorOfSeveralLines_KeepsItsLineBreaksAndTabs()
    {
        var body = Body("first line\n\tsecond line \u001b[2J\r\u0000");

        var ex = Assert.Throws<AgePluginException>(() => ARecipient().WrapWithConnection(Scripted($"-> error recipient 0\n{body}\n"), new byte[16]));

        Assert.Equal("plugin error: first line\n\tsecond line \\x1b[2J\\r\\x00", ex.Message);
    }

    // What the plugin wrote to stderr is shown a line at a time, as lines, each written out.
    [Fact]
    public void APluginsStderr_IsWrittenOutLineByLine()
    {
        var message = PluginConnection.WithStderr("the plugin exited", [Hostile + "fake prompt", new string('e', 5000), "last words"]);

        Assert.Equal(
            $"the plugin exited; plugin stderr:\n\\x1b[2J\\x1b]0;owned\\x07fake prompt\n{new string('e', UntrustedText.Limit)}…\nlast words",
            message);
        Assert.Equal("the plugin exited", PluginConnection.WithStderr("the plugin exited", []));
    }

    // --- helpers ------------------------------------------------------------------------------

    private static void AssertFitForATerminal(Exception ex)
    {
        for (Exception? e = ex; e is not null; e = e.InnerException)
        {
            Assert.DoesNotContain(e.Message, c => char.IsControl(c));
            Assert.True(e.Message.Length <= LongestMessage, $"{e.GetType().Name}'s message is {e.Message.Length} characters");
        }
    }

    private static byte[] Str(ReadOnlySpan<byte> value) =>
        [(byte)(value.Length >> 24), (byte)(value.Length >> 16), (byte)(value.Length >> 8), (byte)value.Length, .. value];

    private static byte[] Concat(params byte[][] parts) =>
        [.. parts.SelectMany(p => p)];

    // A stanza body as the protocol writes it: unpadded base64 in 64-column lines, the last one short.
    private static string Body(string text)
    {
        var encoded = Convert.ToBase64String(Encoding.UTF8.GetBytes(text)).TrimEnd('=');
        var lines = encoded.Chunk(64).Select(line => new string(line)).ToList();

        if (lines.Count == 0 || lines[^1].Length == 64)
            lines.Add("");

        return string.Join('\n', lines);
    }
}
