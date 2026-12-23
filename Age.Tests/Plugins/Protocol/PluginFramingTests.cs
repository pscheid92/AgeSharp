using System.Text;
using AgeSharp;
using AgeSharp.Plugins.Protocol;
using Xunit;

namespace Age.Tests.Plugins.Protocol;

/// <summary>
/// The plugin protocol frames what it says as stanzas, and they are read by the rules a file's
/// header is read by, with the one parser, as go-age reads both: a line ends at LF and nowhere
/// else, holds no CR and nothing outside ASCII, and a stanza has only so many arguments. A
/// second parser used to read them here, by laxer rules of its own.
/// </summary>
public class PluginFramingTests
{
    private static readonly AgePlugin Frood = new("frood");
    private static readonly string Recipient = Frood.EncodeRecipient([1]);
    private static readonly string Identity = Frood.EncodeIdentity([1]);

    private static PluginConnection Scripted(string pluginOutput) =>
        new(new StringReader(pluginOutput), new StringWriter());

    private static AgePluginException WrapFails(string pluginOutput) =>
        Assert.Throws<AgePluginException>(() => PluginRecipient.Parse(Recipient).WrapWithConnection(Scripted(pluginOutput), new byte[16]));

    // --- what the client reads from a plugin --------------------------------------------------

    [Theory]
    [InlineData("-> recipient-stanza 0 t\rQUFB\r-> done\r\r")]
    [InlineData("-> recipient-stanza 0 t\r\nQUFB\r\n-> done\r\n\r\n")]
    [InlineData("-> recipient-stanza 0 t\nQUFB\r\n-> done\n\n")]
    public void ACarriageReturnFromAPlugin_IsRefused(string pluginOutput)
    {
        var ex = WrapFails(pluginOutput);

        Assert.Equal("plugin sent a malformed stanza: CR characters are not allowed", ex.Message);
    }

    [Fact]
    public void ACharacterOutsideAsciiFromAPlugin_IsRefused()
    {
        var ex = WrapFails("-> recipient-stanza 0 t a\u00e9b\nQUFB\n-> done\n\n");

        Assert.Equal("plugin sent a character outside ASCII: U+00E9", ex.Message);
    }

    // A stanza forwarded to a plugin carries two arguments more than it had in the header, the
    // file's index and its own type, so the protocol's bound is the header's and two.
    [Fact]
    public void AStanzaFromAPlugin_MayHaveAsManyArgumentsAsAForwardedHeaderStanza_AndNoMore()
    {
        static string Output(int arguments) =>
            $"-> recipient-stanza {string.Join(' ', Enumerable.Repeat("a", arguments))}\nQUFB\n-> done\n\n";

        // 0, the stanza's type, and 128 arguments of its own.
        var stanzas = PluginRecipient.Parse(Recipient).WrapWithConnection(Scripted(Output(130).Replace("recipient-stanza a", "recipient-stanza 0", StringComparison.Ordinal)), new byte[16]).Stanzas;
        Assert.Equal(128, Assert.Single(stanzas).Args.Count);

        var ex = WrapFails(Output(131));
        Assert.Equal("plugin sent a malformed stanza: stanza has more than 130 arguments", ex.Message);
    }

    [Theory]
    [InlineData("-> recipient-stanza 0 t\nQUFB\n-> msg\naGk", "the plugin's output ended partway through a line")]
    [InlineData("-> recipient-stanza 0 t\nQUFB\n-> done", "the plugin's output ended partway through a line")]
    [InlineData("-> recipient-stanza 0 t\n", "the plugin's output ended partway through a stanza")]
    public void OutputThatEndsPartwayThroughAStanza_IsSaidToHaveEndedThere(string pluginOutput, string expected)
    {
        var ex = WrapFails(pluginOutput);

        Assert.Equal(expected, ex.Message);
    }

    // The words are the one parser's, with who sent the stanza in front.
    [Theory]
    [InlineData("-> recipient-stanza 0 bad\n!!!!not base64!!!!\n", "plugin sent a malformed stanza: invalid base64 input")]
    [InlineData("-> recipient-stanza 0 bad\nQUFB=\n", "plugin sent a malformed stanza: base64 input must not contain padding")]
    [InlineData("-> recipient-stanza 0 X25519  extra\nQUFBQQ\n", "plugin sent a malformed stanza: stanza type/argument cannot be empty")]
    [InlineData("-> recipient-stanza 0 X25519 a\u0001a\nQUFBQQ\n", "plugin sent a malformed stanza: invalid character in stanza type/argument: 0x01")]
    [InlineData("->  0 t\nQUFB\n", "plugin sent a malformed stanza: stanza must have at least a type")]
    [InlineData("-> recipient-stanza 0 t\n" + "QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFB\n", "plugin sent a malformed stanza: stanza body line exceeds 64 characters")]
    public void AMalformedStanzaFromAPlugin_IsNamedInTheParsersWords(string pluginOutput, string expected)
    {
        var ex = WrapFails(pluginOutput);

        Assert.Equal(expected, ex.Message);
    }

    // --- what a plugin reads from the client --------------------------------------------------

    private static (int Code, string Stderr, List<Stanza> Seen) Serve(byte[] clientInput)
    {
        var seen = new List<Stanza>();
        var plugin = new AgePlugin("frood");
        plugin.HandleIdentity(_ => new Recording(seen));

        var stderr = new StringWriter();
        var code = plugin.Run(["--age-plugin=identity-v1"], new MemoryStream(clientInput), new MemoryStream(), stderr);
        return (code, stderr.ToString(), seen);
    }

    [Fact]
    public void ACarriageReturnFromTheClient_EndsTheSession()
    {
        var (code, stderr, seen) = Serve(Encoding.ASCII.GetBytes($"-> add-identity {Identity}\r\n\r\n-> recipient-stanza 0 frood\r\nQUFB\r\n-> done\r\n\r\n"));

        Assert.Equal(1, code);
        Assert.Contains("client sent a malformed stanza: CR characters are not allowed", stderr, StringComparison.Ordinal);
        Assert.Empty(seen);
    }

    // The bytes themselves, not characters: a reader that decoded them as ASCII would have made
    // the byte a question mark before any rule saw it.
    [Fact]
    public void AByteOutsideAsciiFromTheClient_EndsTheSession()
    {
        byte[] input =
        [
            .. Encoding.ASCII.GetBytes($"-> add-identity {Identity}\n\n-> recipient-stanza 0 frood a"),
            0xFF,
            .. Encoding.ASCII.GetBytes("b\nQUFB\n-> done\n\n"),
        ];

        var (code, stderr, seen) = Serve(input);

        Assert.Equal(1, code);
        Assert.Contains("client sent a character outside ASCII: U+00FF", stderr, StringComparison.Ordinal);
        Assert.Empty(seen);
    }

    [Fact]
    public void ClientInputThatEndsPartwayThroughALine_EndsTheSession()
    {
        var (code, stderr, seen) = Serve(Encoding.ASCII.GetBytes($"-> add-identity {Identity}\n\n-> recipient-stanza 0 frood\nQUF"));

        Assert.Equal(1, code);
        Assert.Contains("the client's output ended partway through a line", stderr, StringComparison.Ordinal);
        Assert.Empty(seen);
    }

    // The whole way round: a header stanza with as many arguments as a header allows reaches the
    // plugin's identity through the client and the protocol.
    [Fact]
    public void AHeaderStanzaWithTheMostArguments_ReachesThePluginsIdentity()
    {
        var seen = new List<Stanza>();
        var plugin = new AgePlugin("frood");
        plugin.HandleIdentity(_ => new Recording(seen));
        var stanza = new Stanza("frood", [.. Enumerable.Repeat("a", 128)], [1, 2, 3]);

        var outcome = InProcessPlugin.Run(plugin, "identity-v1", conn => PluginIdentity.Parse(Identity).UnwrapWithConnection(conn, [stanza]));

        Assert.Null(outcome.ClientFailure);
        Assert.Equal(0, outcome.ExitCode);
        Assert.Equal(128, Assert.Single(seen).Args.Count);
    }

    private sealed class Recording(List<Stanza> seen) : IIdentity
    {
        public bool TryUnwrap(IReadOnlyList<Stanza> stanzas, Span<byte> fileKey)
        {
            seen.AddRange(stanzas);
            return false;
        }
    }

    // --- a plugin's key strings: lowercase recipients, uppercase identities, as go-age ---------

    [Fact]
    public void APluginRecipientInUppercase_IsRefused()
    {
        Assert.Equal(Recipient, PluginRecipient.Parse(Recipient).ToString());

        var ex = Assert.Throws<FormatException>(() => PluginRecipient.Parse(Recipient.ToUpperInvariant()));
        Assert.Equal("a plugin recipient must be lowercase", ex.Message);
    }

    [Fact]
    public void APluginIdentityInLowercase_IsRefused()
    {
        Assert.Equal(Identity, PluginIdentity.Parse(Identity).ToSecretString());

        var ex = Assert.Throws<FormatException>(() => PluginIdentity.Parse(Identity.ToLowerInvariant()));
        Assert.Equal("a plugin identity must be uppercase", ex.Message);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void APluginGivenAKeyInTheWrongCase_ReportsThatKey(bool recipient)
    {
        var plugin = new AgePlugin("frood");
        plugin.HandleRecipient(_ => new Wrapping());
        plugin.HandleIdentity(_ => new Recording([]));

        var outcome = InProcessPlugin.Run(plugin, recipient ? "recipient-v1" : "identity-v1", conn =>
        {
            if (recipient)
            {
                conn.WriteStanza("add-recipient", [Recipient.ToUpperInvariant()], []);
                conn.WriteStanza("wrap-file-key", [], new byte[16]);
            }
            else
            {
                conn.WriteStanza("add-identity", [Identity.ToLowerInvariant()], []);
                conn.WriteStanza("recipient-stanza", ["0", "frood"], [1]);
            }

            conn.WriteStanza("done", [], []);
            var reply = conn.ReadStanza();
            conn.WriteStanza("ok", [], []);
            return reply;
        });

        Assert.Null(outcome.ClientFailure);
        Assert.Equal(3, outcome.ExitCode);

        var reply = Assert.NotNull(outcome.Result);
        Assert.Equal("error", reply.Type);
        Assert.Equal([recipient ? "recipient" : "identity", "0"], reply.Args);
        Assert.Equal(recipient ? "a plugin recipient must be lowercase" : "a plugin identity must be uppercase", Encoding.UTF8.GetString(reply.Body));
    }

    private sealed class Wrapping : IRecipient
    {
        public IReadOnlyList<Stanza> Wrap(ReadOnlySpan<byte> fileKey) => [new Stanza("frood", [], [1])];
    }
}
