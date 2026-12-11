using AgeSharp;
using AgeSharp.Crypto.Encodings;
using AgeSharp.Plugins.Protocol;
using Xunit;

namespace Age.Tests.Plugins.Protocol;

/// <summary>
/// C4 / C5 — a plugin may answer one <c>wrap-file-key</c> with several stanzas (the spec's own
/// recipient-v1 example does exactly that), and on decryption every stanza of one header must be
/// offered under the same FILE_INDEX. Both were wrong: stanzas after the first were silently
/// discarded on encrypt, and on decrypt each was numbered as if it came from a separate file.
/// </summary>
public class PluginMultiStanzaTests
{
    private static string MakePluginRecipient(string name)
        => Bech32.Encode($"age1{name}", [0x01, 0x02, 0x03]);

    private static string MakePluginIdentity(string name)
        => Bech32.Encode($"age-plugin-{name}-", [0x01, 0x02, 0x03]).ToUpperInvariant();

    // Build a plugin transcript by writing it through a connection, so the framing is correct
    // by construction rather than by hand.
    private static string Transcript(Action<PluginConnection> script)
    {
        var output = new StringWriter();
        var writer = new PluginConnection(new StringReader(""), output);
        script(writer);
        return output.ToString();
    }

    private static string TwoStanzaResponse() => Transcript(c =>
    {
        c.WriteStanza("recipient-stanza", ["0", "multi-a"], [0xAA]);
        c.WriteStanza("recipient-stanza", ["0", "multi-b"], [0xBB]);
        c.WriteStanza("done", [], []);
    });

    // When IRecipient.Wrap returned a single Stanza, a plugin's second stanza could only be
    // refused or dropped. Wrap returns them all now, so this, and the header test in
    // RecipientIdentityContractTests, are what keep C4 fixed.
    [Fact]
    public void WrapAll_KeepsEveryStanzaThePluginProduced()
    {
        var recipient = PluginRecipient.Parse(MakePluginRecipient("multi"));
        var conn = new PluginConnection(new StringReader(TwoStanzaResponse()), new StringWriter());

        var stanzas = recipient.WrapWithConnection(conn, new byte[16]).Stanzas;

        Assert.Equal(2, stanzas.Count);
        Assert.Equal("multi-a", stanzas[0].Type);
        Assert.Equal("multi-b", stanzas[1].Type);
        Assert.Equal(0xAA, stanzas[0].Body.Span[0]);
        Assert.Equal(0xBB, stanzas[1].Body.Span[0]);
    }

    [Fact]
    public void Wrap_StillReturnsTheStanzaForASingleStanzaPlugin()
    {
        var recipient = PluginRecipient.Parse(MakePluginRecipient("solo"));
        var response = Transcript(c =>
        {
            c.WriteStanza("recipient-stanza", ["0", "solo-type", "arg1"], [0x01]);
            c.WriteStanza("done", [], []);
        });

        var conn = new PluginConnection(new StringReader(response), new StringWriter());
        var stanza = Assert.Single(recipient.WrapWithConnection(conn, new byte[16]).Stanzas);

        Assert.Equal("solo-type", stanza.Type);
        Assert.Equal("arg1", stanza.Args[0]);
    }

    [Fact]
    public void Unwrap_SendsEveryStanzaOfOneHeaderUnderFileIndexZero()
    {
        var identity = PluginIdentity.Parse(MakePluginIdentity("multi"));
        var response = Transcript(c =>
        {
            c.WriteStanza("file-key", ["0"], new byte[16]);
            c.WriteStanza("done", [], []);
        });

        var sentToPlugin = new StringWriter();
        var conn = new PluginConnection(new StringReader(response), sentToPlugin);

        List<Stanza> stanzas =
        [
            new("first", ["a1"], [1, 2, 3]),
            new("second", ["a2"], [4, 5, 6]),
            new("third", ["a3"], [7, 8, 9]),
        ];

        identity.UnwrapWithConnection(conn, stanzas);

        var sent = sentToPlugin.ToString();
        Assert.Contains("-> recipient-stanza 0 first a1", sent, StringComparison.Ordinal);
        Assert.Contains("-> recipient-stanza 0 second a2", sent, StringComparison.Ordinal);
        Assert.Contains("-> recipient-stanza 0 third a3", sent, StringComparison.Ordinal);

        // There is one header here, so nothing may be numbered as a second or third file.
        Assert.DoesNotContain("-> recipient-stanza 1 ", sent, StringComparison.Ordinal);
        Assert.DoesNotContain("-> recipient-stanza 2 ", sent, StringComparison.Ordinal);
    }
}
