using AgeSharp;
using AgeSharp.Crypto.Encodings;
using AgeSharp.Plugins.Protocol;
using Xunit;

namespace Age.Tests.Plugins.Protocol;

/// <summary>
/// C6 / C7 — a plugin binary is a separate process that may be buggy or hostile. Its stderr
/// must not be able to deadlock us, and nothing it sends may surface as a raw BCL exception
/// out of methods documented to throw <see cref="AgePluginException"/>.
/// </summary>
public class PluginRobustnessTests
{
    private static string MakePluginRecipient(string name)
        => Bech32.Encode($"age1{name}", [0x01, 0x02, 0x03]);

    private static PluginConnection Scripted(string pluginOutput)
        => new(new StringReader(pluginOutput), new StringWriter());

    // --- C7: a misbehaving plugin produces AgePluginException, never a raw BCL type ---

    [Fact]
    public void BodyThatIsNotBase64_IsAPluginException()
    {
        var recipient = PluginRecipient.Parse(MakePluginRecipient("bad"));
        var conn = Scripted("-> recipient-stanza 0 bad\n!!!!not base64!!!!\n");

        var ex = Assert.Throws<AgePluginException>(() => recipient.WrapWithConnection(conn, new byte[16]));
        Assert.Equal("plugin sent a malformed stanza: invalid base64 input", ex.Message);
    }

    [Fact]
    public void PaddedBody_IsAPluginException()
    {
        var recipient = PluginRecipient.Parse(MakePluginRecipient("bad"));
        var conn = Scripted("-> recipient-stanza 0 bad\nQUFB=\n");

        Assert.Throws<AgePluginException>(() => recipient.WrapWithConnection(conn, new byte[16]));
    }

    // Two consecutive spaces are enough — no exotic bytes required.
    [Fact]
    public void EmptyStanzaArgument_IsAPluginException()
    {
        var recipient = PluginRecipient.Parse(MakePluginRecipient("bad"));
        var conn = Scripted("-> recipient-stanza 0 X25519  extra\nQUFBQQ\n");

        var ex = Assert.Throws<AgePluginException>(() => recipient.WrapWithConnection(conn, new byte[16]));
        Assert.Equal("plugin sent a malformed stanza: stanza type/argument cannot be empty", ex.Message);
    }

    [Fact]
    public void ControlCharacterInStanzaType_IsAPluginException()
    {
        var recipient = PluginRecipient.Parse(MakePluginRecipient("bad"));
        var conn = Scripted("-> recipient-stanza 0 X25519 aaa\nQUFBQQ\n");

        var ex = Assert.Throws<AgePluginException>(() => recipient.WrapWithConnection(conn, new byte[16]));
        Assert.Contains("invalid character", ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void ReadFromABrokenPipe_IsAPluginException()
    {
        var recipient = PluginRecipient.Parse(MakePluginRecipient("dead"));
        var conn = new PluginConnection(new BrokenPipeReader(), new StringWriter());

        var ex = Assert.Throws<AgePluginException>(() => recipient.WrapWithConnection(conn, new byte[16]));
        Assert.Contains("the pipe broke", ex.Message, StringComparison.Ordinal);
    }

    private sealed class BrokenPipeReader : TextReader
    {
        public override int Read() => throw new IOException("the pipe broke");
    }

    // A plugin that has already died leaves us writing into a closed pipe. Which side notices
    // first is a timing accident — the client sends its whole request before reading a byte — so
    // on a fast exit the write breaks and on a slow one the read does. Both must report the same
    // way. Driven through a throwing writer so it is deterministic on every platform, rather than
    // depending on winning a race with a real process.
    [Fact]
    public void WriteToADeadPlugin_IsAPluginException()
    {
        var recipient = PluginRecipient.Parse(MakePluginRecipient("dead"));
        var conn = new PluginConnection(new StringReader(""), new BrokenPipeWriter());

        var ex = Assert.Throws<AgePluginException>(() => recipient.WrapWithConnection(conn, new byte[16]));

        Assert.Contains("exited before the request could be sent", ex.Message, StringComparison.Ordinal);
        Assert.IsType<IOException>(ex.InnerException);
    }

    private sealed class BrokenPipeWriter : TextWriter
    {
        public override System.Text.Encoding Encoding => System.Text.Encoding.ASCII;

        public override void Write(char value) => throw new IOException("Broken pipe");

        public override void Write(string? value) => throw new IOException("Broken pipe");
    }

    [Fact]
    public void MalformedPluginInput_IsAlwaysCatchableAsAgeException()
    {
        // The documented contract: catch (AgeException) is sufficient for callers.
        foreach (var transcript in new[]
                 {
                     "-> recipient-stanza 0 bad\n!!!!\n",
                     "-> recipient-stanza 0 X25519  x\nQUFBQQ\n",
                     "-> recipient-stanza 0 ab\nQUFBQQ\n",
                 })
        {
            var recipient = PluginRecipient.Parse(MakePluginRecipient("bad"));
            var conn = Scripted(transcript);

            var ex = Record.Exception(() => recipient.WrapWithConnection(conn, new byte[16]));

            Assert.NotNull(ex);
            Assert.IsAssignableFrom<AgeException>(ex);
        }
    }
}
