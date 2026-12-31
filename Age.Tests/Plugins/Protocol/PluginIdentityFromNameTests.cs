using AgeSharp;
using AgeSharp.Plugins.Protocol;
using Xunit;

namespace Age.Tests.Plugins.Protocol;

/// <summary>
/// A plugin identity made from the plugin's name alone, as go-age's <c>NewIdentityWithoutData</c>
/// (<c>age -j NAME</c>): a valid identity string that carries no data.
/// </summary>
public class PluginIdentityFromNameTests
{
    // An identity of go-age's age-plugin-batchpass, up to the checksum.
    private const string Batchpass = "AGE-PLUGIN-BATCHPASS-1";

    [Theory]
    [InlineData("yubikey")]
    [InlineData("my-plugin")]
    [InlineData("a+b.c_d1")]
    public void ItNamesThePlugin_AndCarriesNoData(string name)
    {
        var identity = PluginIdentity.FromPluginName(name);

        var (parsedName, data) = PluginKeys.ParseIdentity(identity.ToSecretString());
        Assert.Equal(name, identity.PluginName);
        Assert.Equal(name, parsedName);
        Assert.Empty(data);
    }

    [Fact]
    public void ItReadsBackThroughParse()
    {
        var identity = PluginIdentity.FromPluginName("batchpass");

        Assert.StartsWith(Batchpass, identity.ToSecretString(), StringComparison.Ordinal);
        Assert.Equal("batchpass", PluginIdentity.Parse(identity.ToSecretString()).PluginName);
        Assert.Equal("batchpass", Assert.IsType<PluginIdentity>(Identities.ParseOne(identity.ToSecretString())).PluginName);
    }

    // The name becomes the name of a program to run.
    [Theory]
    [InlineData("")]
    [InlineData("../evil")]
    [InlineData("a/b")]
    [InlineData("a\\b")]
    [InlineData("a b")]
    [InlineData("é")]
    public void AnInvalidName_IsRefused(string name)
    {
        Assert.Throws<FormatException>(() => PluginIdentity.FromPluginName(name));
    }

    [Fact]
    public void ANullName_IsRefused()
    {
        Assert.Throws<ArgumentNullException>(() => PluginIdentity.FromPluginName(null!));
    }

    [Fact]
    public void Unwrapping_SendsTheIdentity_AndTalksThroughTheCallbacks()
    {
        var callbacks = new RecordingCallbacks();
        var identity = PluginIdentity.FromPluginName("yubikey", callbacks);
        var fileKey = Enumerable.Range(0, FileKey.Size).Select(i => (byte)i).ToArray();

        var replies = new StringWriter();
        var plugin = new PluginConnection(new StringReader(""), replies);
        plugin.WriteStanza("msg", [], "touch your key"u8.ToArray());
        plugin.WriteStanza("file-key", ["0"], fileKey);
        plugin.WriteStanza("done", [], []);

        var sent = new StringWriter();
        using var conn = new PluginConnection(new StringReader(replies.ToString()), sent);
        var unwrapped = identity.UnwrapWithConnection(conn, [new Stanza("yubikey", ["arg"], new byte[32])]);

        Assert.Equal(fileKey, unwrapped);
        Assert.Contains($"-> add-identity {identity.ToSecretString()}\n", sent.ToString());
        Assert.Equal([("yubikey", "touch your key")], callbacks.Messages);
    }

    private sealed class RecordingCallbacks : IPluginCallbacks
    {
        public List<(string Plugin, string Message)> Messages { get; } = [];

        public void DisplayMessage(string plugin, string message) => Messages.Add((plugin, message));
        public string? RequestValue(string plugin, string prompt) => null;
        public char[]? RequestSecret(string plugin, string prompt) => null;
        public bool Confirm(string plugin, string message, string yes, string? no) => false;
    }
}
