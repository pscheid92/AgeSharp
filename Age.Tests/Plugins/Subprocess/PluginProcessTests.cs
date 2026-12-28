using AgeSharp;
using AgeSharp.Crypto.Encodings;
using AgeSharp.Internal;
using AgeSharp.Plugins.Protocol;
using Xunit;

namespace Age.Tests.Plugins.Subprocess;

/// <summary>
/// Tests that launch (or refuse to launch) a real plugin process. Everything here
/// touches the filesystem and, for the working-directory case, process-global state.
/// </summary>
[Collection(ProcessPath.Collection)]
public class PluginProcessTests
{
    private static string NewTempDir()
    {
        var dir = Path.Combine(Path.GetTempPath(), "agesharp-plugin-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        return dir;
    }

    /// <summary>
    /// Best-effort cleanup. On Windows a just-written executable is often still held open by the
    /// virus scanner, and a temp directory the OS will reclaim anyway must not decide whether a
    /// test passed — the assertions have already run by the time this is reached.
    /// </summary>
    private static void TryDeleteTempDir(string dir)
    {
        try
        {
            Directory.Delete(dir, recursive: true);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Left for the OS to reclaim.
        }
    }

    /// <summary>Writes an executable shell script that records the fact that it ran.</summary>
    private static string PlantScript(string directory, string fileName, string body)
    {
        var path = Path.Combine(directory, fileName);
        File.WriteAllText(path, "#!/bin/sh\n" + body);

        if (!OperatingSystem.IsWindows())
            File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);

        return path;
    }

    /// <summary>
    /// Plants a fake <c>age-plugin-&lt;name&gt;</c> that records having run, answers recipient-v1
    /// with one stanza, writes a few KiB to stderr, then holds stdin open until the client closes
    /// it — the lifecycle a real plugin has.
    /// </summary>
    /// <remarks>
    /// Cross-platform on purpose. S1 matters most on Windows, where <c>CreateProcess</c> searches
    /// the application directory and the working directory by documented design, so skipping the
    /// process tests there would leave the more dangerous platform unverified end to end.
    /// </remarks>
    private static string PlantFakePlugin(string directory, string pluginName, string stanzaType, string evidence, string? labels = null)
    {
        if (OperatingSystem.IsWindows())
        {
            // `more` drains stdin to EOF.
            var cmd = Path.Combine(directory, $"age-plugin-{pluginName}.CMD");
            File.WriteAllText(cmd,
                "@echo off\r\n" +
                $"echo ran>\"{evidence}\"\r\n" +
                "for /L %%i in (1,1,200) do echo plugin diagnostic noise 1>&2\r\n" +
                TypeAnswer(directory, pluginName,
                    (labels is null ? "" : $"-> labels {labels}\n\n") +
                    $"-> recipient-stanza 0 {stanzaType}\nQUFBQQ\n-> done\n\n") +
                "more >nul\r\n");
            return cmd;
        }

        return PlantScript(directory, $"age-plugin-{pluginName}",
            $"touch '{evidence}'\n" +
            "i=0; while [ $i -lt 200 ]; do echo 'plugin diagnostic noise' >&2; i=$((i+1)); done\n" +
            // A body ends at the first line under 64 characters, so the 6-char body needs no
            // terminator; an empty body is a multiple of 64 and does, hence the blank after done.
            (labels is null ? "" : $"printf '\\055> labels {labels}\\n\\n'\n") +
            $"printf '\\055> recipient-stanza 0 {stanzaType}\\nQUFBQQ\\n\\055> done\\n\\n'\n" +
            // Foreground: POSIX sh redirects a background job's stdin from /dev/null, so a
            // backgrounded drain would take EOF at once and the script would exit under the
            // client's writes.
            "cat >/dev/null\n");
    }

    /// <summary>
    /// The line of a Windows plugin script that writes the plugin's answer. The answer is kept
    /// in a file and written out with <c>type</c>, as it is: cmd's <c>echo</c> ends a line with
    /// CRLF, and the protocol's lines end with LF alone, so a CR is refused, as go-age refuses it.
    /// </summary>
    private static string TypeAnswer(string directory, string pluginName, string answer)
    {
        var path = Path.Combine(directory, $"{pluginName}.answer");
        File.WriteAllText(path, answer);
        return $"type \"{path}\"\r\n";
    }

    // --- S1: plugin binaries must never be resolved from the current working directory ---

    // Runs on every platform, including Windows — where CreateProcess searches the working
    // directory by design and this is therefore the most important place to assert it does not.
    [Fact]
    public void PluginConnection_NeverExecutesBinaryFromCurrentDirectory()
    {
        var dir = NewTempDir();
        var marker = Path.Combine(dir, "EXECUTED");

        // The plugin name has to be one nothing else could plausibly provide, so a hit
        // can only have come from the current directory.
        var name = "cwdprobe" + Guid.NewGuid().ToString("N")[..8];
        PlantFakePlugin(dir, name, "cwd-type", marker);

        var previous = Directory.GetCurrentDirectory();

        try
        {
            Directory.SetCurrentDirectory(dir);
            var ex = Assert.Throws<AgePluginException>(() => new PluginConnection(name, "recipient-v1"));
            Assert.Contains("plugin not found", ex.Message);
        }
        finally
        {
            Directory.SetCurrentDirectory(previous);
        }

        Assert.False(File.Exists(marker), "the planted binary in the current directory was executed");

        TryDeleteTempDir(dir);
    }

    [SkippableFact]
    public void PluginLocator_SkipsRelativeAndEmptyPathEntries()
    {
        Skip.If(OperatingSystem.IsWindows(), "planting an executable requires POSIX file modes");

        var dir = NewTempDir();
        var previous = Directory.GetCurrentDirectory();

        try
        {
            PlantScript(dir, "age-plugin-relprobe", "exit 0\n");
            Directory.SetCurrentDirectory(dir);

            // "" and "." are the two ways a PATH entry names the current directory.
            Assert.Null(PluginLocator.Find("age-plugin-relprobe", "", null));
            Assert.Null(PluginLocator.Find("age-plugin-relprobe", ".", null));
            Assert.Null(PluginLocator.Find("age-plugin-relprobe", $".{Path.PathSeparator}sub", null));
        }
        finally
        {
            Directory.SetCurrentDirectory(previous);
            TryDeleteTempDir(dir);
        }
    }

    [SkippableFact]
    public void PluginLocator_FindsExecutableOnPath_AndReturnsAbsolutePath()
    {
        Skip.If(OperatingSystem.IsWindows(), "planting an executable requires POSIX file modes");

        var dir = NewTempDir();

        try
        {
            var planted = PlantScript(dir, "age-plugin-pathprobe", "exit 0\n");
            var found = PluginLocator.Find("age-plugin-pathprobe", dir, null);

            Assert.Equal(planted, found);
            Assert.True(Path.IsPathRooted(found));
        }
        finally
        {
            TryDeleteTempDir(dir);
        }
    }

    [SkippableFact]
    public void PluginLocator_IgnoresNonExecutableFile()
    {
        Skip.If(OperatingSystem.IsWindows(), "the execute bit is a POSIX concept");

        var dir = NewTempDir();

        try
        {
            var path = Path.Combine(dir, "age-plugin-notexec");
            File.WriteAllText(path, "#!/bin/sh\nexit 0\n");

            if (!OperatingSystem.IsWindows())
                File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);

            Assert.Null(PluginLocator.Find("age-plugin-notexec", dir, null));
        }
        finally
        {
            TryDeleteTempDir(dir);
        }
    }

    [Fact]
    public void PluginLocator_MissingBinary_ReturnsNull()
    {
        var dir = NewTempDir();

        try
        {
            Assert.Null(PluginLocator.Find("age-plugin-absent", dir, null));
        }
        finally
        {
            TryDeleteTempDir(dir);
        }
    }

    // A plugin may start a background agent that keeps its stderr open after the plugin exits
    // (the spec's "Agents"). The plugin's failure is still reported, with what stderr had, and
    // the wait for the rest of stderr does not last as long as the agent does.
    [SkippableFact]
    public void APluginWhoseAgentKeepsStderrOpen_StillFailsPromptly()
    {
        Skip.If(OperatingSystem.IsWindows(), "the planted plugin is a shell script");

        var dir = NewTempDir();
        var originalPath = Environment.GetEnvironmentVariable("PATH") ?? "";
        var name = "agent" + Guid.NewGuid().ToString("N")[..8];
        PlantScript(dir, $"age-plugin-{name}", "echo 'starting the agent' >&2\n(sleep 30 >/dev/null) &\nexit 0\n");

        try
        {
            Environment.SetEnvironmentVariable("PATH", $"{dir}{Path.PathSeparator}{originalPath}");
            var recipient = PluginRecipient.Parse(Bech32.Encode($"age1{name}", [0x01]));
            var clock = System.Diagnostics.Stopwatch.StartNew();

            var ex = Assert.Throws<AgePluginException>(() => recipient.Wrap(new byte[16]));

            Assert.InRange(clock.Elapsed, TimeSpan.Zero, TimeSpan.FromSeconds(10));
            Assert.Contains("starting the agent", ex.Message);
        }
        finally
        {
            Environment.SetEnvironmentVariable("PATH", originalPath);
            TryDeleteTempDir(dir);
        }
    }

    // A plugin may write to stderr as much as it likes, on one line. All of it is read, so the
    // plugin is never left blocked on a full pipe, and the client keeps the start of the line
    // and no more (StderrTailTests holds the bound itself).
    [SkippableFact]
    public void APluginThatFloodsStderrOnOneLine_IsReadToTheEnd_AndTheLineIsShownCut()
    {
        Skip.If(OperatingSystem.IsWindows(), "the planted plugin is a shell script");

        var dir = NewTempDir();
        var originalPath = Environment.GetEnvironmentVariable("PATH") ?? "";
        var name = "flood" + Guid.NewGuid().ToString("N")[..8];
        var done = Path.Combine(dir, "wrote-it-all");

        // The marker is written only after the last byte went down the pipe: forty times what
        // the pipe holds, so a client that did not read would leave the plugin stuck before it.
        PlantScript(dir, $"age-plugin-{name}", $"head -c 4000000 /dev/zero | tr '\\0' 'x' >&2\ntouch '{done}'\nexit 1\n");

        try
        {
            Environment.SetEnvironmentVariable("PATH", $"{dir}{Path.PathSeparator}{originalPath}");
            var recipient = PluginRecipient.Parse(Bech32.Encode($"age1{name}", [0x01]));

            var ex = Assert.Throws<AgePluginException>(() => recipient.Wrap(new byte[16]));

            Assert.True(File.Exists(done), "the plugin never got to the end of what it had to write");
            Assert.EndsWith($"; plugin stderr:\n{new string('x', UntrustedText.Limit)}…", ex.Message, StringComparison.Ordinal);
        }
        finally
        {
            Environment.SetEnvironmentVariable("PATH", originalPath);
            TryDeleteTempDir(dir);
        }
    }

    // --- The positive half: a plugin genuinely on PATH runs, over a real pipe ---

    // The tests above prove a planted binary is *not* run. This proves the fix did not simply
    // break plugin support, and it is the only test that drives PluginConnection's real process
    // path: launching, the stanza framing over stdio, the stderr drain (C6) and Dispose (H7).
    // C4 end to end: every stanza a plugin recipient produces reaches the header through the
    // public API; the scripted tests drive the connection directly.
    [Fact]
    public void EncryptingToAPluginRecipient_GoesThroughTheMultiStanzaPath()
    {
        var dir = NewTempDir();
        var originalPath = Environment.GetEnvironmentVariable("PATH") ?? "";
        var name = "multi" + Guid.NewGuid().ToString("N")[..8];

        PlantFakePlugin(dir, name, "plugin-stanza", Path.Combine(dir, "RAN"));

        try
        {
            Environment.SetEnvironmentVariable("PATH", $"{dir}{Path.PathSeparator}{originalPath}");

            var recipient = PluginRecipient.Parse(Bech32.Encode($"age1{name}", [0x01, 0x02, 0x03]));

            using var input = new MemoryStream("through the facade"u8.ToArray());
            using var output = new MemoryStream();
            new Recipients(recipient).Encrypt(input, output);

            // The plugin's stanza reached the header, so the file is well formed even though we
            // hold no identity that could open it.
            var text = System.Text.Encoding.ASCII.GetString(output.ToArray());
            Assert.Contains("-> plugin-stanza", text, StringComparison.Ordinal);
            Assert.StartsWith("age-encryption.org/v1\n", text, StringComparison.Ordinal);
        }
        finally
        {
            Environment.SetEnvironmentVariable("PATH", originalPath);
            TryDeleteTempDir(dir);
        }
    }

    // A recipient is often somebody else's text: a form's, a team file's. Encrypting to a plugin's
    // runs the program it names, which only a caller that allows plugins may be led to do.
    [Fact]
    public void ARecipientFromAStranger_RunsNoProgram_UnlessTheCallerAllowsPlugins()
    {
        var dir = NewTempDir();
        var originalPath = Environment.GetEnvironmentVariable("PATH") ?? "";
        var name = "stranger" + Guid.NewGuid().ToString("N")[..8];
        var ran = Path.Combine(dir, "RAN");
        var recipient = Bech32.Encode($"age1{name}", [0x01, 0x02, 0x03]);

        PlantFakePlugin(dir, name, "plugin-stanza", ran);

        try
        {
            Environment.SetEnvironmentVariable("PATH", $"{dir}{Path.PathSeparator}{originalPath}");

            Assert.Throws<FormatException>(() => new Recipients(Recipients.ParseOne(recipient)).Encrypt("x"u8));
            Assert.Throws<FormatException>(() => Recipients.Parse($"# team\n{recipient}\n").Encrypt("x"u8));
            Assert.False(File.Exists(ran), "a plugin ran that the caller had not allowed");

            Recipients.Parse($"# team\n{recipient}\n", new NoUser()).Encrypt("x"u8);
            Assert.True(File.Exists(ran), "the plugin did not run, though the caller had allowed it");
        }
        finally
        {
            Environment.SetEnvironmentVariable("PATH", originalPath);
            TryDeleteTempDir(dir);
        }
    }

    // As in go-age: a plugin that looks for a file by its bare name, or writes one, does so in the
    // temporary folder, not among the caller's files.
    [Fact]
    public void APlugin_RunsInTheTemporaryFolder()
    {
        var dir = NewTempDir();
        var originalPath = Environment.GetEnvironmentVariable("PATH") ?? "";
        var name = "where" + Guid.NewGuid().ToString("N")[..8];

        // A bare name, so the plugin writes the file wherever it runs.
        PlantFakePlugin(dir, name, "plugin-stanza", evidence: name);

        try
        {
            Environment.SetEnvironmentVariable("PATH", $"{dir}{Path.PathSeparator}{originalPath}");
            PluginRecipient.Parse(Bech32.Encode($"age1{name}", [0x01, 0x02, 0x03])).Wrap(new byte[16]);

            Assert.True(File.Exists(Path.Combine(Path.GetTempPath(), name)), "the plugin ran in another folder");
        }
        finally
        {
            Environment.SetEnvironmentVariable("PATH", originalPath);
            File.Delete(Path.Combine(Path.GetTempPath(), name));
            TryDeleteTempDir(dir);
        }
    }

    // The labels a plugin declares reach the label check across a file's recipients: a plugin
    // that says its stanzas are post-quantum goes with an ML-KEM recipient, not with X25519.
    [Fact]
    public void APluginsLabels_DecideWhatItMixesWith()
    {
        var dir = NewTempDir();
        var originalPath = Environment.GetEnvironmentVariable("PATH") ?? "";
        var name = "labels" + Guid.NewGuid().ToString("N")[..8];

        PlantFakePlugin(dir, name, "plugin-stanza", Path.Combine(dir, "RAN"), labels: "postquantum");

        try
        {
            Environment.SetEnvironmentVariable("PATH", $"{dir}{Path.PathSeparator}{originalPath}");

            var plugin = PluginRecipient.Parse(Bech32.Encode($"age1{name}", [0x01, 0x02, 0x03]));
            using var classical = X25519Identity.Generate();
            using var postQuantum = MlKem768X25519Identity.Generate();

            var ex = Assert.Throws<AgeException>(() => new Recipients(plugin, classical.Recipient).Encrypt("x"u8));
            Assert.Contains("post-quantum", ex.Message, StringComparison.Ordinal);

            var file = new Recipients(plugin, postQuantum.Recipient).Encrypt("x"u8);
            Assert.Equal("x"u8.ToArray(), new Identities(postQuantum).Decrypt(file));
        }
        finally
        {
            Environment.SetEnvironmentVariable("PATH", originalPath);
            TryDeleteTempDir(dir);
        }
    }

    // H7: a plugin that ignores the close-and-wait must be killed rather than abandoned, or it
    // leaks for the lifetime of the host along with its hold on any hardware token.
    [Fact]
    public void APluginThatRefusesToExit_IsKilledRatherThanAbandoned()
    {
        var dir = NewTempDir();
        var originalPath = Environment.GetEnvironmentVariable("PATH") ?? "";
        var name = "stubborn" + Guid.NewGuid().ToString("N")[..8];

        // Answers correctly, then sleeps well past the grace period instead of exiting when
        // stdin closes.
        if (OperatingSystem.IsWindows())
        {
            File.WriteAllText(Path.Combine(dir, $"age-plugin-{name}.CMD"),
                "@echo off\r\n" +
                TypeAnswer(dir, name, "-> recipient-stanza 0 stubborn-type\nQUFBQQ\n-> done\n\n") +
                "ping -n 60 127.0.0.1 >nul\r\n");
        }
        else
        {
            PlantScript(dir, $"age-plugin-{name}",
                "printf '\\055> recipient-stanza 0 stubborn-type\\nQUFBQQ\\n\\055> done\\n\\n'\n" +
                "sleep 60\n");
        }

        try
        {
            Environment.SetEnvironmentVariable("PATH", $"{dir}{Path.PathSeparator}{originalPath}");

            var recipient = PluginRecipient.Parse(Bech32.Encode($"age1{name}", [0x01, 0x02, 0x03]));

            var started = DateTime.UtcNow;
            var stanza = recipient.WrapSingle(new byte[16]);
            var elapsed = DateTime.UtcNow - started;

            Assert.Equal("stubborn-type", stanza.Type);

            // Dispose waits out the 5s grace period and then kills; what matters is that it
            // returns at all rather than waiting on a process that never exits.
            Assert.True(elapsed < TimeSpan.FromSeconds(30), $"Dispose did not return promptly: {elapsed}");
        }
        finally
        {
            Environment.SetEnvironmentVariable("PATH", originalPath);
            TryDeleteTempDir(dir);
        }
    }

    // C6's other half: draining stderr is only useful if the diagnostics reach the caller. When a
    // plugin dies without answering, its stderr is the sole account of why — previously discarded.
    [Fact]
    public void WhenAPluginDies_ItsStderrIsQuotedInTheException()
    {
        var dir = NewTempDir();
        var originalPath = Environment.GetEnvironmentVariable("PATH") ?? "";
        var name = "dying" + Guid.NewGuid().ToString("N")[..8];

        if (OperatingSystem.IsWindows())
        {
            File.WriteAllText(Path.Combine(dir, $"age-plugin-{name}.CMD"),
                "@echo off\r\necho catastrophic plugin failure 1>&2\r\nexit /b 1\r\n");
        }
        else
        {
            PlantScript(dir, $"age-plugin-{name}",
                "echo 'catastrophic plugin failure' >&2\nexit 1\n");
        }

        try
        {
            Environment.SetEnvironmentVariable("PATH", $"{dir}{Path.PathSeparator}{originalPath}");

            var recipient = PluginRecipient.Parse(Bech32.Encode($"age1{name}", [0x01, 0x02, 0x03]));
            // Which side notices the death is a timing accident — the client writes its whole
            // request before reading, so a fast exit breaks the write and a slow one breaks the
            // read. Both must report as AgePluginException, with the stderr attached.
            var ex = Assert.Throws<AgePluginException>(() => recipient.WrapSingle(new byte[16]));

            Assert.Contains("catastrophic plugin failure", ex.Message, StringComparison.Ordinal);
        }
        finally
        {
            Environment.SetEnvironmentVariable("PATH", originalPath);
            TryDeleteTempDir(dir);
        }
    }

    [Fact]
    public void PluginOnPath_IsLaunchedAndItsStanzaIsUsed()
    {
        var dir = NewTempDir();
        var originalPath = Environment.GetEnvironmentVariable("PATH") ?? "";
        var name = "onpath" + Guid.NewGuid().ToString("N")[..8];
        var evidence = Path.Combine(dir, "RAN");

        PlantFakePlugin(dir, name, "onpath-type", evidence);

        try
        {
            // Prepend rather than replace: the child inherits this PATH, and the script needs
            // the ordinary tools (touch, cat) to be findable. Replacing it outright leaves the
            // plugin able to run but unable to do anything, which fails in a confusing way.
            Environment.SetEnvironmentVariable("PATH", $"{dir}{Path.PathSeparator}{originalPath}");

            var recipient = PluginRecipient.Parse(Bech32.Encode($"age1{name}", [0x01, 0x02, 0x03]));
            var stanza = recipient.WrapSingle(new byte[16]);

            Assert.Equal("onpath-type", stanza.Type);
            Assert.True(File.Exists(evidence), "the plugin on PATH did not run");
        }
        finally
        {
            Environment.SetEnvironmentVariable("PATH", originalPath);
            TryDeleteTempDir(dir);
        }
    }

    // The identity side over a real pipe: a plugin answering identity-v1 with a file key.
    [Fact]
    public void PluginIdentityOnPath_WritesThePluginsFileKey()
    {
        var dir = NewTempDir();
        var originalPath = Environment.GetEnvironmentVariable("PATH") ?? "";
        var name = "ident" + Guid.NewGuid().ToString("N")[..8];
        var fileKey = Enumerable.Range(1, 16).Select(i => (byte)i).ToArray();
        var encodedKey = Convert.ToBase64String(fileKey).TrimEnd('=');

        if (OperatingSystem.IsWindows())
        {
            File.WriteAllText(Path.Combine(dir, $"age-plugin-{name}.CMD"),
                "@echo off\r\n" +
                TypeAnswer(dir, name, $"-> file-key 0\n{encodedKey}\n-> done\n\n") +
                "more >nul\r\n");
        }
        else
        {
            PlantScript(dir, $"age-plugin-{name}",
                $"printf '\\055> file-key 0\\n{encodedKey}\\n\\055> done\\n\\n'\n" +
                "cat >/dev/null\n");
        }

        try
        {
            Environment.SetEnvironmentVariable("PATH", $"{dir}{Path.PathSeparator}{originalPath}");

            var identity = PluginIdentity.Parse(Bech32.Encode($"age-plugin-{name}-", [0x01, 0x02, 0x03]).ToUpperInvariant());
            var stanza = new Stanza(name, [], [0x01]);
            var buffer = new byte[16];

            Assert.True(identity.TryUnwrap([stanza], buffer));
            Assert.Equal(fileKey, buffer);
        }
        finally
        {
            Environment.SetEnvironmentVariable("PATH", originalPath);
            TryDeleteTempDir(dir);
        }
    }
}
