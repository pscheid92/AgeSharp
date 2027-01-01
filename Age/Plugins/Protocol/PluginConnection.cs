using System.ComponentModel;
using System.Diagnostics;
using System.Text;
using AgeSharp.Internal;

namespace AgeSharp.Plugins.Protocol;

internal sealed class PluginConnection : IDisposable
{
    // To a plugin process, stanzas go to the stdin pipe as bytes the channel clears; never
    // through Process.StandardInput, a StreamWriter whose buffers keep the last text written, a
    // file key or a secret, until something overwrites it. Nor through a buffer of the stream
    // under it: see Unbuffered.
    private readonly StanzaChannel _channel;
    private readonly Process? _process;
    private readonly Stream? _stdin;

    /// <summary>
    /// Production constructor: finds age-plugin-{name} on PATH, starts with --age-plugin={stateMachine}.
    /// </summary>
    public PluginConnection(string pluginName, string stateMachine)
    {
        // Defense in depth: the caller should already have validated the name, but this is
        // the sink that turns it into an executable path, so never launch an invalid one.
        if (!PluginNameValidator.IsValid(pluginName))
            throw new AgePluginException($"refusing to launch plugin with invalid name: '{pluginName}'");

        var binaryName = $"age-plugin-{pluginName}";

        // Resolved explicitly: Process.Start would find a bare name in the caller's working
        // directory, which age-plugin.md prohibits ("MUST NOT be searched").
        var binaryPath = PluginLocator.Find(binaryName)
                         ?? throw new AgePluginException($"plugin not found: {binaryName}");

        var startInfo = new ProcessStartInfo
        {
            FileName = binaryPath,
            Arguments = $"--age-plugin={stateMachine}",
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            // Latin-1, so that each byte of the plugin's output reaches the stanza rules as
            // itself, to be refused there if it is not ASCII. Its stderr is text for people.
            StandardOutputEncoding = Encoding.Latin1,
            UseShellExecute = false,
            CreateNoWindow = true,
            // Don't hand the plugin the caller's working directory either; go-age uses
            // the temp directory here for the same reason.
            WorkingDirectory = Path.GetTempPath(),
        };

        try
        {
            _process = Process.Start(startInfo) ?? throw new AgePluginException($"failed to start plugin: {binaryName}");
        }
        catch (Win32Exception ex)
        {
            throw new AgePluginException($"failed to start plugin: {binaryName}: {ex.Message}", ex);
        }

        _stdin = Unbuffered(_process.StandardInput.BaseStream);
        _channel = new StanzaChannel(_process.StandardOutput, _stdin, peer: "plugin");

        // Drained beside this thread: an undrained stderr pipe deadlocks once the plugin writes
        // past the OS buffer (65536 bytes on macOS and Linux). The tail is kept for error
        // messages, and no more than the tail: the framework's line reader would gather a line
        // of any length. On a thread of its own, not the pool's: see StderrTail.Drain. A
        // background thread, as it may outlive the connection and must not keep the process.
        var stderr = _process.StandardError;
        _stderrDrain = new Thread(() => _stderr.Drain(stderr.BaseStream, stderr.CurrentEncoding))
        {
            IsBackground = true,
            Name = $"{binaryName} stderr",
        };
        _stderrDrain.Start();
    }

    /// <summary>The stdin pipe, written through a stream that keeps no copy of what it writes.</summary>
    /// <remarks>
    /// On Unix, <see cref="Process"/> hands stdin out as an <c>AnonymousPipeClientStream</c>,
    /// which has no buffer. On Windows it is a <see cref="FileStream"/> with a buffer of 4096
    /// bytes of its own (Process.Windows.cs), which would keep the last stanzas written, the file
    /// key of a wrap request among them, where nothing clears it. The same pipe handle is written
    /// through a <see cref="FileStream"/> without a buffer instead.
    /// </remarks>
    internal static Stream Unbuffered(Stream stdin) =>
        stdin is FileStream file ? new FileStream(file.SafeFileHandle, FileAccess.Write, bufferSize: 0) : stdin;

    private const int StderrFlushMilliseconds = 500;

    private readonly StderrTail _stderr = new();
    private readonly Thread? _stderrDrain;

    /// <summary>
    /// Builds an <see cref="AgePluginException"/> carrying the last few lines the plugin wrote to
    /// stderr. When a plugin dies or misbehaves its diagnostics are the only evidence of why, and
    /// before the stderr pipe was drained they were unreachable.
    /// </summary>
    internal AgePluginException Failure(string message, Exception? inner = null)
    {
        // The drain runs beside this thread, so the plugin's last words may not have arrived
        // yet. Once the plugin has exited the drain is given a moment to reach the end of
        // stderr, and no longer: a background agent the plugin started may hold stderr open for
        // as long as it lives. A connection that has a process has a drain.
        if (_process is not null && _process.WaitForExit(StderrFlushMilliseconds))
            _stderrDrain!.Join(StderrFlushMilliseconds);

        var full = WithStderr(message, _stderr.Lines());

        return inner is null ? new AgePluginException(full) : new AgePluginException(full, inner);
    }

    /// <summary>
    /// The message with the plugin's last lines of stderr under it, or as it is when there are
    /// none.
    /// </summary>
    /// <remarks>
    /// The lines are the plugin's, so each is written out as untrusted text and cut to a
    /// length; the line breaks between them are this method's own.
    /// </remarks>
    internal static string WithStderr(string message, IReadOnlyCollection<string> lines) =>
        lines.Count == 0 ? message : $"{message}; plugin stderr:\n{string.Join('\n', lines.Select(line => UntrustedText.Escape(line)))}";

    /// <summary>How much of a plugin's own error message is shown: a sentence or a few, not a screen.</summary>
    internal const int LongestErrorShown = 500;

    /// <summary>
    /// The plugin's own error message, under its name, as go-age shows it (<c>yubikey plugin: …</c>).
    /// Acknowledged first, as the spec requires and go-age does.
    /// </summary>
    internal AgePluginException Reported(string plugin, byte[] message)
    {
        WriteStanza("ok", [], []);

        return Failure($"{plugin} plugin: {UntrustedText.EscapeKeepingLines(Encoding.UTF8.GetString(message), LongestErrorShown)}");
    }

    /// <summary>
    /// Test constructor: uses provided streams, no process.
    /// </summary>
    internal PluginConnection(TextReader reader, TextWriter writer)
    {
        _channel = new StanzaChannel(reader, writer, peer: "plugin");
    }

    /// <summary>
    /// Writes one stanza to the plugin.
    /// </summary>
    /// <remarks>
    /// A plugin that has already died leaves us writing into a closed pipe, which surfaces as a
    /// raw <see cref="IOException"/> out of a path documented to throw
    /// <see cref="AgePluginException"/>. Which end of the protocol noticed the death first is a
    /// timing accident — the client writes its whole request before reading a byte, so on a fast
    /// machine the write fails and on a slow one the read does. Both now report the same way,
    /// with the plugin's stderr attached.
    /// </remarks>
    /// <exception cref="AgePluginException">The plugin exited or the pipe broke.</exception>
    public void WriteStanza(string type, string[] args, byte[] body)
    {
        try
        {
            _channel.Write(type, args, body);
        }
        catch (Exception ex) when (ex is IOException or ObjectDisposedException)
        {
            throw Failure("the plugin exited before the request could be sent", ex);
        }
    }

    /// <summary>The plugin's next command; the plugin ending here instead is a failure.</summary>
    /// <exception cref="AgePluginException">The plugin ended, or wrote something that is not a stanza.</exception>
    public (string Type, string[] Args, byte[] Body) ReadNextStanza() =>
        // stderr is the only account of why the plugin died, so Failure() quotes it.
        ReadStanza() ?? throw Failure("unexpected end of plugin output");

    /// <summary>The plugin's next stanza, or null where its output ends.</summary>
    /// <exception cref="AgePluginException">The plugin wrote something that is not a stanza.</exception>
    public (string Type, string[] Args, byte[] Body)? ReadStanza()
    {
        try
        {
            return _channel.Read();
        }
        catch (IOException ex)
        {
            // A plugin that died mid-stanza (an EndOfStreamException), or a pipe that broke: as when
            // it dies between two stanzas, its stderr says why.
            throw Failure(ex.Message);
        }
    }

    public void Dispose()
    {
        if (_process is null)
            return;

        try
        {
            // Closing the pipe tells the plugin to exit. The stream the channel wrote through
            // shares the handle on Windows, and closes it; the writer around the other stream
            // has nothing buffered, so closing it too is only tidiness.
            _stdin!.Dispose();
            _process.StandardInput.Close();
        }
        catch
        {
            // Already closed or the process is gone; nothing to do either way.
        }

        // Closing stdin asks the plugin to exit; if it declines, kill it rather than leak the
        // process and its hold on any hardware token.
        if (!_process.WaitForExit(ExitGraceMilliseconds))
        {
            try
            {
                _process.Kill(entireProcessTree: true);
                _process.WaitForExit(ExitGraceMilliseconds);
            }
            catch
            {
                // Raced us and exited on its own between the wait and the kill, or it cannot be
                // killed. Either way the rest is still to be cleaned up.
            }
        }

        // The drain ends by itself where stderr ends, and closes the pipe. Where something the
        // plugin started still holds stderr open, the drain's thread and the pipe stay until
        // that lets go: the pipe cannot be closed under a read without waiting for the read.
        _stderr.Stop();

        _process.Dispose();
    }

    private const int ExitGraceMilliseconds = 5000;
}