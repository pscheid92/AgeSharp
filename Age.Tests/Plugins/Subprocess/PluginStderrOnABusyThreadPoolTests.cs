using AgeSharp;
using AgeSharp.Crypto.Encodings;
using Xunit;

namespace Age.Tests.Plugins.Subprocess;

/// <summary>
/// A plugin's stderr reaches the error that reports its death whatever the thread pool is doing.
/// It used to be read by work queued to the pool; when the pool had no thread free for longer
/// than the error waits, the error came without the plugin's account of why. In CI that was
/// two tests failing now and then, on a runner with few cores and many tests at once.
/// </summary>
/// <remarks>
/// The test leaves the pool no thread for as long as it runs, so it runs alone: no other
/// collection beside it. That also keeps the PATH it sets to itself.
/// </remarks>
[Collection(Collection)]
public class PluginStderrOnABusyThreadPoolTests
{
    public const string Collection = "busy thread pool";

    [CollectionDefinition(Collection, DisableParallelization = true)]
    public sealed class Alone;

    // The plugin writes late, when the client is already waiting for it: reading that needs
    // nothing from the pool is the point, and an early line can be had without.
    [Fact]
    public void WhenAPluginDies_WithNoPoolThreadFree_ItsStderrIsStillQuoted()
    {
        var dir = Path.Combine(Path.GetTempPath(), "agesharp-plugin-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        var originalPath = Environment.GetEnvironmentVariable("PATH") ?? "";
        var name = "late" + Guid.NewGuid().ToString("N")[..8];

        if (OperatingSystem.IsWindows())
        {
            File.WriteAllText(Path.Combine(dir, $"age-plugin-{name}.CMD"),
                "@echo off\r\nping -n 2 127.0.0.1 >nul\r\necho catastrophic plugin failure 1>&2\r\nexit /b 1\r\n");
        }
        else
        {
            var path = Path.Combine(dir, $"age-plugin-{name}");
            File.WriteAllText(path, "#!/bin/sh\nsleep 0.4\necho 'catastrophic plugin failure' >&2\nexit 1\n");
            File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        }

        // Not disposed: a blocker may reach its wait after the test has let them go.
        var release = new ManualResetEventSlim();
        var blockers = ThreadPool.ThreadCount + 500;
        var blockersLeft = blockers;
        var probeRan = false;

        try
        {
            Environment.SetEnvironmentVariable("PATH", $"{dir}{Path.PathSeparator}{originalPath}");
            var recipient = PluginRecipient.Parse(Bech32.Encode($"age1{name}", [0x01, 0x02, 0x03]));

            // Every thread the pool has, and every one it adds while the test runs, waits here.
            for (var i = 0; i < blockers; i++)
            {
                ThreadPool.QueueUserWorkItem(_ =>
                {
                    release.Wait();
                    Interlocked.Decrement(ref blockersLeft);
                });
            }

            ThreadPool.QueueUserWorkItem(_ => Volatile.Write(ref probeRan, true));

            var ex = Assert.Throws<AgePluginException>(() => recipient.Wrap(new byte[16]));

            // The premise: the pool ran nothing from the plugin's start to its death.
            Assert.False(Volatile.Read(ref probeRan), "the thread pool was not busy, so the test showed nothing");
            Assert.Contains("catastrophic plugin failure", ex.Message, StringComparison.Ordinal);
        }
        finally
        {
            // The pool is given back as it was found: nothing of this test is left in its queue.
            release.Set();
            SpinWait.SpinUntil(() => Volatile.Read(ref blockersLeft) == 0, TimeSpan.FromSeconds(30));
            Environment.SetEnvironmentVariable("PATH", originalPath);

            try
            {
                Directory.Delete(dir, recursive: true);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                // Left for the OS to reclaim.
            }
        }
    }
}
