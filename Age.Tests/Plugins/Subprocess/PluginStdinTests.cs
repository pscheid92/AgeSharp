using System.Diagnostics;
using AgeSharp;
using AgeSharp.Plugins.Protocol;
using Xunit;

namespace Age.Tests.Plugins.Subprocess;

/// <summary>
/// What is written to a plugin, a file key among it, is not copied into a buffer nothing
/// clears. The review of 2026-11-30 found the claim unchecked on Windows, where it was false:
/// there <see cref="Process"/> hands stdin out as a <see cref="FileStream"/> with a 4096-byte
/// buffer of its own.
/// </summary>
public class PluginStdinTests
{
    // The premise, on each platform: a FileStream on Windows, something else on Unix.
    [Fact]
    public void TheStdinStreamProcessHandsOut_IsAFileStream_OnWindowsOnly()
    {
        var start = OperatingSystem.IsWindows()
            ? new ProcessStartInfo("cmd.exe", "/c exit 0")
            : new ProcessStartInfo("/bin/sh", "-c \"exit 0\"");
        start.RedirectStandardInput = true;
        start.UseShellExecute = false;

        using var process = Process.Start(start)!;
        var stdin = process.StandardInput.BaseStream;

        Assert.Equal(OperatingSystem.IsWindows(), stdin is FileStream);
        process.WaitForExit();
    }

    // Through the stream Unbuffered gives, a write reaches the file at once: nothing of it waits
    // in a buffer. Through the FileStream it was given, it would wait for a flush.
    [Fact]
    public void AFileStreamWithABuffer_IsWrittenThroughWithout()
    {
        var path = Path.GetTempFileName();

        try
        {
            using var buffered = new FileStream(path, FileMode.Open, FileAccess.ReadWrite, FileShare.ReadWrite, bufferSize: 4096);
            var unbuffered = PluginConnection.Unbuffered(buffered);

            unbuffered.Write("file key"u8);

            Assert.NotSame(buffered, unbuffered);
            Assert.Equal("file key"u8.ToArray(), ReadShared(path));
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public void AnyOtherStream_IsWrittenAsItIs()
    {
        using var pipe = new MemoryStream();

        Assert.Same(pipe, PluginConnection.Unbuffered(pipe));
    }

    private static byte[] ReadShared(string path)
    {
        using var reader = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
        var bytes = new byte[reader.Length];
        reader.ReadExactly(bytes);
        return bytes;
    }
}
