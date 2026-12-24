using AgeSharp;

namespace Age.Tests;

/// <summary>
/// Every way AgeSharp reads a file, each driven to its end, for tests of what must hold on all
/// of them. A way fails with what the library throws.
/// </summary>
internal static class WaysToRead
{
    /// <summary>The ways that decrypt a whole file, binary or armored.</summary>
    public static IReadOnlyList<(string Way, Func<byte[], Task> Read)> Decrypting(Identities with) =>
    [
        ("Decrypt", f => { with.Decrypt(f); return Task.CompletedTask; }),
        ("Decrypt from a pipe", f => { with.Decrypt(new NonSeekableStream(new MemoryStream(f)), Stream.Null); return Task.CompletedTask; }),
        ("DecryptAsync from a pipe", f => with.DecryptAsync(new NonSeekableStream(new MemoryStream(f)), Stream.Null)),
        ("the seekable reader", f =>
        {
            using var reader = with.DecryptReader(new MemoryStream(f));
            reader.CopyTo(Stream.Null);

            if (reader.CanSeek && reader.Length > 10)
            {
                reader.Position = reader.Length / 2;
                reader.ReadAtLeast(new byte[100], 1, throwOnEndOfStream: false);
            }

            return Task.CompletedTask;
        }),
        ("the async seekable reader", async f =>
        {
            await using var reader = await with.DecryptReaderAsync(new MemoryStream(f));
            await reader.CopyToAsync(Stream.Null);
        }),
        ("Decrypt, pushed", f =>
        {
            with.Decrypt(writer =>
            {
                for (var at = 0; at < f.Length; at += 997)
                    writer.Write(f, at, Math.Min(997, f.Length - at));
            }, Stream.Null);

            return Task.CompletedTask;
        }),
        ("DecryptAsync, pushed", f => with.DecryptAsync(async (writer, _) => await writer.WriteAsync(f), Stream.Null)),
    ];

    /// <summary>The one that takes armor and nothing else.</summary>
    public static (string Way, Func<byte[], Task> Read) DecodingArmor =>
        ("Armor.Decode", f => { Armor.Decode(new MemoryStream(f), Stream.Null); return Task.CompletedTask; });

    /// <summary>
    /// Those, and the ways that take the file for a detached header, or read no further than its
    /// header.
    /// </summary>
    public static IReadOnlyList<(string Way, Func<byte[], Task> Read)> All(Identities with) =>
    [
        .. Decrypting(with),
        ("DecryptDetached", f => { with.DecryptDetached(new MemoryStream(f), new MemoryStream(f), Stream.Null); return Task.CompletedTask; }),
        ("DecryptDetachedAsync", f => with.DecryptDetachedAsync(new MemoryStream(f), new MemoryStream(f), Stream.Null)),
        ("AgeHeader.Read", f => { AgeHeader.Read(new MemoryStream(f)); return Task.CompletedTask; }),
        ("AgeHeader.ReadAsync", async f => await AgeHeader.ReadAsync(new NonSeekableStream(new MemoryStream(f)))),
    ];
}
