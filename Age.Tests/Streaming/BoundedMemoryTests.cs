using AgeSharp;
using AgeSharp.Streaming;
using Xunit;

namespace Age.Tests.Streaming;

/// <summary>
/// However long a file is, no more than a few chunks of it are held in memory. It is told by how far
/// the source has been read whenever something is written: what is read and not yet written is held.
/// That is the same on every run, unlike the memory of a process in which other tests run too.
/// </summary>
public class BoundedMemoryTests
{
    private const int Size = 64 * StreamEncryption.ChunkSize;

    // The library holds one or two, and Stream.CopyTo, which the tests write with, two more.
    private const int AFewChunks = 4 * StreamEncryption.ChunkSize;

    private static readonly X25519Identity Alice = X25519Identity.Generate();
    private static readonly Recipients To = new(Alice.Recipient);
    private static readonly Identities With = new(Alice);
    private static readonly AgeEncryptOptions Armored = new() { Armor = true };

    private static readonly byte[] Plaintext = new byte[Size];
    private static readonly byte[] Binary = To.Encrypt(Plaintext);
    private static readonly byte[] Text = To.Encrypt(Plaintext, Armored);
    private static readonly byte[] Header = Binary[..(int)AgeHeader.Read(new MemoryStream(Binary)).PayloadOffset!.Value];
    private static readonly byte[] Payload = Binary[Header.Length..];

    private static readonly Dictionary<string, (byte[] Source, Func<Stream, Stream, Task> Way)> Ways = new()
    {
        ["Encrypt"] = (Plaintext, Now((from, to) => To.Encrypt(Pipe(from), to))),
        ["Encrypt, armored"] = (Plaintext, Now((from, to) => To.Encrypt(Pipe(from), to, Armored))),
        ["Encrypt, written"] = (Plaintext, Now((from, to) => To.Encrypt(writer => Pipe(from).CopyTo(writer), to))),
        ["Encrypt, written, armored"] = (Plaintext, Now((from, to) => To.Encrypt(writer => Pipe(from).CopyTo(writer), to, Armored))),
        ["EncryptAsync"] = (Plaintext, (from, to) => To.EncryptAsync(Pipe(from), to)),
        ["EncryptAsync, written"] = (Plaintext, (from, to) => To.EncryptAsync((writer, ct) => Pipe(from).CopyToAsync(writer, ct), to)),
        ["EncryptReader"] = (Plaintext, Now((from, to) => ReadAll(To.EncryptReader(Pipe(from)), to))),
        ["EncryptReader, armored"] = (Plaintext, Now((from, to) => ReadAll(To.EncryptReader(Pipe(from), Armored), to))),
        ["EncryptDetached"] = (Plaintext, Now((from, to) => To.EncryptDetached(Pipe(from), Stream.Null, to))),
        ["EncryptDetachedAsync"] = (Plaintext, (from, to) => To.EncryptDetachedAsync(Pipe(from), Stream.Null, to)),

        ["Decrypt"] = (Binary, Now((from, to) => With.Decrypt(from, to))),
        ["Decrypt, armored"] = (Text, Now((from, to) => With.Decrypt(from, to))),
        ["Decrypt, from a pipe"] = (Binary, Now((from, to) => With.Decrypt(Pipe(from), to))),
        ["Decrypt, from a pipe, armored"] = (Text, Now((from, to) => With.Decrypt(Pipe(from), to))),
        ["Decrypt, written"] = (Binary, Now((from, to) => With.Decrypt(writer => Pipe(from).CopyTo(writer), to))),
        ["Decrypt, written, armored"] = (Text, Now((from, to) => With.Decrypt(writer => Pipe(from).CopyTo(writer), to))),
        ["DecryptAsync"] = (Binary, (from, to) => With.DecryptAsync(Pipe(from), to)),
        ["DecryptAsync, armored"] = (Text, (from, to) => With.DecryptAsync(Pipe(from), to)),
        ["DecryptAsync, written"] = (Binary, (from, to) => With.DecryptAsync((writer, ct) => Pipe(from).CopyToAsync(writer, ct), to)),
        ["DecryptReader, seekable"] = (Binary, Now((from, to) => ReadAll(With.DecryptReader(from), to))),
        ["DecryptReader, from a pipe"] = (Binary, Now((from, to) => ReadAll(With.DecryptReader(Pipe(from)), to))),
        ["DecryptReader, armored"] = (Text, Now((from, to) => ReadAll(With.DecryptReader(from), to))),
        ["DecryptReaderAsync, seekable"] = (Binary, async (from, to) => await ReadAllAsync(await With.DecryptReaderAsync(from), to)),
        ["DecryptReaderAsync, armored"] = (Text, async (from, to) => await ReadAllAsync(await With.DecryptReaderAsync(Pipe(from)), to)),
        ["DecryptDetached"] = (Payload, Now((from, to) => With.DecryptDetached(new MemoryStream(Header), Pipe(from), to))),
        ["DecryptDetachedAsync"] = (Payload, (from, to) => With.DecryptDetachedAsync(new MemoryStream(Header), Pipe(from), to)),

        ["Armor.Encode"] = (Binary, Now((from, to) => Armor.Encode(Pipe(from), to))),
        ["Armor.EncodeAsync"] = (Binary, (from, to) => Armor.EncodeAsync(Pipe(from), to)),
        ["Armor.Decode"] = (Text, Now((from, to) => Armor.Decode(Pipe(from), to))),
        ["Armor.DecodeAsync"] = (Text, (from, to) => Armor.DecodeAsync(Pipe(from), to)),
    };

    public static TheoryData<string> EveryWay => [.. Ways.Keys];

    [Theory]
    [MemberData(nameof(EveryWay))]
    public async Task OfALongFile_AFewChunksAreHeld(string way)
    {
        var (contents, run) = Ways[way];
        var source = new MemoryStream(contents);
        var destination = new Destination(source);

        await run(source, destination);

        Assert.InRange(destination.Length, Size, 2 * Size);
        Assert.InRange(destination.MostHeld, 1, AFewChunks);
    }

    // Copied by Stream itself, in pieces. A MemoryStream would hand over all it has in one go.
    private static NonSeekableStream Pipe(Stream source) => new(source);

    private static Func<Stream, Stream, Task> Now(Action<Stream, Stream> way) => (from, to) =>
    {
        way(from, to);
        return Task.CompletedTask;
    };

    private static void ReadAll(Stream reader, Stream destination)
    {
        using (reader)
            reader.CopyTo(destination);
    }

    private static async Task ReadAllAsync(Stream reader, Stream destination)
    {
        await using (reader)
            await reader.CopyToAsync(destination);
    }

    /// <summary>Notes at each write how far <paramref name="source"/> has been read, and how much of that was written before.</summary>
    private sealed class Destination(MemoryStream source) : MemoryStream
    {
        private readonly List<(long Read, long Written)> _writes = [];

        /// <summary>The most that was read and not yet written, in bytes of the source.</summary>
        public long MostHeld => _writes.Max(at => at.Read - at.Written * source.Length / Length);

        // Where spans and asynchronous writes end too, in a class derived from MemoryStream.
        public override void Write(byte[] buffer, int offset, int count)
        {
            _writes.Add((source.Position, Length));
            base.Write(buffer, offset, count);
        }
    }
}
