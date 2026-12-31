using System.Reflection;
using AgeSharp;
using AgeSharp.Format.Armor;
using AgeSharp.Streaming;
using Xunit;

namespace Age.Tests.Streaming;

/// <summary>
/// The push forms: what a function writes reaches the destination as an age file, and an age file
/// it writes reaches it as plaintext. Returning ends the input; if it throws, the file is left
/// unfinished and its exception comes out. Both stop for good at the first failure.
/// </summary>
public class WriterTests
{
    private const int Chunk = StreamEncryption.ChunkSize;

    [Theory]
    [InlineData(0, false)]
    [InlineData(1, false)]
    [InlineData(Chunk, false)]
    [InlineData(Chunk + 1, false)]
    [InlineData(2 * Chunk, false)]
    [InlineData(0, true)]
    [InlineData(Chunk, true)]
    [InlineData(2 * Chunk + 7, true)]
    public async Task WhatIsWritten_RoundTrips(int size, bool armor)
    {
        using var alice = X25519Identity.Generate();
        var to = new Recipients(alice.Recipient);
        var with = new Identities(alice);
        var options = new AgeEncryptOptions { Armor = armor };
        var plaintext = Plaintext(size);
        var file = new MemoryStream();
        var output = new MemoryStream();
        var fileWrittenAsync = new MemoryStream();
        var outputWrittenAsync = new MemoryStream();

        to.Encrypt(writer => WriteInPieces(writer, plaintext, 1000), file, options);
        with.Decrypt(writer => WriteInPieces(writer, file.ToArray(), 777), output);
        await to.EncryptAsync((writer, _) => WriteInPiecesAsync(writer, plaintext, 1000), fileWrittenAsync, options);
        await with.DecryptAsync((writer, _) => WriteInPiecesAsync(writer, fileWrittenAsync.ToArray(), 777), outputWrittenAsync);

        Assert.Equal(armor, AgeHeader.Read(new MemoryStream(file.ToArray())).IsArmored);
        Assert.Equal(plaintext, output.ToArray());
        Assert.Equal(plaintext, with.Decrypt(file.ToArray()));
        Assert.Equal(file.Length, fileWrittenAsync.Length);
        Assert.Equal(plaintext, outputWrittenAsync.ToArray());
        Assert.Equal(plaintext, with.Decrypt(fileWrittenAsync.ToArray()));
    }

    // A file its source cut short must not pass for a whole one, so it is never completed; and the
    // caller learns why the source failed.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task WhenTheWritingFails_TheFileIsRefused_AndItsExceptionComesOut(bool armor)
    {
        using var alice = X25519Identity.Generate();
        var to = new Recipients(alice.Recipient);
        var options = new AgeEncryptOptions { Armor = armor };
        var failure = new IOException("disk unplugged");
        var file = new MemoryStream();
        var fileWrittenAsync = new MemoryStream();

        void Export(Stream writer)
        {
            writer.Write(Plaintext(2 * Chunk + 10));
            throw failure;
        }

        async Task ExportAsync(Stream writer, CancellationToken cancellationToken)
        {
            await writer.WriteAsync(Plaintext(2 * Chunk + 10), cancellationToken);
            throw failure;
        }

        Assert.Same(failure, Assert.Throws<IOException>(() => to.Encrypt(Export, file, options)));
        Assert.Same(failure, await Assert.ThrowsAsync<IOException>(() => to.EncryptAsync(ExportAsync, fileWrittenAsync, options)));

        Assert.ThrowsAny<AgeException>(() => new Identities(alice).Decrypt(file.ToArray()));
        Assert.ThrowsAny<AgeException>(() => new Identities(alice).Decrypt(fileWrittenAsync.ToArray()));
    }

    // Cancelled between two reads of its source, which the stream it writes to never hears of.
    [Fact]
    public async Task WhenTheWritingIsCancelled_TheFileIsRefused()
    {
        using var alice = X25519Identity.Generate();
        using var cancellation = new CancellationTokenSource();
        var file = new MemoryStream();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => new Recipients(alice.Recipient).EncryptAsync(async (writer, cancellationToken) =>
        {
            await writer.WriteAsync(Plaintext(2 * Chunk + 10), cancellationToken);
            await cancellation.CancelAsync();
            cancellationToken.ThrowIfCancellationRequested();
        }, file, cancellationToken: cancellation.Token));

        Assert.Throws<AgeAuthenticationException>(() => new Identities(alice).Decrypt(file.ToArray()));
    }

    // Not "the file is damaged, tampered with, or cut short": the file may well be fine.
    [Fact]
    public async Task WhenADownloadFails_ItsExceptionComesOut()
    {
        using var alice = X25519Identity.Generate();
        var with = new Identities(alice);
        var file = new Recipients(alice.Recipient).Encrypt(Plaintext(3 * Chunk));
        var failure = new IOException("the connection was lost");

        void Download(Stream writer)
        {
            writer.Write(file.AsSpan(0, 2 * Chunk));
            throw failure;
        }

        async Task DownloadAsync(Stream writer, CancellationToken cancellationToken)
        {
            await writer.WriteAsync(file.AsMemory(0, 2 * Chunk), cancellationToken);
            throw failure;
        }

        Assert.Same(failure, Assert.Throws<IOException>(() => with.Decrypt(Download, new MemoryStream())));
        Assert.Same(failure, await Assert.ThrowsAsync<IOException>(() => with.DecryptAsync(DownloadAsync, new MemoryStream())));
    }

    // A StreamWriter, GZipStream or TarWriter disposes the stream under it unless told not to.
    [Fact]
    public void DisposingTheStream_DoesNotEndTheFile()
    {
        using var alice = X25519Identity.Generate();
        var file = new MemoryStream();
        var output = new MemoryStream();

        new Recipients(alice.Recipient).Encrypt(writer =>
        {
            using (var text = new StreamWriter(writer))
                text.Write("one ");

            using (var text = new StreamWriter(writer))
                text.Write("two");
        }, file);

        new Identities(alice).Decrypt(writer =>
        {
            using (var buffered = new BufferedStream(writer))
                buffered.Write(file.ToArray().AsSpan(0, 100));

            writer.Write(file.ToArray().AsSpan(100));
        }, output);

        Assert.Equal("one two"u8.ToArray(), output.ToArray());
    }

    // Returning says that the result is complete, so a failed write the function kept to itself
    // is thrown all the same.
    [Fact]
    public async Task AFailedWriteTheFunctionSwallowed_IsThrown()
    {
        using var alice = X25519Identity.Generate();
        var to = new Recipients(alice.Recipient);
        var with = new Identities(alice);
        var plaintext = Plaintext(3 * Chunk);
        var file = to.Encrypt(plaintext);

        static void Swallow(Stream writer, byte[] data)
        {
            try
            {
                writer.Write(data);
            }
            catch (IOException)
            {
            }
        }

        static async Task SwallowAsync(Stream writer, byte[] data)
        {
            try
            {
                await writer.WriteAsync(data);
            }
            catch (IOException)
            {
            }
        }

        Assert.Throws<IOException>(() => to.Encrypt(writer => Swallow(writer, plaintext), new FailingStream(failAt: 100)));
        Assert.Throws<IOException>(() => with.Decrypt(writer => Swallow(writer, file), new FailingStream(failAt: 100)));
        await Assert.ThrowsAsync<IOException>(() => to.EncryptAsync((writer, _) => SwallowAsync(writer, plaintext), new FailingStream(failAt: 100)));
        await Assert.ThrowsAsync<IOException>(() => with.DecryptAsync((writer, _) => SwallowAsync(writer, file), new FailingStream(failAt: 100)));
    }

    // A cancellation the function never noticed: what completes the file is cancelled instead.
    [Fact]
    public async Task CancelledAfterTheLastWrite_TheFileIsRefused()
    {
        using var alice = X25519Identity.Generate();
        using var cancellation = new CancellationTokenSource();
        var file = new MemoryStream();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => new Recipients(alice.Recipient).EncryptAsync(async (writer, _) =>
        {
            await writer.WriteAsync(Plaintext(2 * Chunk + 10));
            await cancellation.CancelAsync();
        }, file, cancellationToken: cancellation.Token));

        Assert.Throws<AgeAuthenticationException>(() => new Identities(alice).Decrypt(file.ToArray()));
    }

    [Fact]
    public async Task TheFunction_IsGivenTheCallersToken()
    {
        using var alice = X25519Identity.Generate();
        using var cancellation = new CancellationTokenSource();
        var given = new List<CancellationToken>();
        var file = new MemoryStream();

        await new Recipients(alice.Recipient).EncryptAsync((_, cancellationToken) =>
        {
            given.Add(cancellationToken);
            return Task.CompletedTask;
        }, file, cancellationToken: cancellation.Token);

        await new Identities(alice).DecryptAsync(async (writer, cancellationToken) =>
        {
            given.Add(cancellationToken);
            await writer.WriteAsync(file.ToArray(), cancellationToken);
        }, new MemoryStream(), cancellationToken: cancellation.Token);

        Assert.Equal([cancellation.Token, cancellation.Token], given);
    }

    // What it has yet to write would be missing from a file that is complete.
    [Fact]
    public async Task AWriteStillRunningAtTheReturn_IsRefused()
    {
        using var alice = X25519Identity.Generate();
        var file = new Recipients(alice.Recipient).Encrypt(Plaintext(3 * Chunk));

        var ex = await Assert.ThrowsAsync<InvalidOperationException>(() => new Recipients(alice.Recipient).EncryptAsync((writer, cancellationToken) =>
        {
            _ = writer.WriteAsync(Plaintext(3 * Chunk), cancellationToken).AsTask();
            return Task.CompletedTask;
        }, new StalledStream()));

        Assert.StartsWith("a write to this stream is still running: await each one", ex.Message, StringComparison.Ordinal);

        await Assert.ThrowsAsync<InvalidOperationException>(() => new Identities(alice).DecryptAsync((writer, cancellationToken) =>
        {
            _ = writer.WriteAsync(file, cancellationToken).AsTask();
            return Task.CompletedTask;
        }, new StalledStream()));

        Assert.Throws<InvalidOperationException>(() => new Recipients(alice.Recipient).Encrypt(
            writer => { _ = writer.WriteAsync(Plaintext(3 * Chunk)).AsTask(); }, new StalledStream()));
    }

    // The second write is refused, and nobody sees its exception; the first ends well before the
    // function returns. The file would lack the second.
    [Fact]
    public async Task AWriteBegunBeforeTheLastHasEnded_IsRefused()
    {
        using var alice = X25519Identity.Generate();
        var destination = new StalledStream();

        await Assert.ThrowsAsync<InvalidOperationException>(() => new Recipients(alice.Recipient).EncryptAsync(async (writer, cancellationToken) =>
        {
            var first = writer.WriteAsync(Plaintext(10), cancellationToken).AsTask();
            _ = writer.WriteAsync(Plaintext(20), cancellationToken).AsTask();
            destination.Resume();
            await first;
        }, destination));
    }

    // What an async function may return, and one that does.
    public static TheoryData<Type, Delegate> AsyncFunctions => new()
    {
        { typeof(Func<Stream, Task>), (Stream _) => Task.CompletedTask },
        { typeof(Func<Stream, ValueTask>), (Stream _) => ValueTask.CompletedTask },
    };

    // It would return at its first await, and the file be completed without the rest.
    [Theory]
    [MemberData(nameof(AsyncFunctions))]
    public void AnAsyncFunction_DoesNotCompileWhereItWouldNotBeAwaited(Type type, Delegate function)
    {
        using var alice = X25519Identity.Generate();
        var encrypt = typeof(Recipients).GetMethod(nameof(Recipients.Encrypt), [type, typeof(Stream), typeof(AgeEncryptOptions)])!;
        var decrypt = typeof(Identities).GetMethod(nameof(Identities.Decrypt), [type, typeof(Stream), typeof(AgeDecryptOptions)])!;
        object?[] arguments = [function, new MemoryStream(), null];

        Assert.True(encrypt.GetCustomAttribute<ObsoleteAttribute>()?.IsError);
        Assert.True(decrypt.GetCustomAttribute<ObsoleteAttribute>()?.IsError);

        // Reflection gets past the compiler, and no further.
        Assert.Throws<NotSupportedException>(() => encrypt.Invoke(new Recipients(alice.Recipient), BindingFlags.DoNotWrapExceptions, null, arguments, null));
        Assert.Throws<NotSupportedException>(() => decrypt.Invoke(new Identities(alice), BindingFlags.DoNotWrapExceptions, null, arguments, null));
    }

    [Fact]
    public async Task NullArguments_AreRefusedBeforeAnythingIsWritten()
    {
        using var alice = X25519Identity.Generate();
        var to = new Recipients(alice.Recipient);
        var with = new Identities(alice);
        var destination = new MemoryStream();

        Assert.Throws<ArgumentNullException>(() => to.Encrypt((Action<Stream>)null!, destination));
        Assert.Throws<ArgumentNullException>(() => with.Decrypt((Action<Stream>)null!, destination));
        await Assert.ThrowsAsync<ArgumentNullException>(() => to.EncryptAsync((Func<Stream, CancellationToken, Task>)null!, destination));
        await Assert.ThrowsAsync<ArgumentNullException>(() => with.DecryptAsync((Func<Stream, CancellationToken, Task>)null!, destination));
        Assert.Throws<ArgumentNullException>(() => to.Encrypt(_ => { }, null!));
        Assert.Throws<ArgumentNullException>(() => with.Decrypt(_ => { }, null!));

        Assert.Equal(0, destination.Length);
    }

    // The writer's file is the reader's, armor lines and all: only the random parts differ, so
    // the same binary armors to the same text either way.
    [Theory]
    [InlineData(16)]
    [InlineData(47)]
    [InlineData(48)]
    [InlineData(1000)]
    public void ArmorWritten_IsArmorRead(int size)
    {
        var binary = PullBasedTests.Encrypted(size);

        using var pulled = new MemoryStream();
        using (var reader = new ArmorStream(PullBasedTests.EncryptStreamOf(binary.Length)))
            reader.CopyTo(pulled);

        using var pushed = new MemoryStream();
        var writer = new ArmorWriterStream(pushed);
        WriteInPieces(writer, binary, 5);
        writer.Finish();

        Assert.Equal(pulled.ToArray(), pushed.ToArray());
    }

    [Fact]
    public async Task TheArmorWriter_OnlyWrites()
    {
        var writer = new ArmorWriterStream(new MemoryStream());

        Assert.False(writer.CanRead);
        Assert.False(writer.CanSeek);
        Assert.True(writer.CanWrite);
        Assert.Throws<NotSupportedException>(() => writer.Length);
        Assert.Throws<NotSupportedException>(() => writer.Position);
        Assert.Throws<NotSupportedException>(() => writer.Position = 0);
        Assert.Throws<NotSupportedException>(() => writer.Read(new byte[1], 0, 1));
        Assert.Throws<NotSupportedException>(() => writer.Seek(0, SeekOrigin.Begin));
        Assert.Throws<NotSupportedException>(() => writer.SetLength(0));
        writer.Flush();

        writer.Dispose();
        Assert.Throws<ObjectDisposedException>(() => writer.Write([1]));
        await Assert.ThrowsAsync<ObjectDisposedException>(async () => await writer.WriteAsync(new byte[1]));
    }

    [Fact]
    public async Task ArmorWrittenAsynchronously_IsArmorRead()
    {
        var binary = PullBasedTests.Encrypted(1000);

        using var pulled = new MemoryStream();
        using (var reader = new ArmorStream(PullBasedTests.EncryptStreamOf(binary.Length)))
            reader.CopyTo(pulled);

        var pushed = new MemoryStream();
        var writer = new ArmorWriterStream(new AsyncOnlyStream(pushed));
        await writer.WriteAsync(binary.AsMemory(0, 100));
        await writer.WriteAsync(binary, 100, binary.Length - 100, CancellationToken.None);
        await writer.FlushAsync();
        await writer.FinishAsync(CancellationToken.None);

        Assert.Equal(pulled.ToArray(), pushed.ToArray());

        var empty = new MemoryStream();
        await new ArmorWriterStream(new AsyncOnlyStream(empty)).FinishAsync(CancellationToken.None);
        Assert.Equal("-----BEGIN AGE ENCRYPTED FILE-----\n-----END AGE ENCRYPTED FILE-----\n"u8.ToArray(), empty.ToArray());
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task BothWriters_NeverWriteSynchronously(bool armor)
    {
        using var alice = X25519Identity.Generate();
        var plaintext = Plaintext(3 * Chunk + 5);
        var file = new MemoryStream();

        await new Recipients(alice.Recipient).EncryptAsync(async (writer, _) =>
        {
            await writer.WriteAsync(plaintext.AsMemory(0, 10));
            await writer.WriteAsync(plaintext, 10, plaintext.Length - 10, CancellationToken.None);
            await writer.FlushAsync();
        }, new AsyncOnlyStream(file), new AgeEncryptOptions { Armor = armor });

        var output = new MemoryStream();
        await new Identities(alice).DecryptAsync(async (writer, _) =>
        {
            var bytes = file.ToArray();
            await writer.WriteAsync(bytes.AsMemory(0, 100));
            await writer.WriteAsync(bytes, 100, bytes.Length - 100, CancellationToken.None);
            await writer.FlushAsync();
        }, new AsyncOnlyStream(output));

        Assert.Equal(plaintext, output.ToArray());
    }

    // As a file or a network stream does, and a MemoryStream never: awaited one by one, no write
    // is taken for one still running.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ADestinationWhoseWritesEndLater_RoundTrips(bool armor)
    {
        using var alice = X25519Identity.Generate();
        var plaintext = Plaintext(3 * Chunk + 5);
        var file = new MemoryStream();
        var output = new MemoryStream();

        await new Recipients(alice.Recipient).EncryptAsync(
            (writer, cancellationToken) => new MemoryStream(plaintext).CopyToAsync(writer, 10_007, cancellationToken),
            new YieldingStream(file), new AgeEncryptOptions { Armor = armor });

        await new Identities(alice).DecryptAsync(
            (writer, cancellationToken) => new MemoryStream(file.ToArray()).CopyToAsync(writer, 10_007, cancellationToken),
            new YieldingStream(output));

        Assert.Equal(plaintext, output.ToArray());
    }

    [Fact]
    public void Encrypting_WritesNothingUntilTheFunctionDoes()
    {
        using var alice = X25519Identity.Generate();
        var file = new MemoryStream();

        new Recipients(alice.Recipient).Encrypt(_ => Assert.Equal(0, file.Length), file);

        Assert.Equal([], new Identities(alice).Decrypt(file.ToArray()));
    }

    [Fact]
    public void MixedLabels_AreRefusedBeforeTheFunctionIsCalled()
    {
        using var classical = X25519Identity.Generate();
        using var postQuantum = MlKem768X25519Identity.Generate();
        var file = new MemoryStream();
        var called = false;

        Assert.Throws<AgeException>(() => new Recipients(classical.Recipient, postQuantum.Recipient).Encrypt(_ => { called = true; }, file));
        Assert.False(called);
        Assert.Equal(0, file.Length);
    }

    [Fact]
    public void TheDestinations_AreLeftOpen()
    {
        using var alice = X25519Identity.Generate();
        var file = new MemoryStream();
        var output = new MemoryStream();

        new Recipients(alice.Recipient).Encrypt(_ => { }, file);
        new Identities(alice).Decrypt(writer => writer.Write(file.ToArray()), output);

        Assert.True(file.CanWrite);
        Assert.True(output.CanWrite);
    }

    [Fact]
    public void TheStreams_OnlyWrite()
    {
        using var alice = X25519Identity.Generate();
        var file = new Recipients(alice.Recipient).Encrypt([]);

        static void OnlyWrites(Stream writer)
        {
            Assert.False(writer.CanRead);
            Assert.False(writer.CanSeek);
            Assert.True(writer.CanWrite);
            Assert.Throws<NotSupportedException>(() => writer.Length);
            Assert.Throws<NotSupportedException>(() => writer.Position);
            Assert.Throws<NotSupportedException>(() => writer.Position = 0);
            Assert.Throws<NotSupportedException>(() => writer.Read(new byte[1], 0, 1));
            Assert.Throws<NotSupportedException>(() => writer.Seek(0, SeekOrigin.Begin));
            Assert.Throws<NotSupportedException>(() => writer.SetLength(0));
            writer.Flush();
        }

        new Recipients(alice.Recipient).Encrypt(OnlyWrites, new MemoryStream());
        new Identities(alice).Decrypt(writer => { OnlyWrites(writer); writer.Write(file); }, new MemoryStream());
    }

    [Fact]
    public async Task OnceItHasReturned_TheStreamTakesNoMore()
    {
        using var alice = X25519Identity.Generate();
        var kept = new List<Stream>();
        var file = new MemoryStream();

        Task KeepAsync(Stream writer, CancellationToken cancellationToken)
        {
            kept.Add(writer);
            return Task.CompletedTask;
        }

        new Recipients(alice.Recipient).Encrypt(kept.Add, file);
        await new Recipients(alice.Recipient).EncryptAsync(KeepAsync, file);
        Assert.Throws<AgeFormatException>(() => new Identities(alice).Decrypt(kept.Add, new MemoryStream()));
        await Assert.ThrowsAsync<AgeFormatException>(() => new Identities(alice).DecryptAsync(KeepAsync, new MemoryStream()));
        var length = file.Length;

        foreach (var writer in kept)
        {
            Assert.Throws<ObjectDisposedException>(() => writer.Write([1]));
            await Assert.ThrowsAsync<ObjectDisposedException>(async () => await writer.WriteAsync(new byte[1]));
            Assert.Throws<ObjectDisposedException>(writer.Flush);
            await Assert.ThrowsAsync<ObjectDisposedException>(() => writer.FlushAsync());
            await writer.DisposeAsync();
        }

        Assert.Equal(4, kept.Count);
        Assert.Equal(length, file.Length);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task AFlush_ReachesTheDestination(bool armor)
    {
        using var alice = X25519Identity.Generate();
        var (to, with, options) = (new Recipients(alice.Recipient), new Identities(alice), new AgeEncryptOptions { Armor = armor });
        var file = to.Encrypt([], options);
        var destination = new CountingFlushes();

        to.Encrypt(writer => writer.Flush(), destination, options);
        Assert.Equal(1, destination.Flushes);

        await to.EncryptAsync((writer, _) => writer.FlushAsync(), destination, options);
        Assert.Equal(2, destination.Flushes);

        with.Decrypt(writer => { writer.Write(file); writer.Flush(); }, destination);
        Assert.Equal(3, destination.Flushes);

        await with.DecryptAsync(async (writer, _) => { await writer.WriteAsync(file); await writer.FlushAsync(); }, destination);
        Assert.Equal(4, destination.Flushes);
    }

    // A failed write may have lost plaintext the destination never took; the file is not finished.
    [Fact]
    public void AfterTheDestinationFails_EncryptingKeepsFailing_AndFinishesNothing()
    {
        using var alice = X25519Identity.Generate();
        var destination = new FailingStream(failAt: 100);
        IOException? first = null;
        var written = -1L;

        var last = Assert.Throws<IOException>(() => new Recipients(alice.Recipient).Encrypt(writer =>
        {
            first = Assert.Throws<IOException>(() => writer.Write(Plaintext(3 * Chunk)));
            Assert.Same(first, Assert.Throws<IOException>(() => writer.Write([1])));
            written = destination.Written;
        }, destination));

        Assert.Same(first, last);
        Assert.Equal(written, destination.Written);
    }

    [Fact]
    public async Task AfterTheDestinationFails_EncryptingKeepsFailing_Asynchronously()
    {
        using var alice = X25519Identity.Generate();
        var destination = new FailingStream(failAt: 100);
        IOException? first = null;
        var written = -1L;

        var last = await Assert.ThrowsAsync<IOException>(() => new Recipients(alice.Recipient).EncryptAsync(async (writer, _) =>
        {
            first = await Assert.ThrowsAsync<IOException>(async () => await writer.WriteAsync(Plaintext(3 * Chunk)));
            Assert.Same(first, await Assert.ThrowsAsync<IOException>(async () => await writer.WriteAsync(new byte[1])));
            written = destination.Written;
        }, destination, new AgeEncryptOptions { Armor = true }));

        Assert.Same(first, last);
        Assert.Equal(written, destination.Written);
    }

    [Fact]
    public void NothingWritten_IsNotAFile()
    {
        using var stranger = X25519Identity.Generate();
        var output = new MemoryStream();

        Assert.Throws<AgeFormatException>(() => new Identities(stranger).Decrypt(_ => { }, output));
        Assert.Equal(0, output.Length);
    }

    // Armor cut off inside its body, with no newline after its last line, where that line would
    // complete a chunk: the missing end is reported before anything the line decodes to is used,
    // so nothing of that chunk is written, as when the same armor is read.
    [Fact]
    public void ArmorCutOffMidBody_EndsAsItDoesWhenRead()
    {
        using var alice = X25519Identity.Generate();
        var binary = new Recipients(alice.Recipient).Encrypt(Plaintext(2 * Chunk));
        var armored = System.Text.Encoding.ASCII.GetString(new Recipients(alice.Recipient).Encrypt(Plaintext(2 * Chunk), new AgeEncryptOptions { Armor = true }));

        // The binary byte that fills the held chunk, and the armor line it is on.
        var payloadStart = (int)AgeHeader.Read(new MemoryStream(binary)).PayloadOffset!.Value + StreamEncryption.PayloadNonceSize;
        var lines = armored.Split('\n');
        var line = 1 + (payloadStart + StreamEncryption.EncryptedChunkSize) / 48;
        var cut = System.Text.Encoding.ASCII.GetBytes(string.Join('\n', lines[..(line + 1)]));

        var readOutput = new MemoryStream();
        var read = Assert.ThrowsAny<AgeException>(() => new Identities(alice).Decrypt(new MemoryStream(cut), readOutput));

        var writtenOutput = new MemoryStream();
        var written = Assert.ThrowsAny<AgeException>(() => new Identities(alice).Decrypt(writer => writer.Write(cut), writtenOutput));

        Assert.Equal(read.Message, written.Message);
        Assert.Equal(0, writtenOutput.Length);
        Assert.Equal(readOutput.ToArray(), writtenOutput.ToArray());
    }

    [Fact]
    public void ATruncatedFile_IsFoundOutWhenTheFunctionReturns()
    {
        using var alice = X25519Identity.Generate();
        var file = new Recipients(alice.Recipient).Encrypt(Plaintext(2 * Chunk + 10));

        Assert.Throws<AgeAuthenticationException>(() => new Identities(alice).Decrypt(writer => writer.Write(file.AsSpan(0, file.Length - 20)), new MemoryStream()));
    }

    [Fact]
    public async Task ATruncatedFile_IsFoundOutWhenTheFunctionReturns_Asynchronously()
    {
        using var alice = X25519Identity.Generate();
        var file = new Recipients(alice.Recipient).Encrypt(Plaintext(2 * Chunk + 10), new AgeEncryptOptions { Armor = true });

        await Assert.ThrowsAsync<AgeFormatException>(() => new Identities(alice).DecryptAsync(
            async (writer, _) => await writer.WriteAsync(file.AsMemory(0, file.Length / 2)), new MemoryStream()));
    }

    // After a chunk fails, the next chunk boundary is unknown: nothing more is taken or finished.
    [Fact]
    public void AfterAChunkFails_DecryptingKeepsFailing_AndFinishesNothing()
    {
        using var alice = X25519Identity.Generate();
        var file = new Recipients(alice.Recipient).Encrypt(Plaintext(3 * Chunk));
        var payloadStart = (int)AgeHeader.Read(new MemoryStream(file)).PayloadOffset!.Value + StreamEncryption.PayloadNonceSize;
        file[payloadStart + 5] ^= 1;
        var output = new MemoryStream();
        AgeAuthenticationException? first = null;

        var last = Assert.Throws<AgeAuthenticationException>(() => new Identities(alice).Decrypt(writer =>
        {
            first = Assert.Throws<AgeAuthenticationException>(() => writer.Write(file));
            Assert.Same(first, Assert.Throws<AgeAuthenticationException>(() => writer.Write([1])));
        }, output));

        Assert.Same(first, last);
        Assert.Equal(0, output.Length);
    }

    // The chunks before it were written out as they authenticated; the final one fails at the end.
    [Fact]
    public async Task ACorruptFinalChunk_IsFoundOutWhenTheFunctionReturns()
    {
        using var alice = X25519Identity.Generate();
        var file = new Recipients(alice.Recipient).Encrypt(Plaintext(3 * Chunk));
        file[^5] ^= 1;
        var output = new MemoryStream();

        await Assert.ThrowsAsync<AgeAuthenticationException>(() => new Identities(alice).DecryptAsync(async (writer, _) => await writer.WriteAsync(file), output));
        Assert.Equal(2 * Chunk, output.Length);
    }

    // A cancelled write may have handed the destination part of a chunk: it is a failure like any other.
    [Fact]
    public async Task ACancelledWrite_IsFinal()
    {
        using var alice = X25519Identity.Generate();
        var file = new Recipients(alice.Recipient).Encrypt(Plaintext(3 * Chunk));
        OperationCanceledException? first = null;

        var last = await Assert.ThrowsAnyAsync<OperationCanceledException>(() => new Identities(alice).DecryptAsync(async (writer, _) =>
        {
            first = await Assert.ThrowsAnyAsync<OperationCanceledException>(async () => await writer.WriteAsync(file, new CancellationToken(canceled: true)));
            Assert.Same(first, Assert.ThrowsAny<OperationCanceledException>(() => writer.Write([1])));
        }, new FailingStream(failAt: long.MaxValue)));

        Assert.Same(first, last);
    }

    // A destination may come into existence with the first write to it, so there is one.
    [Fact]
    public async Task AnEmptyPlaintext_StillReachesTheDestination()
    {
        using var alice = X25519Identity.Generate();
        var file = new Recipients(alice.Recipient).Encrypt([]);

        foreach (var (way, decrypt) in DecryptingTo(new Identities(alice)))
        {
            var output = new FailingStream(failAt: long.MaxValue);
            await decrypt(file, output);

            Assert.True(output.Writes == 1, $"{way}: {output.Writes} writes");
        }
    }

    // As documented: plaintext is written as it is authenticated, also from a file that can be
    // read from any position, whose end could be checked first.
    [Fact]
    public async Task AFileDamagedPartway_LeavesWhatCameBefore()
    {
        using var alice = X25519Identity.Generate();
        var plaintext = Plaintext(2 * Chunk);
        var file = new Recipients(alice.Recipient).Encrypt(plaintext);
        file[^1] ^= 1;

        foreach (var (way, decrypt) in DecryptingTo(new Identities(alice)))
        {
            var output = new MemoryStream();
            await Assert.ThrowsAsync<AgeAuthenticationException>(() => decrypt(file, output));

            Assert.True(output.ToArray().AsSpan().SequenceEqual(plaintext.AsSpan(0, Chunk)), $"{way}: {output.Length} bytes");
        }
    }

    // Every way to decrypt a file to a stream. A header ends where its payload starts, so the
    // detached ones can take both from one file.
    private static (string Way, Func<byte[], Stream, Task> Decrypt)[] DecryptingTo(Identities with) =>
    [
        ("Decrypt", (file, to) => { with.Decrypt(new MemoryStream(file), to); return Task.CompletedTask; }),
        ("DecryptAsync", (file, to) => with.DecryptAsync(new MemoryStream(file), to)),
        ("Decrypt, pushed", (file, to) => { with.Decrypt(writer => writer.Write(file), to); return Task.CompletedTask; }),
        ("DecryptAsync, pushed", (file, to) => with.DecryptAsync(async (writer, _) => await writer.WriteAsync(file), to)),
        ("DecryptDetached", (file, to) => { var both = new MemoryStream(file); with.DecryptDetached(both, both, to); return Task.CompletedTask; }),
        ("DecryptDetachedAsync", (file, to) => { var both = new MemoryStream(file); return with.DecryptDetachedAsync(both, both, to); }),
    ];

    [Fact]
    public void RequiringArmor_IsHonoured()
    {
        using var alice = X25519Identity.Generate();
        var file = new Recipients(alice.Recipient).Encrypt(Plaintext(10));

        Assert.Throws<AgeFormatException>(() => new Identities(alice).Decrypt(writer => writer.Write(file), new MemoryStream(), new AgeDecryptOptions { RequireArmor = true }));
    }

    [Fact]
    public void ADisposedSet_DecryptsNothing()
    {
        using var alice = X25519Identity.Generate();
        var set = Identities.Parse(alice.ToSecretString());
        set.Dispose();

        Assert.Throws<ObjectDisposedException>(() => set.Decrypt(_ => { }, new MemoryStream()));
    }

    // Whitespace before armor long enough to be looked at twice, then armor, written a byte at a time.
    [Fact]
    public void LeadingWhitespace_WrittenAByteAtATime()
    {
        using var alice = X25519Identity.Generate();
        var plaintext = Plaintext(100);
        byte[] file = [.. "\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n  \n"u8,
            .. new Recipients(alice.Recipient).Encrypt(plaintext, new AgeEncryptOptions { Armor = true })];
        var output = new MemoryStream();

        new Identities(alice).Decrypt(writer => WriteInPieces(writer, file, 1), output);

        Assert.Equal(plaintext, output.ToArray());
    }

    // A file shorter than the begin marker is decided only when the function returns; what was
    // held to decide it must still be read, and fail as the reading side fails.
    [Theory]
    [InlineData("")]
    [InlineData("age")]
    [InlineData("age-encryption.org/v1\n")]
    [InlineData("age-encryption.org/v2\n")]
    [InlineData("\n\n  ")]
    [InlineData("-----BEGIN AGE")]
    public void AShortFile_FailsAsItDoesWhenRead(string text)
    {
        using var alice = X25519Identity.Generate();
        var file = System.Text.Encoding.ASCII.GetBytes(text);
        var with = new Identities(alice);

        var read = Assert.ThrowsAny<AgeException>(() => with.Decrypt(file));
        var written = Assert.ThrowsAny<AgeException>(() => with.Decrypt(writer => writer.Write(file), new MemoryStream()));

        Assert.Equal(read.GetType(), written.GetType());
        Assert.Equal(read.Message, written.Message);
    }

    // A begin line indented by 600,000 spaces once made the lookahead, with a raised line limit,
    // grow past a megabyte and hold whole chunks, which the writer then refused with a raw
    // exception the reader did not throw. An indented begin line is refused now, as go-age
    // refuses it: the reader and the writer refuse it alike, whether the file runs past the
    // lookahead or ends inside it.
    [Theory]
    [InlineData(512 * 1024)]
    [InlineData(200 * 1024)]
    public void AHugelyIndentedBeginLine_IsRefusedAlikeByReaderAndWriter(int length)
    {
        using var key = X25519Identity.Generate();
        var plaintext = Plaintext(length);
        var armored = System.Text.Encoding.ASCII.GetString(new Recipients(key.Recipient).Encrypt(plaintext, new AgeEncryptOptions { Armor = true }));
        var file = System.Text.Encoding.ASCII.GetBytes(new string(' ', 600_000) + armored);
        var options = new AgeDecryptOptions { MaxArmorLineBytes = 1024 * 1024 };
        var identities = new Identities(key);

        Assert.Throws<AgeFormatException>(() =>
        {
            using var reader = identities.DecryptReader(new MemoryStream(file), options);
            reader.CopyTo(Stream.Null);
        });

        Assert.Throws<AgeFormatException>(() => identities.Decrypt(writer => WriteInPieces(writer, file, 64 * 1024), Stream.Null, options));

        _ = plaintext;
    }

    private static byte[] Plaintext(int length) =>
        Enumerable.Range(0, length).Select(i => (byte)(i * 13 + 1)).ToArray();

    private static void WriteInPieces(Stream writer, byte[] data, int piece)
    {
        for (var at = 0; at < data.Length; at += piece)
            writer.Write(data, at, Math.Min(piece, data.Length - at));
    }

    private static async Task WriteInPiecesAsync(Stream writer, byte[] data, int piece)
    {
        for (var at = 0; at < data.Length; at += piece)
            await writer.WriteAsync(data.AsMemory(at, Math.Min(piece, data.Length - at)));
    }

    // Counts what reaches it, and fails the write that would take it past failAt.
    private sealed class FailingStream(long failAt) : WriteOnlyStream
    {
        public long Written { get; private set; }
        public int Writes { get; private set; }

        public override void Write(ReadOnlySpan<byte> buffer)
        {
            if (Written + buffer.Length > failAt)
                throw new IOException("destination failed");

            Written += buffer.Length;
            Writes++;
        }

        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            Write(buffer.Span);
            return ValueTask.CompletedTask;
        }
    }

    private sealed class CountingFlushes : MemoryStream
    {
        public int Flushes { get; private set; }

        public override void Flush() => Flushes++;

        public override Task FlushAsync(CancellationToken cancellationToken)
        {
            Flush();
            return Task.CompletedTask;
        }
    }

    // Its asynchronous writes always end later, on another thread.
    private sealed class YieldingStream(Stream inner) : WriteOnlyStream
    {
        public override void Write(ReadOnlySpan<byte> buffer) => inner.Write(buffer);

        public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            await Task.Yield();
            await inner.WriteAsync(buffer, cancellationToken);
        }
    }

    // Its first asynchronous write goes nowhere until it is told to resume.
    private sealed class StalledStream : WriteOnlyStream
    {
        private readonly TaskCompletionSource _resumed = new();
        private bool _stalled;

        public void Resume() => _resumed.SetResult();

        public override void Write(ReadOnlySpan<byte> buffer) { }

        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            if (_stalled)
                return ValueTask.CompletedTask;

            _stalled = true;
            return new ValueTask(_resumed.Task);
        }
    }

    [Fact]
    public async Task ANullBuffer_CannotBeWritten()
    {
        using var alice = X25519Identity.Generate();

        await new Recipients(alice.Recipient).EncryptAsync(async (stream, _) =>
        {
            Assert.Throws<ArgumentNullException>(() => stream.Write(null!, 0, 0));
            await Assert.ThrowsAsync<ArgumentNullException>(() => stream.WriteAsync(null!, 0, 0, CancellationToken.None));
        }, new MemoryStream());
    }

    // Refused even where the write would only have filled a buffer, and like any failed write it is the
    // last: a function that keeps the exception to itself does not end in a file with a piece missing.
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task AWrite_CancelledBeforeItBegins_IsCancelled_AndSoIsTheFile(bool encrypting)
    {
        using var alice = X25519Identity.Generate();
        var recipients = new Recipients(alice.Recipient);
        var file = recipients.Encrypt("hello"u8.ToArray());
        Exception? thrown = null;

        async Task Write(Stream stream, CancellationToken _) =>
            thrown = await Record.ExceptionAsync(async () => await stream.WriteAsync(file, new CancellationToken(true)));

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => encrypting
            ? recipients.EncryptAsync(Write, new MemoryStream())
            : new Identities(alice).DecryptAsync(Write, new MemoryStream()));
        Assert.IsAssignableFrom<OperationCanceledException>(thrown);
    }

    private abstract class WriteOnlyStream : Stream
    {
        public override bool CanRead => false;
        public override bool CanSeek => false;
        public override bool CanWrite => true;
        public override long Length => throw new NotSupportedException();

        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override void Write(byte[] buffer, int offset, int count) => Write(buffer.AsSpan(offset, count));
        public abstract override void Write(ReadOnlySpan<byte> buffer);
        public override void Flush() { }
        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
    }
}
