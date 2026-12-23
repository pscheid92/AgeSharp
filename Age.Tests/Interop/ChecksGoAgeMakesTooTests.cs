using System.Text;
using AgeSharp;
using AgeSharp.Internal;
using Xunit;

namespace Age.Tests.Interop;

/// <summary>
/// Checks that were held only by AgeSharp's own unit tests, each now beside go-age making the
/// same check on the same input (review of 2026-11-30, "nine checks held only by unit tests").
/// A unit test can share the code's mistaken idea of a rule; go-age shares no code with it.
/// </summary>
/// <remarks>
/// Each case is refused by AgeSharp, and, where the <c>age</c> CLI is on PATH, by go-age. The
/// files go-age is to refuse are for an identity it holds, so a file it read would decrypt:
/// refusing is the only way not to.
/// </remarks>
public class ChecksGoAgeMakesTooTests(Xunit.Abstractions.ITestOutputHelper output)
{
    private static readonly byte[] Plaintext = "checked twice"u8.ToArray();

    // --- encrypting ---------------------------------------------------------------------------

    [Fact]
    public void APassphraseWithAnotherRecipient_IsRefused()
    {
        using var passphrase = new Passphrase("correct horse");

        Assert.Throws<AgeException>(() => new Recipients(passphrase, X25519Identity.Generate().Recipient));
    }

    [SkippableFact]
    public void Interop_APassphraseWithAnotherRecipient_IsRefusedByGoAge()
    {
        Skip.IfNot(AgeCli.Available, "age CLI not found on PATH");

        WithFiles(Plaintext, (input, output) =>
            Assert.Contains("can't be combined", Show(AgeCli.Refuses("-p", "-r", X25519Identity.Generate().Recipient.ToString(), "-o", output, input)), StringComparison.Ordinal));
    }

    [Fact]
    public void PostQuantumAndClassicalRecipients_AreRefused()
    {
        using var pq = MlKem768X25519Identity.Generate();
        using var classical = X25519Identity.Generate();

        Assert.Throws<AgeException>(() => new Recipients(pq.Recipient, classical.Recipient).Encrypt(Plaintext));
    }

    [SkippableFact]
    public void Interop_PostQuantumAndClassicalRecipients_AreRefusedByGoAge()
    {
        Skip.IfNot(AgeCli.Available, "age CLI not found on PATH");
        using var pq = MlKem768X25519Identity.Generate();
        using var classical = X25519Identity.Generate();

        WithFiles(Plaintext, (input, output) =>
            Assert.Contains("incompatible recipients", Show(AgeCli.Refuses("-r", pq.Recipient.ToString(), "-r", classical.Recipient.ToString(), "-o", output, input)), StringComparison.Ordinal));
    }

    // What, the recipient, and go-age's reason for refusing it.
    public static TheoryData<string, Func<string>, string> RecipientsBothRefuse => new()
    {
        { "mixed case", () => MixedCase(X25519Identity.Generate().Recipient.ToString()), "mixed case" },
        { "upper case", () => X25519Identity.Generate().Recipient.ToString().ToUpperInvariant(), "unknown recipient type" },
        { "an ssh-rsa key of 1024 bits", () => SshKeys.RsaAuthorizedKey(SshKeys.NewRsaKey(bits: 1024)), "RSA key size is too small" },
    };

    [Theory]
    [MemberData(nameof(RecipientsBothRefuse))]
    public void ARecipient_IsRefused(string what, Func<string> recipient, string goAgesReason)
    {
        Assert.NotEmpty(goAgesReason);
        Assert.NotEmpty(what);

        Assert.Throws<FormatException>(() => Recipients.ParseOne(recipient()));
    }

    [SkippableTheory]
    [MemberData(nameof(RecipientsBothRefuse))]
    public void Interop_ARecipient_IsRefusedByGoAge(string what, Func<string> recipient, string goAgesReason)
    {
        Skip.IfNot(AgeCli.Available, "age CLI not found on PATH");
        Assert.NotEmpty(what);

        WithFiles(Plaintext, (input, output) =>
            Assert.Contains(goAgesReason, Show(AgeCli.Refuses("-r", recipient(), "-o", output, input)), StringComparison.Ordinal));
    }

    // --- decrypting ---------------------------------------------------------------------------

    // What, the identity and file, and go-age's reason for refusing them.
    public static TheoryData<string, Func<X25519Identity, (string Identity, byte[] File)>, string> FilesBothRefuse => new()
    {
        { "an identity in lower case", id => (id.ToSecretString().ToLowerInvariant(), FileFor(id)), "unknown identity type" },
        { "a stanza body line over 64 characters", id => (id.ToSecretString(), WithHeader(FileFor(id), h => h.Replace(BodyLine(h), new string('A', 68)))), "too long" },
        { "a CR in the header", id => (id.ToSecretString(), WithHeader(FileFor(id), h => h.Replace(StanzaLine(h), StanzaLine(h) + "\r"))), "malformed stanza" },
        { "a header over 2 MiB", id => (id.ToSecretString(), WithHeader(FileFor(id), h => h.Replace("\n---", "\n" + Grease(AgeLimits.MaxHeaderBytes) + "---"))), "header exceeds 2 MiB" },
    };

    // An identity AgeSharp refuses to parse is refused there; a file, when it is read. Neither
    // gets as far as the header's MAC, which these files would fail: a check that was gone would
    // show as an authentication failure, not a format one.
    [Theory]
    [MemberData(nameof(FilesBothRefuse))]
    public void AFile_IsRefused(string what, Func<X25519Identity, (string Identity, byte[] File)> make, string goAgesReason)
    {
        Assert.NotEmpty(goAgesReason);
        Assert.NotEmpty(what);
        using var identity = X25519Identity.Generate();
        var (identityText, file) = make(identity);

        if (identityText != identity.ToSecretString())
            Assert.Throws<FormatException>(() => Identities.Parse(identityText));
        else
            Assert.Throws<AgeFormatException>(() => new Identities(identity).Decrypt(file));
    }

    [SkippableTheory]
    [MemberData(nameof(FilesBothRefuse))]
    public void Interop_AFile_IsRefusedByGoAge(string what, Func<X25519Identity, (string Identity, byte[] File)> make, string goAgesReason)
    {
        Skip.IfNot(AgeCli.Available, "age CLI not found on PATH");
        Assert.NotEmpty(what);
        using var identity = X25519Identity.Generate();
        var (identityText, file) = make(identity);

        var ex = Assert.Throws<InvalidOperationException>(() => AgeCli.Decrypt(identityText + "\n", file));
        Assert.Contains(goAgesReason, Show(ex.Message), StringComparison.Ordinal);
    }

    // What encrypting leaves behind when its source fails partway: a file that must not pass for
    // the whole one, whoever decrypts it. WriterTests has AgeSharp refusing it.
    [SkippableTheory]
    [InlineData(false)]
    [InlineData(true)]
    public void Interop_AFileLeftUnfinished_IsRefusedByGoAge(bool armor)
    {
        Skip.IfNot(AgeCli.Available, "age CLI not found on PATH");
        using var identity = X25519Identity.Generate();
        var file = new MemoryStream();

        static void Fail(Stream writer)
        {
            writer.Write(new byte[200_000]);
            throw new IOException("disk unplugged");
        }

        Assert.Throws<IOException>(() => new Recipients(identity.Recipient).Encrypt(Fail, file, new AgeEncryptOptions { Armor = armor }));

        var ex = Assert.Throws<InvalidOperationException>(() => AgeCli.Decrypt(identity.ToSecretString() + "\n", file.ToArray()));
        Assert.Contains("unexpected EOF", Show(ex.Message), StringComparison.Ordinal);
    }

    // --- helpers ------------------------------------------------------------------------------

    // go-age's error, in the test's output, to show why it refused.
    private string Show(string message)
    {
        output.WriteLine(message);
        return message;
    }

    private static byte[] FileFor(X25519Identity identity) =>
        new Recipients(identity.Recipient).Encrypt(Plaintext);

    // The header is text up to and including the MAC line; what follows is the payload.
    private static byte[] WithHeader(byte[] file, Func<string, string> change)
    {
        var macLine = Encoding.ASCII.GetString(file).IndexOf("\n---", StringComparison.Ordinal);
        var headerEnd = Array.IndexOf(file, (byte)'\n', macLine + 1) + 1;
        var header = change(Encoding.ASCII.GetString(file, 0, headerEnd));

        return [.. Encoding.ASCII.GetBytes(header), .. file.AsSpan(headerEnd)];
    }

    // The X25519 stanza's first line, and its body, the line after it. A body line of 68
    // characters is valid base64, so what is refused is its length (go-age: "too long").
    private static string StanzaLine(string header) =>
        header.Split('\n').Single(l => l.StartsWith("-> X25519 ", StringComparison.Ordinal));

    private static string BodyLine(string header)
    {
        var lines = header.Split('\n');
        return lines[Array.IndexOf(lines, StanzaLine(header)) + 1];
    }

    // A stanza of an unknown type, as go-age's grease, whose body is enough to pass the limit.
    private static string Grease(int bytes)
    {
        var text = new StringBuilder("-> grease\n");
        var line = new string('A', 64);

        while (text.Length <= bytes)
            text.Append(line).Append('\n');

        return text.Append("AAAA\n").ToString();
    }

    // "age1" kept as it is, so that go-age reads it as an X25519 recipient and refuses it for
    // its case (bech32: "mixed case"), not for an unknown type.
    private static string MixedCase(string s) =>
        string.Concat(s.Select((c, i) => i >= 4 && i % 2 == 1 ? char.ToUpperInvariant(c) : c));

    private static void WithFiles(byte[] input, Action<string, string> run)
    {
        var inputPath = Path.GetTempFileName();
        var outputPath = Path.Combine(Path.GetTempPath(), "agesharp-" + Guid.NewGuid().ToString("N"));
        File.WriteAllBytes(inputPath, input);

        try
        {
            run(inputPath, outputPath);
        }
        finally
        {
            File.Delete(inputPath);
            File.Delete(outputPath);
        }
    }
}
