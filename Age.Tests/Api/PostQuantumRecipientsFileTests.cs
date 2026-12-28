using AgeSharp;
using Xunit;

namespace Age.Tests.Api;

/// <summary>
/// A recipients file that must be post-quantum, as go-age's <c>ParsePostQuantumRecipients</c>
/// reads one (since v1.4.0): a classical recipient in it is refused when the file is read.
/// </summary>
public class PostQuantumRecipientsFileTests
{
    private static string Pq() => MlKem768X25519Identity.Generate().Recipient.ToString();

    private static string TaggedPq() =>
        File.ReadAllLines(Path.Combine(AppContext.BaseDirectory, "TestData", "Hpke", "goage-plugin-tagtest-recipients.txt"))
            .Single(line => line.StartsWith("mlkem768p256tag ", StringComparison.Ordinal)).Split(' ')[1];

    private static string TaggedClassic() =>
        File.ReadAllLines(Path.Combine(AppContext.BaseDirectory, "TestData", "Hpke", "goage-plugin-tagtest-recipients.txt"))
            .Single(line => line.StartsWith("p256tag ", StringComparison.Ordinal)).Split(' ')[1];

    [Fact]
    public void PostQuantumRecipients_AreRead_WithTheFilesSyntax()
    {
        var text = $"# team\r\n{Pq()}\r\n\r\n{Pq()}\n";

        var recipients = Recipients.ParsePostQuantum(text);

        Assert.Equal(2, recipients.Count);
        Assert.All(recipients, r => Assert.IsType<MlKem768X25519Recipient>(r));
    }

    // go-age's ParsePostQuantumRecipients reads age1pq1 lines only; Parse reads the tagged ones.
    [Fact]
    public void ATaggedPostQuantumRecipient_IsRefused_AndParseReadsIt()
    {
        var ex = Assert.Throws<FormatException>(() => Recipients.ParsePostQuantum($"{Pq()}\n{TaggedPq()}\n"));

        Assert.Equal(
            "recipients file, line 2: only age1pq1 recipients are read here, as go-age's ParsePostQuantumRecipients reads them; " +
            "read a file with age1tagpq1 recipients with Recipients.Parse", ex.Message);
        Assert.IsType<MlKem768P256TagRecipient>(Recipients.Parse($"{Pq()}\n{TaggedPq()}\n")[1]);
    }

    public static TheoryData<string, Func<string>> Classical => new()
    {
        { "X25519", () => X25519Identity.Generate().Recipient.ToString() },
        { "tagged P-256", TaggedClassic },
        { "ssh-ed25519", () => "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHsKLqeplhpW+uObz5dvMgjz1OxfM/XXUB+VHtZ6isGN" },
        { "a plugin", () => new AgePlugin("frood").EncodeRecipient([1, 2, 3]) },
    };

    // Named by its line, never by its content, as Parse names a line.
    [Theory]
    [MemberData(nameof(Classical))]
    public void AClassicalRecipient_IsRefused_NamingItsLine(string what, Func<string> recipient)
    {
        Assert.NotEmpty(what);
        var line = recipient();

        var ex = Assert.Throws<FormatException>(() => Recipients.ParsePostQuantum($"{Pq()}\n# next\n{line}\n"));

        Assert.Equal("recipients file, line 3: recipient is not post-quantum", ex.Message);
    }

    [Fact]
    public void ALineThatIsNoRecipient_IsRefusedAsInParse()
    {
        var ex = Assert.Throws<FormatException>(() => Recipients.ParsePostQuantum($"{Pq()}\nAGE-SECRET-KEY-1QQQ\n"));

        Assert.StartsWith("recipients file, line 2: unrecognized recipient: this is an identity (a secret key)", ex.Message, StringComparison.Ordinal);
    }

    // Not told to start the line with an SSH key's type, which this file refuses.
    [Theory]
    [InlineData("bob")]
    [InlineData("no-pty ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA")]
    public void AnyOtherLine_IsToldWhatAPostQuantumRecipientLooksLike(string line)
    {
        var ex = Assert.Throws<FormatException>(() => Recipients.ParsePostQuantum($"{Pq()}\n{line}\n"));

        Assert.Equal("recipients file, line 2: unrecognized recipient: a post-quantum recipient starts with age1pq1", ex.Message);
    }

    [Fact]
    public void AFileWithNoRecipients_IsRefused() =>
        Assert.Throws<FormatException>(() => Recipients.ParsePostQuantum("# nobody\n"));

    // Parse still reads every type: the post-quantum rule is ParsePostQuantum's alone.
    [Fact]
    public void Parse_StillReadsClassicalRecipients() =>
        Assert.IsType<X25519Recipient>(Assert.Single(Recipients.Parse(X25519Identity.Generate().Recipient.ToString())));
}
