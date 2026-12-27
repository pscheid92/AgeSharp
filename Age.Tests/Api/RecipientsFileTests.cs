using AgeSharp;
using AgeSharp.Crypto.Encodings;
using Xunit;

namespace Age.Tests.Api;

public class RecipientsFileTests
{
    // Found by brute force: a real X25519 key whose recipient's bech32 data happens to start
    // with "pq", so the string begins "age1pq" exactly like an ML-KEM-768 recipient does.
    private const string PqLookalikeIdentity = "AGE-SECRET-KEY-1LRKLPKJT609NGXMQ8FJ2T985FU95PK29M9YZRPAW4WWZ5WWZWFRSNV7M2H";
    private const string PqLookalikeRecipient = "age1pqw26wvuhkqsmmqh0flpkkt7hmn2mrwmr83v84fm8zjmalnqavuq2tj4sg";

    [Fact]
    public void ParseRecipientsFile_X25519()
    {
        using var identity = X25519Identity.Generate();
        var text = $"# my recipient\n{identity.Recipient}\n";

        var parsed = Recipients.Parse(text);
        Assert.Single(parsed);
        Assert.Equal(identity.Recipient.ToString(), parsed[0].ToString());
    }

    [Fact]
    public void ParseRecipientsFile_PqRecipient()
    {
        using var identity = MlKem768X25519Identity.Generate();
        var text = $"{identity.Recipient}\n";

        var parsed = Recipients.Parse(text);
        Assert.Single(parsed);
        Assert.Equal(identity.Recipient.ToString(), parsed[0].ToString());
    }

    [Fact]
    public void ParseRecipientsFile_SshEd25519()
    {
        var pubKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGJQGjgPbMDwrhAEaWNKLdSIHAxiKJDtMCmLj7Zeg844 test@host";
        var text = $"# SSH key\n{pubKey}\n";

        var parsed = Recipients.Parse(text);
        Assert.Single(parsed);
    }

    [Fact]
    public void ParseRecipientsFile_Multiple_Mixed()
    {
        using var x25519 = X25519Identity.Generate();
        using var pq = MlKem768X25519Identity.Generate();
        var sshKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGJQGjgPbMDwrhAEaWNKLdSIHAxiKJDtMCmLj7Zeg844 test@host";

        var text = $"""
            # X25519
            {x25519.Recipient}

            # PQ
            {pq.Recipient}

            # SSH
            {sshKey}
            """;

        var parsed = Recipients.Parse(text);
        Assert.Equal(3, parsed.Count);
    }

    [Fact]
    public void ParseRecipientsFile_BlankLinesAndComments()
    {
        using var identity = X25519Identity.Generate();
        var text = $"# comment 1\n\n# comment 2\n\n{identity.Recipient}\n\n";

        var parsed = Recipients.Parse(text);
        Assert.Single(parsed);
    }

    [Fact]
    public void ParseRecipientsFile_UnrecognizedLine_Throws()
    {
        var text = "NOT-A-VALID-RECIPIENT\n";
        var ex = Assert.Throws<FormatException>(() => Recipients.Parse(text));
        Assert.Contains("unrecognized recipient", ex.Message);
    }

    // A recipients file is where a secret key gets pasted by mistake, and messages end up in
    // logs: the error names the line by number, as an identity file's does and as go-age's does.
    [Theory]
    [InlineData("x25519")]
    [InlineData("post-quantum")]
    [InlineData("plugin")]
    public void ParseRecipientsFile_ASecretKeyOnALine_IsNotRepeatedInTheError(string kind)
    {
        using var x25519 = X25519Identity.Generate();
        using var postQuantum = MlKem768X25519Identity.Generate();

        var secret = kind switch
        {
            "x25519" => x25519.ToSecretString(),
            "post-quantum" => postQuantum.ToSecretString(),
            _ => "AGE-PLUGIN-FROOD-1QY9X0QVD",
        };

        var ex = Assert.Throws<FormatException>(() => Recipients.Parse($"# team\n{x25519.Recipient}\n{secret}\n"));

        Assert.Equal("recipients file, line 3: unrecognized recipient", ex.Message);
        Assert.DoesNotContain(secret[..24], ex.ToString(), StringComparison.Ordinal);
    }

    // One recipient is the caller's own string, which the error may name.
    [Fact]
    public void ParseOne_AnUnrecognizedRecipient_IsNamed()
    {
        var ex = Assert.Throws<FormatException>(() => Recipients.ParseOne("NOT-A-VALID-RECIPIENT"));
        Assert.Equal("unrecognized recipient: \"NOT-A-VALID-RECIPIENT\"", ex.Message);
    }

    [Fact]
    public void ParseRecipientsFile_X25519StartingWithAge1Pq_ParsesAsX25519()
    {
        using var identity = X25519Identity.Parse(PqLookalikeIdentity);
        Assert.Equal(PqLookalikeRecipient, identity.Recipient.ToString());

        var parsed = Recipients.Parse($"{PqLookalikeRecipient}\n");
        Assert.Single(parsed);
        Assert.IsType<X25519Recipient>(parsed[0]);
    }

    [Fact]
    public void ParseRecipientsFile_X25519StartingWithAge1Pq_RoundTrips()
    {
        using var identity = X25519Identity.Parse(PqLookalikeIdentity);
        var recipients = Recipients.Parse($"{PqLookalikeRecipient}\n");
        var plaintext = "pq-lookalike recipient"u8.ToArray();

        using var encInput = new MemoryStream(plaintext);
        using var encOutput = new MemoryStream();
        new Recipients(recipients.ToArray()).Encrypt(encInput, encOutput);

        encOutput.Position = 0;
        using var decOutput = new MemoryStream();
        new Identities(identity).Decrypt(encOutput, decOutput);
        Assert.Equal(plaintext, decOutput.ToArray());
    }

    [Fact]
    public void ParseRecipientsFile_PluginNameStartingWithPq_ParsesAsPlugin()
    {
        var recipient = Bech32.Encode("age1pqtest", [0x01, 0x02, 0x03]);
        var parsed = Recipients.Parse($"{recipient}\n", new NoUser());
        Assert.Single(parsed);
        Assert.IsType<PluginRecipient>(parsed[0]);
    }

    [Fact]
    public void ParseRecipientsFile_RoundTrip_EncryptDecrypt()
    {
        using var id1 = X25519Identity.Generate();
        using var id2 = X25519Identity.Generate();
        var text = $"# Recipients\n{id1.Recipient}\n{id2.Recipient}\n";

        var recipients = Recipients.Parse(text);
        var plaintext = "Hello, recipients file!"u8.ToArray();

        using var encInput = new MemoryStream(plaintext);
        using var encOutput = new MemoryStream();
        new Recipients(recipients.ToArray()).Encrypt(encInput, encOutput);

        // Decrypt with first identity
        encOutput.Position = 0;
        using var decOutput = new MemoryStream();
        new Identities(id1).Decrypt(encOutput, decOutput);
        Assert.Equal(plaintext, decOutput.ToArray());

        // Decrypt with second identity
        encOutput.Position = 0;
        using var decOutput2 = new MemoryStream();
        new Identities(id2).Decrypt(encOutput, decOutput2);
        Assert.Equal(plaintext, decOutput2.ToArray());
    }
}
