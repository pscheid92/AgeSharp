using AgeSharp;
using Xunit;

namespace Age.Tests.Ssh;

/// <summary>
/// An authorized_keys line ends in a comment, which is free text: whatever it says, the key is
/// read as go-age reads it. #165 refused a key whose comment looked like a secret key.
/// </summary>
public class SshKeyCommentTests
{
    private static string Fixture(string name) =>
        File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "TestData", "EncryptedSsh", name));

    // The key type and the key, without the fixture's own comment.
    private static string KeyOf(string publicKeyFile) =>
        string.Join(' ', Fixture(publicKeyFile).Trim().Split(' ').Take(2));

    public static TheoryData<string, string> KeysAndComments()
    {
        var data = new TheoryData<string, string>();

        foreach (var key in new[] { "ed25519_plain.pub", "rsa_plain.pub" })
            foreach (var comment in new[] { "me@age-plugin-host", "AGE-SECRET-KEY-backup", "-----BEGIN", "# not a comment line" })
                data.Add(key, comment);

        return data;
    }

    [Theory]
    [MemberData(nameof(KeysAndComments))]
    public void AKeyWhoseCommentLooksLikeAnotherKey_IsReadAsAKey(string publicKeyFile, string comment)
    {
        var key = KeyOf(publicKeyFile);
        var line = $"{key} {comment}";

        IRecipient parsed = publicKeyFile.StartsWith("ed25519", StringComparison.Ordinal)
            ? SshEd25519Recipient.Parse(line)
            : SshRsaRecipient.Parse(line);

        Assert.Equal(Recipients.ParseOne(key).ToString(), parsed.ToString());
        Assert.Equal(parsed.ToString(), Recipients.ParseOne(line).ToString());
    }

    [SkippableTheory]
    [MemberData(nameof(KeysAndComments))]
    public void Interop_AKeyWhoseCommentLooksLikeAnotherKey_IsReadByGoAgeToo(string publicKeyFile, string comment)
    {
        Skip.IfNot(AgeCli.Available, "age CLI not found on PATH");
        var plaintext = "to a key with an odd comment"u8.ToArray();
        using var identity = SshIdentity.Parse(Fixture(publicKeyFile[..^".pub".Length]));

        var file = AgeCli.Encrypt(plaintext, false, $"{KeyOf(publicKeyFile)} {comment}");

        Assert.Equal(plaintext, new Identities(identity).Decrypt(file));
    }

    // go-age reads the first key and ignores the lines after it, as AgeSharp did before #165.
    [Theory]
    [InlineData("\n# a comment line")]
    [InlineData("\nssh-ed25519 AAAA another key")]
    [InlineData("\nAGE-SECRET-KEY-1 on a line of its own")]
    public void AKeyFollowedByMoreLines_IsReadAsTheKey(string more)
    {
        var key = KeyOf("ed25519_plain.pub");

        var parsed = SshEd25519Recipient.Parse($"{key} me@host{more}");

        Assert.Equal(Recipients.ParseOne(key).ToString(), parsed.ToString());
    }

    [SkippableFact]
    public void Interop_AKeyFollowedByMoreLines_IsReadByGoAgeToo()
    {
        Skip.IfNot(AgeCli.Available, "age CLI not found on PATH");
        var plaintext = "to the first key"u8.ToArray();
        using var identity = SshIdentity.Parse(Fixture("ed25519_plain"));

        var file = AgeCli.Encrypt(plaintext, false, $"{KeyOf("ed25519_plain.pub")} me@host\n# a comment line");

        Assert.Equal(plaintext, new Identities(identity).Decrypt(file));
    }

    // A secret key is still named, and not repeated, wherever it starts.
    [Theory]
    [InlineData("ed25519_plain", "")]
    [InlineData("ed25519_plain", "\n\n")]
    [InlineData("rsa_legacy_pem", " ")]
    public void AnSshPrivateKey_IsStillCalledAnIdentity_WithoutRepeatingIt(string privateKeyFile, string before)
    {
        var privateKey = Fixture(privateKeyFile);

        var ed25519 = Assert.Throws<FormatException>(() => SshEd25519Recipient.Parse(before + privateKey));
        var rsa = Assert.Throws<FormatException>(() => SshRsaRecipient.Parse(before + privateKey));

        foreach (var ex in new[] { ed25519, rsa })
        {
            Assert.StartsWith("this is an identity", ex.Message, StringComparison.Ordinal);
            Assert.DoesNotContain(privateKey.Split('\n')[1], ex.Message, StringComparison.Ordinal);
        }
    }

    [Theory]
    [InlineData("")]
    [InlineData("\n")]
    public void AnAgeIdentity_IsStillCalledAnIdentity_WithoutRepeatingIt(string before)
    {
        using var identity = X25519Identity.Generate();
        var secret = identity.ToSecretString();

        var ex = Assert.Throws<FormatException>(() => SshEd25519Recipient.Parse(before + secret));

        Assert.StartsWith("this is an identity", ex.Message, StringComparison.Ordinal);
        Assert.DoesNotContain(secret[..20], ex.Message, StringComparison.Ordinal);
    }

    // A broken key whose comment looks like a secret key is refused without quoting any of it.
    [Fact]
    public void ABrokenKeyWithASecretLookingComment_IsRefusedWithoutQuotingIt()
    {
        var ex = Assert.Throws<FormatException>(() => SshEd25519Recipient.Parse("ssh-ed25519 AAAAbroken AGE-SECRET-KEY-1SECRET"));

        Assert.Equal("invalid authorized_keys text; it is not quoted, as it holds what looks like a secret key", ex.Message);
    }
}
