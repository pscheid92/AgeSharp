using AgeSharp;
using Xunit;

namespace Age.Tests.Errors;

/// <summary>
/// A wrong passphrase is told apart from a damaged file, so an app can ask again instead of
/// reporting damage. A file's own passphrase stays a no-match, as in go-age, and says so with
/// <see cref="NoIdentityMatchException.IsIncorrectPassphrase"/>; a protected key's wrong
/// passphrase is an <see cref="AgeIncorrectPassphraseException"/>.
/// </summary>
public class IncorrectPassphraseTests
{
    private static readonly byte[] Plaintext = "x"u8.ToArray();

    private static string SshKey(string name) =>
        File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "TestData", "EncryptedSsh", name));

    private static byte[] PassphraseFile(string passphrase)
    {
        using var right = new Passphrase(passphrase);
        return new Recipients(right).Encrypt(Plaintext);
    }

    [Fact]
    public void AFilesWrongPassphrase_IsANoMatch_ThatSaysThePassphraseIsWrong()
    {
        using var wrong = new Passphrase("wrong");

        var ex = Assert.Throws<NoIdentityMatchException>(() => new Identities(wrong).Decrypt(PassphraseFile("right")));

        Assert.True(ex.IsIncorrectPassphrase);
    }

    [Fact]
    public void AFilesWrongPassphrase_SaysSo_WhenReadAsAStream()
    {
        using var wrong = new Passphrase("wrong");

        var ex = Assert.Throws<NoIdentityMatchException>(() => new Identities(wrong).DecryptReader(new MemoryStream(PassphraseFile("right"))));

        Assert.True(ex.IsIncorrectPassphrase);
    }

    [Fact]
    public void AFilesWrongPassphrase_SaysSo_AmongOtherIdentities()
    {
        using var key = X25519Identity.Generate();
        using var wrong = new Passphrase("wrong");

        var ex = Assert.Throws<NoIdentityMatchException>(() => new Identities(key, wrong).Decrypt(PassphraseFile("right")));

        Assert.True(ex.IsIncorrectPassphrase);
    }

    [Fact]
    public void AKeyThatDoesNotMatch_IsNoWrongPassphrase()
    {
        using var key = X25519Identity.Generate();
        using var other = X25519Identity.Generate();

        var ex = Assert.Throws<NoIdentityMatchException>(() => new Identities(other).Decrypt(new Recipients(key.Recipient).Encrypt(Plaintext)));

        Assert.False(ex.IsIncorrectPassphrase);
    }

    [Fact]
    public void APassphraseForAFileEncryptedToAKey_IsNoWrongPassphrase()
    {
        using var key = X25519Identity.Generate();
        using var passphrase = new Passphrase("pw");

        var ex = Assert.Throws<NoIdentityMatchException>(() => new Identities(passphrase).Decrypt(new Recipients(key.Recipient).Encrypt(Plaintext)));

        Assert.False(ex.IsIncorrectPassphrase);
    }

    [Fact]
    public void AnSshKeysWrongPassphrase_IsAnIncorrectPassphrase_StillAnAuthenticationFailure()
    {
        using var identity = EncryptedSshIdentity.Parse(SshKey("ed25519_aes256ctr"), () => "hunter3".ToCharArray());
        var file = new Recipients(identity.Recipient).Encrypt(Plaintext);

        var ex = Assert.Throws<AgeIncorrectPassphraseException>(() => new Identities(identity).Decrypt(file));

        Assert.IsAssignableFrom<AgeAuthenticationException>(ex);
        Assert.Equal("failed to decrypt the SSH key: incorrect passphrase", ex.Message);
    }

    [Fact]
    public void AnIdentityFilesWrongPassphrase_IsAnIncorrectPassphrase()
    {
        using var key = X25519Identity.Generate();
        using var identityFile = new EncryptedIdentityFile(PassphraseFileOf(key.ToSecretString(), "pw"), () => "wrong".ToCharArray());
        var file = new Recipients(key.Recipient).Encrypt(Plaintext);

        var ex = Assert.Throws<AgeIncorrectPassphraseException>(() => new Identities(identityFile).Decrypt(file));

        Assert.Equal("the identity file's passphrase is wrong", ex.Message);
        Assert.True(Assert.IsType<NoIdentityMatchException>(ex.InnerException).IsIncorrectPassphrase);
    }

    [Fact]
    public void ACancelledPrompt_IsNoWrongPassphrase()
    {
        using var identity = EncryptedSshIdentity.Parse(SshKey("ed25519_aes256ctr"), () => null);
        var file = new Recipients(identity.Recipient).Encrypt(Plaintext);

        var ex = Assert.Throws<AgeException>(() => new Identities(identity).Decrypt(file));

        Assert.IsNotAssignableFrom<AgeAuthenticationException>(ex);
    }

    // The type is public for identities of one's own: a custom key's wrong passphrase reaches
    // the caller as it was thrown.
    [Fact]
    public void ACustomIdentitysWrongPassphrase_ReachesTheCallerAsThrown()
    {
        using var key = X25519Identity.Generate();
        var file = new Recipients(key.Recipient).Encrypt(Plaintext);

        var ex = Assert.Throws<AgeIncorrectPassphraseException>(() => new Identities(new LockedIdentity()).Decrypt(file));

        Assert.Equal("my key's passphrase is wrong", ex.Message);
    }

    private sealed class LockedIdentity : IIdentity
    {
        public bool TryUnwrap(IReadOnlyList<Stanza> stanzas, Span<byte> fileKey) =>
            throw new AgeIncorrectPassphraseException("my key's passphrase is wrong");
    }

    private static byte[] PassphraseFileOf(string text, string passphrase)
    {
        using var protect = new Passphrase(passphrase);
        return new Recipients(protect).Encrypt(System.Text.Encoding.UTF8.GetBytes(text));
    }
}
