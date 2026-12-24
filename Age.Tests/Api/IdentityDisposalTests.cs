using System.Reflection;
using AgeSharp;
using Xunit;

namespace Age.Tests.Api;

/// <summary>
/// Regression tests for S5: a disposed identity must not keep deriving public
/// material. Before the fix, <c>Recipient</c> and <c>ToSecretString</c> operated
/// on the zeroed key and silently returned the all-zero-seed keypair — a
/// well-formed, world-derivable recipient — while <c>Unwrap</c> on the same
/// instance correctly threw.
/// </summary>
public class IdentityDisposalTests
{
    // The recipient/secret every disposed identity collapsed to before the fix.
    private const string AllZeroX25519Recipient =
        "age19ljhmg68e43yx9fgm2k9lwefquc0la5y4lzvlshdjzv47kxt8d6qr9vf4p";

    // The public key is derived when it is first needed, and kept.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void X25519Identity_Recipient_AfterDispose_Throws(bool alreadyDerived)
    {
        var identity = X25519Identity.Generate();
        if (alreadyDerived)
            Assert.NotNull(identity.Recipient);

        identity.Dispose();

        Assert.Throws<ObjectDisposedException>(() => identity.Recipient);
    }

    [Fact]
    public void X25519Identity_ToSecretString_AfterDispose_Throws()
    {
        var identity = X25519Identity.Generate();
        identity.Dispose();

        Assert.Throws<ObjectDisposedException>(() => identity.ToSecretString());
    }

    [Fact]
    public void X25519Identity_ToString_AfterDispose_IsRedacted_AndDoesNotThrow()
    {
        var identity = X25519Identity.Generate();
        identity.Dispose();

        var text = identity.ToString();

        Assert.Equal("X25519Identity(disposed)", text);
        Assert.DoesNotContain(AllZeroX25519Recipient, text, StringComparison.Ordinal);
    }

    [Fact]
    public void X25519Identity_TwoDisposedIdentities_DoNotCollapseToOneKeypair()
    {
        var a = X25519Identity.Generate();
        var b = X25519Identity.Generate();
        a.Dispose();
        b.Dispose();

        // Before the fix both returned the same all-zero-seed recipient.
        Assert.Throws<ObjectDisposedException>(() => a.Recipient);
        Assert.Throws<ObjectDisposedException>(() => b.Recipient);
    }

    [Fact]
    public void MlKemIdentity_Recipient_AfterDispose_Throws()
    {
        var identity = MlKem768X25519Identity.Generate();
        identity.Dispose();

        Assert.Throws<ObjectDisposedException>(() => identity.Recipient);
    }

    [Fact]
    public void MlKemIdentity_ToSecretString_AfterDispose_Throws()
    {
        var identity = MlKem768X25519Identity.Generate();
        identity.Dispose();

        Assert.Throws<ObjectDisposedException>(() => identity.ToSecretString());
    }

    [Fact]
    public void MlKemIdentity_ToString_AfterDispose_IsRedacted_AndDoesNotThrow()
    {
        var identity = MlKem768X25519Identity.Generate();
        identity.Dispose();

        Assert.Equal("MlKem768X25519Identity(disposed)", identity.ToString());
    }

    // What Dispose promises of each. The array is private, so the test reaches in for it.
    [Theory]
    [InlineData("an X25519 identity", "_rawPrivateKey")]
    [InlineData("a post-quantum identity", "_seed")]
    [InlineData("a passphrase", "_passphrase")]
    public void Disposing_ClearsTheSecret(string kind, string field)
    {
        IDisposable key = kind switch
        {
            "an X25519 identity" => X25519Identity.Generate(),
            "a post-quantum identity" => MlKem768X25519Identity.Generate(),
            _ => new Passphrase("correct horse"),
        };
        var secret = (byte[])key.GetType().GetField(field, BindingFlags.NonPublic | BindingFlags.Instance)!.GetValue(key)!;
        Assert.Contains(secret, b => b != 0);

        key.Dispose();

        Assert.All(secret, b => Assert.Equal(0, b));
    }

    // Without its check, a disposed identity would try the cleared key and answer that the file
    // is for someone else.
    [Theory]
    [InlineData("X25519")]
    [InlineData("ML-KEM-768-X25519")]
    [InlineData("ed25519_plain")]
    [InlineData("rsa_plain")]
    public void TryUnwrap_AfterDispose_Throws(string kind)
    {
        IIdentityWithRecipient identity = kind switch
        {
            "X25519" => X25519Identity.Generate(),
            "ML-KEM-768-X25519" => MlKem768X25519Identity.Generate(),
            _ => Assert.IsAssignableFrom<IIdentityWithRecipient>(SshIdentity.Parse(File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "TestData", "EncryptedSsh", kind)))),
        };
        var stanzas = identity.Recipient.Wrap(new byte[FileKey.Size]);
        Assert.True(identity.TryUnwrap(stanzas, new byte[FileKey.Size]));

        ((IDisposable)identity).Dispose();

        Assert.Throws<ObjectDisposedException>(() => identity.TryUnwrap(stanzas, new byte[FileKey.Size]));
    }

    // As IIdentityWithRecipient says, and as the X25519 and ML-KEM identities do: a disposed SSH
    // identity gives no recipient, through its type or through the interface.
    [Theory]
    [InlineData("ed25519_plain")]
    [InlineData("rsa_plain")]
    [InlineData("ed25519_aes256ctr")]
    public void SshIdentity_Recipient_AfterDispose_Throws(string key)
    {
        var identity = SshIdentity.Parse(File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "TestData", "EncryptedSsh", key)), () => "hunter2".ToCharArray());
        var withRecipient = Assert.IsAssignableFrom<IIdentityWithRecipient>(identity);
        Assert.NotNull(withRecipient.Recipient);

        identity.Dispose();

        Assert.Throws<ObjectDisposedException>(() => withRecipient.Recipient);
        Assert.Throws<ObjectDisposedException>(() => identity switch
        {
            SshEd25519Identity ed25519 => (object)ed25519.Recipient,
            SshRsaIdentity rsa => rsa.Recipient,
            EncryptedSshIdentity encrypted => encrypted.Recipient,
            _ => throw new InvalidOperationException(identity.GetType().Name),
        });
    }

    [Fact]
    public void LiveIdentities_StillExposeRecipientAndSecret()
    {
        // Guard against over-eager guarding: the undisposed path is unchanged.
        using var x = X25519Identity.Generate();
        using var pq = MlKem768X25519Identity.Generate();

        Assert.StartsWith("age1", x.Recipient.ToString(), StringComparison.Ordinal);
        Assert.StartsWith("AGE-SECRET-KEY-1", x.ToSecretString(), StringComparison.Ordinal);
        Assert.StartsWith("X25519Identity(age1", x.ToString(), StringComparison.Ordinal);

        Assert.StartsWith("age1pq1", pq.Recipient.ToString(), StringComparison.Ordinal);
        Assert.StartsWith("AGE-SECRET-KEY-PQ-1", pq.ToSecretString(), StringComparison.Ordinal);
        Assert.StartsWith("MlKem768X25519Identity(age1pq1", pq.ToString(), StringComparison.Ordinal);
    }
}
