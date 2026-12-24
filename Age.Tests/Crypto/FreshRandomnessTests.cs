using AgeSharp;
using Xunit;

namespace Age.Tests.Crypto;

/// <summary>
/// What has to be random is drawn anew each time: a file's key and payload nonce, what a
/// recipient puts into its stanza (a salt, an ephemeral key), and a generated identity. A value
/// repeated, or never filled in, breaks the encryption while every file still opens, so no other
/// test would notice.
/// </summary>
public class FreshRandomnessTests
{
    [Fact]
    public void TwoFiles_ShareNeitherFileKeyNorPayloadNonce()
    {
        using var alice = X25519Identity.Generate();
        var to = new Recipients(alice.Recipient);

        var (fileKey, nonce) = SecretsOf(to.Encrypt("the same text"u8), alice);
        var (otherFileKey, otherNonce) = SecretsOf(to.Encrypt("the same text"u8), alice);

        Assert.NotEqual(fileKey, otherFileKey);
        Assert.NotEqual(nonce, otherNonce);
    }

    // The file key is encrypted under a key derived from what the recipient draws, and always with
    // the same nonce: the same body twice means the same draw twice.
    [Theory]
    [InlineData("a passphrase")]
    [InlineData("X25519")]
    [InlineData("ML-KEM-768-X25519")]
    [InlineData("SSH Ed25519")]
    [InlineData("SSH RSA")]
    public void TheSameFileKey_IsWrappedDifferentlyEachTime(string kind)
    {
        IRecipient recipient = kind switch
        {
            "a passphrase" => new Passphrase("correct horse", workFactor: 10),
            "X25519" => X25519Identity.Generate().Recipient,
            "ML-KEM-768-X25519" => MlKem768X25519Identity.Generate().Recipient,
            "SSH Ed25519" => Recipients.ParseOne("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGJQGjgPbMDwrhAEaWNKLdSIHAxiKJDtMCmLj7Zeg844"),
            _ => Recipients.ParseOne(SshKeys.RsaAuthorizedKey(SshKeys.NewRsaKey())),
        };

        var fileKey = new byte[FileKey.Size];

        Assert.NotEqual(
            Assert.Single(recipient.Wrap(fileKey)).Body.ToArray(),
            Assert.Single(recipient.Wrap(fileKey)).Body.ToArray());
    }

    [Fact]
    public void TwoGeneratedIdentities_AreDifferent()
    {
        Assert.NotEqual(X25519Identity.Generate().ToSecretString(), X25519Identity.Generate().ToSecretString());
        Assert.NotEqual(MlKem768X25519Identity.Generate().ToSecretString(), MlKem768X25519Identity.Generate().ToSecretString());
    }

    private static (byte[] FileKey, byte[] Nonce) SecretsOf(byte[] file, X25519Identity identity)
    {
        var header = AgeHeader.Read(new MemoryStream(file));
        var fileKey = new byte[FileKey.Size];
        Assert.True(identity.TryUnwrap(header.Stanzas, fileKey));

        var nonce = (int)header.PayloadOffset!.Value;
        return (fileKey, file[nonce..(nonce + 16)]);
    }
}
