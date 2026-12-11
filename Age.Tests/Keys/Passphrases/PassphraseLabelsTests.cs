using AgeSharp;
using Xunit;

namespace Age.Tests.Keys.Passphrases;

/// <summary>
/// A passphrase declares the labels go-age's scrypt recipient declares since v1.4.0 (29ead69): a
/// random one, which keeps it from being mixed with anything, and <c>postquantum</c>, since a
/// passphrase is not weakened by a quantum computer.
/// </summary>
public class PassphraseLabelsTests
{
    [Fact]
    public void APassphrase_DeclaresARandomLabel_AndThePostQuantumOne()
    {
        using var passphrase = new Passphrase("correct horse", workFactor: 10);

        var first = passphrase.WrapWithLabels(new byte[16]).Labels.ToArray();
        var second = passphrase.WrapWithLabels(new byte[16]).Labels.ToArray();

        Assert.Equal(2, first.Length);
        Assert.Equal("postquantum", first[1]);
        Assert.Matches("^[0-9a-f]{32}$", first[0]);
        Assert.NotEqual(first[0], second[0]);
    }

    [Fact]
    public void ItsStanza_IsTheOneWrapWrites()
    {
        using var passphrase = new Passphrase("correct horse", workFactor: 10);

        var stanza = Assert.Single(passphrase.WrapWithLabels(new byte[16]).Stanzas);

        Assert.Equal("scrypt", stanza.Type);
        Assert.Equal(["10"], stanza.Args.Skip(1));
    }

    // The random label is what keeps a passphrase alone, as in go-age: another recipient that
    // declares postquantum too still has a different set.
    [Fact]
    public void APassphrase_IsStillNeverMixed_EvenWithAPostQuantumRecipient()
    {
        using var passphrase = new Passphrase("correct horse", workFactor: 10);
        using var pq = MlKem768X25519Identity.Generate();

        Assert.Throws<AgeException>(() => new Recipients(passphrase, pq.Recipient));
    }

    [Fact]
    public void AFileForAPassphrase_StillDecrypts()
    {
        using var passphrase = new Passphrase("correct horse", workFactor: 10);

        var file = new Recipients(passphrase).Encrypt("x"u8.ToArray());

        Assert.Equal("x"u8.ToArray(), new Identities(passphrase).Decrypt(file));
    }
}
