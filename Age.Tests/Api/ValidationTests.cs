using AgeSharp;
using AgeSharp.Format.Headers;
using AgeSharp.Plugins.Protocol;
using Xunit;

namespace Age.Tests.Api;

/// <summary>
/// Argument and invariant validation on the public entry points: the encrypt-side
/// scrypt-must-be-alone rule, empty identity lists, and <see cref="Stanza"/>
/// constructor input validation.
/// </summary>
public class ValidationTests
{
    private const int LowWorkFactor = 10;

    private static MemoryStream Plaintext() => new("hello"u8.ToArray());

    private static MemoryStream EncryptTo(IRecipient recipient)
    {
        var encrypted = new MemoryStream();
        new Recipients(recipient).Encrypt(Plaintext(), encrypted);
        encrypted.Position = 0;
        return encrypted;
    }

    // --- scrypt recipients must stand alone (mirror of the decrypt-side rule) ---

    [Fact]
    public void Encrypt_ScryptMixedWithX25519_Throws()
    {
        using var identity = X25519Identity.Generate();
        var scrypt = new Passphrase("pw", LowWorkFactor);

        var ex = Assert.Throws<AgeException>(() =>
            new Recipients(scrypt, identity.Recipient).Encrypt(Plaintext(), new MemoryStream()));

        Assert.Contains("only recipient", ex.Message);
    }

    [Fact]
    public void Encrypt_TwoPassphrases_Throws()
    {
        var first = new Passphrase("pw1", LowWorkFactor);
        var second = new Passphrase("pw2", LowWorkFactor);

        Assert.Throws<AgeException>(() =>
            new Recipients(first, second).Encrypt(Plaintext(), new MemoryStream()));
    }

    [Fact]
    public void EncryptDetached_ScryptMixedWithX25519_Throws()
    {
        using var identity = X25519Identity.Generate();
        var scrypt = new Passphrase("pw", LowWorkFactor);

        Assert.Throws<AgeException>(() =>
            new Recipients(scrypt, identity.Recipient).EncryptDetached(Plaintext(), new MemoryStream(), new MemoryStream()));
    }

    [Fact]
    public void EncryptReader_ScryptMixedWithX25519_Throws()
    {
        using var identity = X25519Identity.Generate();
        var scrypt = new Passphrase("pw", LowWorkFactor);

        Assert.Throws<AgeException>(() =>
            new Recipients(scrypt, identity.Recipient).EncryptReader(Plaintext()));
    }

    [Fact]
    public void Encrypt_ScryptAlone_StillRoundTrips()
    {
        var scrypt = new Passphrase("pw", LowWorkFactor);
        using var encrypted = EncryptTo(scrypt);

        using var decrypted = new MemoryStream();
        new Identities(scrypt).Decrypt(encrypted, decrypted);

        Assert.Equal("hello"u8.ToArray(), decrypted.ToArray());
    }

    // --- empty identity lists are a caller bug, not "no match" ---

    [Fact]
    public void Decrypt_NoIdentities_ThrowsArgumentException()
    {
        using var identity = X25519Identity.Generate();
        using var encrypted = EncryptTo(identity.Recipient);

        var ex = Assert.Throws<ArgumentException>(() =>
            new Identities().Decrypt(encrypted, new MemoryStream()));

        Assert.Equal("identities", ex.ParamName);
    }

    [Fact]
    public void DecryptReader_NoIdentities_ThrowsArgumentException()
    {
        using var identity = X25519Identity.Generate();
        using var encrypted = EncryptTo(identity.Recipient);

        Assert.Throws<ArgumentException>(() => new Identities().DecryptReader(encrypted));
    }

    [Fact]
    public void DecryptDetached_NoIdentities_ThrowsArgumentException()
    {
        Assert.Throws<ArgumentException>(() =>
            new Identities().DecryptDetached(new MemoryStream(), new MemoryStream(), new MemoryStream()));
    }

    [Fact]
    public void RandomAccess_NoIdentities_ThrowsArgumentException()
    {
        using var identity = X25519Identity.Generate();
        using var encrypted = EncryptTo(identity.Recipient);

        Assert.Throws<ArgumentException>(() => new Identities().DecryptReader(encrypted));
    }

    // --- Stanza constructor rejects input that would corrupt header framing ---

    [Fact]
    public void Stanza_Ctor_ValidInput_IsPreserved()
    {
        var stanza = new Stanza("X25519", ["argA", "argB"], [1, 2, 3]);

        Assert.Equal("X25519", stanza.Type);
        Assert.Equal(["argA", "argB"], stanza.Args);
        Assert.Equal(new byte[] { 1, 2, 3 }, stanza.Body.ToArray());
    }

    [Theory]
    [InlineData("")]            // empty type is unrepresentable
    [InlineData("my type")]     // space changes argument framing
    [InlineData("my\ntype")]    // newline injects header lines
    [InlineData("tüpe")]   // outside printable ASCII
    public void Stanza_Ctor_InvalidType_ThrowsArgumentException(string type)
    {
        Assert.Throws<ArgumentException>(() => new Stanza(type, [], []));
    }

    [Theory]
    [InlineData("")]
    [InlineData("a b")]
    [InlineData("a\nb")]
    [InlineData("\t")]
    public void Stanza_Ctor_InvalidArg_ThrowsArgumentException(string arg)
    {
        Assert.Throws<ArgumentException>(() => new Stanza("type", [arg], []));
    }

    // age.md:130 gives `argument = 1*VCHAR`, so the legal range is exactly 0x21-0x7E. One
    // predicate now serves the constructor, the parser and PluginConnection, so these pin its
    // edges: a drift of one in either direction changes which files the library accepts.
    [Theory]
    [InlineData(' ', false)] // space — the argument separator
    [InlineData('!', true)]  // '!' — first legal
    [InlineData('~', true)]  // '~' — last legal
    [InlineData('', false)] // DEL — passes the byte validator, must fail here
    public void StanzaString_AcceptsExactlyTheVCharRange(char c, bool legal)
    {
        var type = $"a{c}b";

        if (legal)
            Assert.Equal(type, new Stanza(type, [], []).Type);
        else
            Assert.Throws<ArgumentException>(() => new Stanza(type, [], []));
    }

    // The same rule on the parse path, where the failure is malformed wire data rather than a
    // caller mistake. Space is excluded: on the wire it is the separator, so "-> a b" is a
    // legal stanza with an argument, not an invalid type.
    [Fact]
    public void Stanza_Parse_RejectsDelInATypeTag()
    {
        using var ms = new MemoryStream("-> ab\n\n"u8.ToArray());

        Assert.Throws<AgeFormatException>(() => Stanza.Parse(new HeaderReader(ms)));
    }

    [Fact]
    public void Stanza_Ctor_NullInputs_ThrowArgumentNullException()
    {
        Assert.Throws<ArgumentNullException>(() => new Stanza(null!, [], []));
        Assert.Throws<ArgumentNullException>(() => new Stanza("type", null!, []));
        Assert.Throws<ArgumentNullException>(() => new Stanza("type", [], null!));
    }
}
