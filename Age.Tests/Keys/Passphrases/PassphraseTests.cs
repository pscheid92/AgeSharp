using AgeSharp;
using Xunit;

namespace Age.Tests.Keys.Passphrases;

/// <summary>
/// A passphrase encrypts and decrypts as one object, keeps only a copy it can clear, and refuses
/// to decrypt with more work than its <see cref="Passphrase.MaxWorkFactor"/> allows.
/// </summary>
public class PassphraseTests
{
    private static readonly byte[] Plaintext = "under a passphrase"u8.ToArray();

    [Fact]
    public void ThePassphraseFromCharacters_IsCopied_SoTheCallerCanClearThem()
    {
        var characters = "correct horse".ToCharArray();
        using var passphrase = new Passphrase(characters.AsSpan(), 10);
        Array.Clear(characters);

        var file = new Recipients(passphrase).Encrypt(Plaintext);

        using var same = new Passphrase("correct horse");
        Assert.Equal(Plaintext, new Identities(same).Decrypt(file));
    }

    [Fact]
    public void EveryConstructor_Encrypts()
    {
        using var a = new Passphrase("pw");
        using var b = new Passphrase("pw", 10);
        using var c = new Passphrase("pw".AsSpan());
        using var d = new Passphrase("pw".AsSpan(), 10);

        foreach (var passphrase in new[] { b, d })
            Assert.Equal(Plaintext, new Identities(a).Decrypt(new Recipients(passphrase).Encrypt(Plaintext)));

        Assert.Equal(Plaintext, new Identities(b).Decrypt(new Recipients(c).Encrypt(Plaintext)));
    }

    [Theory]
    [InlineData("correct horse")]
    [InlineData("pässwörd 🔑")]
    public void ThePassphraseFromUtf8_IsTheSameAsFromCharacters(string text)
    {
        using var characters = new Passphrase(text, 10);
        using var bytes = Passphrase.FromUtf8(System.Text.Encoding.UTF8.GetBytes(text), 10);

        Assert.Equal(Plaintext, new Identities(characters).Decrypt(new Recipients(bytes).Encrypt(Plaintext)));
        Assert.Equal(Plaintext, new Identities(bytes).Decrypt(new Recipients(characters).Encrypt(Plaintext)));
    }

    [Fact]
    public void ThePassphraseFromUtf8_IsCopied_SoTheCallerCanClearIt()
    {
        var utf8 = "correct horse"u8.ToArray();
        using var passphrase = Passphrase.FromUtf8(utf8);
        Array.Clear(utf8);

        using var same = new Passphrase("correct horse", 10);
        Assert.Equal(Plaintext, new Identities(passphrase).Decrypt(new Recipients(same).Encrypt(Plaintext)));
    }

    // The copy is the object's own: disposing it leaves the caller's bytes alone.
    [Fact]
    public void DisposingThePassphraseFromUtf8_LeavesTheCallersBytes()
    {
        var utf8 = "correct horse"u8.ToArray();
        Passphrase.FromUtf8(utf8).Dispose();

        Assert.Equal("correct horse"u8.ToArray(), utf8);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(23)]
    public void AWorkFactorOtherReadersRefuse_IsRefused(int workFactor)
    {
        var ex = Assert.Throws<ArgumentOutOfRangeException>(() => new Passphrase("pw", workFactor));
        Assert.Contains("must be between 1 and 22", ex.Message, StringComparison.Ordinal);
        Assert.Throws<ArgumentOutOfRangeException>(() => new Passphrase("pw".AsSpan(), workFactor));
        Assert.Throws<ArgumentOutOfRangeException>(() => Passphrase.FromUtf8("pw"u8, workFactor));
    }

    [Fact]
    public void ANullPassphrase_IsRefused()
    {
        Assert.Throws<ArgumentNullException>("passphrase", () => new Passphrase((string)null!));
        Assert.Throws<ArgumentNullException>("passphrase", () => new Passphrase((string)null!, 10));
    }

    [Fact]
    public void AFileAskingForMoreThanTheMaximum_IsRefused()
    {
        using var encrypting = new Passphrase("pw", 12);
        var file = new Recipients(encrypting).Encrypt(Plaintext);

        using var bounded = new Passphrase("pw") { MaxWorkFactor = 11 };
        var ex = Assert.Throws<AgeFormatException>(() => new Identities(bounded).Decrypt(file));
        Assert.Contains("work factor 12 exceeds maximum 11", ex.Message, StringComparison.Ordinal);

        using var enough = new Passphrase("pw") { MaxWorkFactor = 12 };
        Assert.Equal(Plaintext, new Identities(enough).Decrypt(file));
    }

    [Fact]
    public void TheMaximum_DefaultsToGoAges()
    {
        using var passphrase = new Passphrase("pw");

        Assert.Equal(22, passphrase.MaxWorkFactor);

        using var fromUtf8 = Passphrase.FromUtf8("pw"u8);
        using var raised = Passphrase.FromUtf8("pw"u8, maxWorkFactor: 24);
        Assert.Equal(22, fromUtf8.MaxWorkFactor);
        Assert.Equal(24, raised.MaxWorkFactor);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(31)]
    public void AMaximumOutOfRange_IsRefused(int maximum)
    {
        var ex = Assert.Throws<ArgumentOutOfRangeException>(() => new Passphrase("pw") { MaxWorkFactor = maximum });
        Assert.Contains("must be between 1 and 30", ex.Message, StringComparison.Ordinal);
        Assert.Throws<ArgumentOutOfRangeException>(() => Passphrase.FromUtf8("pw"u8, maxWorkFactor: maximum));
    }

    [Theory]
    [InlineData(1)]
    [InlineData(30)]
    public void AMaximumInRange_IsTaken(int maximum)
    {
        using var passphrase = new Passphrase("pw") { MaxWorkFactor = maximum };

        Assert.Equal(maximum, passphrase.MaxWorkFactor);
    }

    // The memory for more is beyond what the scrypt implementation can address, so it is refused as
    // a limit of the file's, before any work.
    [Theory]
    [InlineData(28)]
    [InlineData(30)]
    public void AWorkFactorBeyondTheImplementation_IsRefused_WhateverTheMaximum(int workFactor)
    {
        using var passphrase = new Passphrase("pw") { MaxWorkFactor = 30 };
        var stanza = new Stanza("scrypt", ["AAAAAAAAAAAAAAAAAAAAAA", $"{workFactor}"], new byte[32]);

        var ex = Assert.Throws<AgeFormatException>(() => passphrase.TryUnwrap([stanza], new byte[16]));

        Assert.Equal($"scrypt work factor {workFactor} exceeds maximum 27", ex.Message);
    }

    // The spec asks this of the identity, not only of whoever decrypts with it: a plugin built on a
    // passphrase is given the stanzas and nothing else.
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void AStanzaBesideAnother_IsRefusedByThePassphraseItself(bool first)
    {
        using var alice = X25519Identity.Generate();
        using var passphrase = new Passphrase("pw", 1);
        var (ours, other) = (Assert.Single(passphrase.Wrap(new byte[16])), Assert.Single(alice.Recipient.Wrap(new byte[16])));

        var ex = Assert.Throws<AgeFormatException>(() => passphrase.TryUnwrap(first ? [ours, other] : [other, ours], new byte[16]));

        Assert.Equal("scrypt stanza must be the only stanza in the header", ex.Message);
        Assert.Throws<AgeFormatException>(() => passphrase.TryUnwrap([ours, ours], new byte[16]));
        Assert.False(passphrase.TryUnwrap([other, other], new byte[16]));
        Assert.True(passphrase.TryUnwrap([ours], new byte[16]));
    }

    [Fact]
    public void ADisposedPassphrase_IsUsedNoMore()
    {
        var passphrase = new Passphrase("pw", 10);
        var file = new Recipients(passphrase).Encrypt(Plaintext);
        var stanza = AgeHeader.Read(new MemoryStream(file)).Stanzas[0];

        passphrase.Dispose();
        passphrase.Dispose();

        Assert.Throws<ObjectDisposedException>(() => passphrase.Wrap(new byte[16]));
        Assert.Throws<ObjectDisposedException>(() => passphrase.TryUnwrap([stanza], new byte[16]));
    }

    // A stanza of another type is not the passphrase's, disposed or not.
    [Fact]
    public void AStanzaOfAnotherType_IsNotMatched_EvenWhenDisposed()
    {
        var passphrase = new Passphrase("pw");
        passphrase.Dispose();

        Assert.False(passphrase.TryUnwrap([new Stanza("X25519", ["arg"], new byte[32])], new byte[16]));
    }

    // The work factor is decimal digits with no leading zero, as the spec's ABNF has it.
    [Theory]
    [InlineData("1a")]
    [InlineData("01")]
    [InlineData("x")]
    [InlineData("1-")]
    public void AMalformedWorkFactor_IsAHeaderError(string workFactor)
    {
        using var passphrase = new Passphrase("pw");
        var stanza = new Stanza("scrypt", ["AAAAAAAAAAAAAAAAAAAAAA", workFactor], new byte[32]);

        var ex = Assert.Throws<AgeFormatException>(() => passphrase.TryUnwrap([stanza], new byte[16]));
        Assert.Contains("invalid scrypt work factor", ex.Message, StringComparison.Ordinal);
    }

    // As in go-age, a passphrase is tried before identities that might ask the user for
    // something, so one that would prompt is not asked when the passphrase opens the file.
    [Fact]
    public void APassphrase_IsTriedBeforeAnIdentityThatMightPrompt()
    {
        using var passphrase = new Passphrase("pw", 10);
        var file = new Recipients(passphrase).Encrypt(Plaintext);
        var prompting = new PromptingIdentity();

        Assert.Equal(Plaintext, new Identities(prompting, passphrase).Decrypt(file));
        Assert.Equal(0, prompting.Asked);
    }

    [Fact]
    public void AWrongPassphrase_DoesNotMatch()
    {
        using var right = new Passphrase("right", 10);
        using var wrong = new Passphrase("wrong");
        var stanza = AgeHeader.Read(new MemoryStream(new Recipients(right).Encrypt(Plaintext))).Stanzas[0];

        Assert.False(wrong.TryUnwrap([stanza], new byte[16]));
    }

    private sealed class PromptingIdentity : IIdentity
    {
        public int Asked { get; private set; }

        public bool TryUnwrap(IReadOnlyList<Stanza> stanzas, Span<byte> fileKey)
        {
            Asked++;
            return false;
        }
    }
}
