using AgeSharp;
using AgeSharp.Internal;
using Xunit;

namespace Age.Tests.Format.Headers;

/// <summary>
/// A header holds at most 1024 recipient stanzas: go-age reads no more, and neither does
/// AgeSharp unless told to. Since v1.4.0 go-age refuses to write more as well (internal/format,
/// commit 2fceb23), and so does AgeSharp, which used to write a file it then refused to read.
/// </summary>
public class StanzaLimitOnWriteTests
{
    private const int Most = AgeLimits.MaxRecipientStanzas;
    private static readonly byte[] Plaintext = "attack at dawn"u8.ToArray();

    // --- up to the limit: written, and read back with the default limits -------------------------

    [Fact]
    public void AsManyRecipientsAsAHeaderHolds_AreEncryptedTo_AndTheFileIsRead()
    {
        using var identity = X25519Identity.Generate();
        var recipients = new Recipients([identity.Recipient, .. Enumerable.Range(0, Most - 1).Select(_ => new Fake())]);

        var file = recipients.Encrypt(Plaintext);

        Assert.Equal(Plaintext, new Identities(identity).Decrypt(file));
    }

    [Fact]
    public void OneRecipientWithAsManyStanzasAsAHeaderHolds_IsEncryptedTo_AndTheFileIsRead()
    {
        using var identity = X25519Identity.Generate();
        var recipients = new Recipients(identity.Recipient, new Fake(stanzas: Most - 1));

        var file = recipients.Encrypt(Plaintext);

        Assert.Equal(Plaintext, new Identities(identity).Decrypt(file));
    }

    // --- beyond it: refused when encrypting, by every way of encrypting --------------------------

    public static TheoryData<string, Action<Recipients, MemoryStream, MemoryStream>> EveryWayToEncrypt => new()
    {
        { "Encrypt(bytes)", (to, _, _) => to.Encrypt(Plaintext) },
        { "Encrypt(streams)", (to, a, _) => to.Encrypt(new MemoryStream(Plaintext), a) },
        { "EncryptAsync", (to, a, _) => to.EncryptAsync(new MemoryStream(Plaintext), a).GetAwaiter().GetResult() },
        { "EncryptReader", (to, _, _) => to.EncryptReader(new MemoryStream(Plaintext)) },
        { "Encrypt(function)", (to, a, _) => to.Encrypt(writer => writer.Write(Plaintext), a) },
        { "EncryptAsync(function)", (to, a, _) => to.EncryptAsync((writer, _) => writer.WriteAsync(Plaintext).AsTask(), a).GetAwaiter().GetResult() },
        { "EncryptDetached", (to, a, b) => to.EncryptDetached(new MemoryStream(Plaintext), a, b) },
        { "EncryptDetachedAsync", (to, a, b) => to.EncryptDetachedAsync(new MemoryStream(Plaintext), a, b).GetAwaiter().GetResult() },
    };

    // The set itself may be built, as go-age parses a recipients file of any length: it is
    // encrypting to it that is refused, at the call, and before anything is written.
    [Theory]
    [MemberData(nameof(EveryWayToEncrypt))]
    public void OneRecipientTooMany_IsRefused_BeforeAnythingIsWritten(string which, Action<Recipients, MemoryStream, MemoryStream> encrypt)
    {
        Assert.True(which.Length > 0);
        var recipients = new Recipients([.. Enumerable.Range(0, Most + 1).Select(_ => new Fake())]);
        var first = new MemoryStream();
        var second = new MemoryStream();

        var ex = Assert.Throws<AgeException>(() => encrypt(recipients, first, second));

        Assert.Equal("too many recipients: 1025, and a header holds at most 1024 recipient stanzas", ex.Message);
        Assert.Equal(0, first.Length);
        Assert.Equal(0, second.Length);
    }

    // Each recipient writes at least one stanza, so their number alone settles it. None is
    // asked to wrap: a plugin is not started, and no hardware key asks to be touched.
    [Fact]
    public void WithTooManyRecipients_NoneIsAskedToWrap()
    {
        var wraps = 0;
        var recipients = new Recipients([.. Enumerable.Range(0, Most + 1).Select(_ => new Fake(onWrap: () => wraps++))]);

        Assert.Throws<AgeException>(() => recipients.Encrypt(Plaintext));

        Assert.Equal(0, wraps);
    }

    // A recipient may write several stanzas, as a plugin may, so few recipients can be too many
    // stanzas. That is known only once they have wrapped.
    [Theory]
    [InlineData(1, 1025)]
    [InlineData(2, 513)]
    [InlineData(1024, 2)]
    public void FewRecipientsWithTooManyStanzas_AreRefused(int recipientCount, int stanzasOfTheLast)
    {
        var members = Enumerable.Range(0, recipientCount - 1).Select(_ => new Fake(stanzas: recipientCount == 2 ? 512 : 1))
            .Append(new Fake(stanzas: stanzasOfTheLast));
        var recipients = new Recipients([.. members]);
        var output = new MemoryStream();

        var ex = Assert.Throws<AgeException>(() => recipients.Encrypt(new MemoryStream(Plaintext), output));

        Assert.Equal("too many recipient stanzas: a header holds at most 1024", ex.Message);
        Assert.Equal(0, output.Length);
    }

    /// <summary>A recipient that writes so many stanzas of a type no identity here knows.</summary>
    private sealed class Fake(int stanzas = 1, Action? onWrap = null) : IRecipient
    {
        public IReadOnlyList<Stanza> Wrap(ReadOnlySpan<byte> fileKey)
        {
            onWrap?.Invoke();
            return [.. Enumerable.Range(0, stanzas).Select(_ => new Stanza("fake", ["arg"], [1, 2, 3]))];
        }
    }
}
