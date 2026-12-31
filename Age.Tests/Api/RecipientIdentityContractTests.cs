using AgeSharp;
using Xunit;

namespace Age.Tests.Api;

/// <summary>
/// The two extension points, as a custom recipient or identity sees them: a recipient wraps a
/// file key into one or more stanzas, with the security labels that wrapping carries; an identity
/// writes a file key into a buffer the caller owns. Each test uses only these contracts and the
/// encrypt and decrypt entry points.
/// </summary>
public class RecipientIdentityContractTests
{
    private const int FileKeySize = 16;
    private static readonly byte[] Plaintext = "wrapped by a custom recipient"u8.ToArray();

    // --- Recipients ---------------------------------------------------------------------------

    // A recipient may stand for several keys: every stanza it produces lands in the header, and
    // each one opens the file.
    [Fact]
    public void ARecipientsStanzas_AllLandInTheHeader()
    {
        using var first = X25519Identity.Generate();
        using var second = X25519Identity.Generate();
        var group = new GroupRecipient(first.Recipient, second.Recipient);

        var ciphertext = Encrypt(group);

        Assert.Equal(2, AgeHeader.Read(new MemoryStream(ciphertext)).Stanzas.Count);
        Assert.Equal(Plaintext, Decrypt(ciphertext, first));
        Assert.Equal(Plaintext, Decrypt(ciphertext, second));
    }

    // A header without this recipient's stanza would encrypt the file to nobody it named.
    [Fact]
    public void ARecipientThatProducesNoStanzas_IsRefused()
    {
        var ex = Assert.Throws<AgeException>(() => Encrypt(new GroupRecipient()));

        Assert.Contains("no stanzas", ex.Message);
    }

    // Null is the same mistake as an empty list: a custom Wrap returning null, or a
    // LabelledStanzas left at its default.
    [Fact]
    public void ARecipientThatProducesNull_IsRefused()
    {
        Assert.Contains("no stanzas", Assert.Throws<AgeException>(() => Encrypt(new NullRecipient())).Message);
        Assert.Contains("no stanzas", Assert.Throws<AgeException>(() => Encrypt(new DefaultLabelledRecipient())).Message);
    }

    [Fact]
    public void RecipientsWithTheSameLabels_Mix_InAnyOrder()
    {
        using var identity = X25519Identity.Generate();
        var a = new LabelledRecipient(identity.Recipient, "postquantum", "hardware");
        var b = new LabelledRecipient(identity.Recipient, "hardware", "postquantum");

        Assert.Equal(Plaintext, Decrypt(Encrypt(a, b), identity));
    }

    // The refusal names both recipients and their sets, each in a stable order. One of a type
    // that is not AgeSharp's is named by its type only: its text may be anything, a secret too.
    [Fact]
    public void RecipientsWithDifferentLabels_AreNamedInTheRefusal()
    {
        using var identity = X25519Identity.Generate();
        var a = new LabelledRecipient(identity.Recipient, "hardware", "acme");
        var b = new LabelledRecipient(identity.Recipient, "globex");

        var ex = Assert.Throws<AgeException>(() => Encrypt(a, b));
        var unlabelled = Assert.Throws<AgeException>(() => Encrypt(b, identity.Recipient));

        Assert.Equal("cannot mix recipients with different security labels: LabelledRecipient (\"acme\", \"hardware\") and LabelledRecipient (\"globex\")", ex.Message);
        var key = identity.Recipient.ToString();
        Assert.Equal($"cannot mix recipients with different security labels: LabelledRecipient (\"globex\") and {key[..16]}…{key[^8..]} (none)", unlabelled.Message);
    }

    [Theory]
    [InlineData(new[] { "postquantum" }, new[] { "hardware" })]
    [InlineData(new[] { "postquantum" }, new[] { "postquantum", "hardware" })]
    [InlineData(new[] { "postquantum" }, new string[0])]
    [InlineData(new[] { "postquantum" }, new[] { "PostQuantum" })]
    [InlineData(new[] { "postquantum" }, new[] { "postquantum", "postquantum" })] // as in go-age; the spec forbids it
    public void RecipientsWithDifferentLabels_AreRefused(string[] labels, string[] others)
    {
        using var identity = X25519Identity.Generate();
        var a = new LabelledRecipient(identity.Recipient, labels);
        var b = new LabelledRecipient(identity.Recipient, others);

        Assert.Throws<AgeException>(() => Encrypt(a, b));
    }

    // A recipient that carries no labels has an empty set, so it cannot join a labelled one —
    // which is what keeps a classical recipient out of a post-quantum file.
    [Fact]
    public void AnUnlabelledRecipient_CannotJoinALabelledOne()
    {
        using var classical = X25519Identity.Generate();
        using var postQuantum = MlKem768X25519Identity.Generate();

        Assert.Throws<AgeException>(() => Encrypt(classical.Recipient, postQuantum.Recipient));
    }

    [Fact]
    public void ARecipientThatGivesANullStanza_IsNamed()
    {
        using var alice = X25519Identity.Generate();

        foreach (var others in new IRecipient[][] { [], [alice.Recipient] })
        {
            var ex = Assert.Throws<AgeException>(() => Encrypt([.. others, new NullStanzaRecipient([null!])]));
            Assert.Equal("recipient NullStanzaRecipient produced a null stanza", ex.Message);

            ex = Assert.Throws<AgeException>(() => Encrypt([.. others, new NullStanzaRecipient([new Stanza("test", [], [1]), null!])]));
            Assert.Equal("recipient NullStanzaRecipient produced a null stanza", ex.Message);
        }
    }

    // --- Identities ---------------------------------------------------------------------------

    [Fact]
    public void AnIdentity_WritesTheFileKeyIntoTheCallersBuffer()
    {
        using var identity = X25519Identity.Generate();
        var fileKey = Enumerable.Range(1, FileKeySize).Select(i => (byte)i).ToArray();
        var stanza = Assert.Single(identity.Recipient.Wrap(fileKey));
        var buffer = new byte[FileKeySize];

        Assert.True(identity.TryUnwrap([stanza], buffer));
        Assert.Equal(fileKey, buffer);
    }

    [Fact]
    public void AnIdentityThatDeclines_LeavesTheBufferAlone()
    {
        using var identity = X25519Identity.Generate();
        using var someoneElse = X25519Identity.Generate();
        var stanza = Assert.Single(someoneElse.Recipient.Wrap(new byte[FileKeySize]));
        var buffer = Enumerable.Repeat((byte)0xAA, FileKeySize).ToArray();

        Assert.False(identity.TryUnwrap([stanza], buffer));
        Assert.All(buffer, b => Assert.Equal(0xAA, b));
    }

    // Every identity that decrypts on the stack declines a stanza of its own type that is not for
    // it without touching the buffer: the key is copied out only once it has authenticated.
    [Theory]
    [InlineData("X25519")]
    [InlineData("mlkem768x25519")]
    [InlineData("scrypt")]
    [InlineData("ssh-ed25519")]
    public void EveryIdentity_ThatDeclinesItsOwnType_LeavesTheBufferAlone(string type)
    {
        var (identity, otherRecipient) = type switch
        {
            "X25519" => ((IIdentity)X25519Identity.Generate(), (IRecipient)X25519Identity.Generate().Recipient),
            "mlkem768x25519" => (MlKem768X25519Identity.Generate(), MlKem768X25519Identity.Generate().Recipient),
            "scrypt" => (new Passphrase("mine", 10), new Passphrase("theirs", 10)),
            _ => (SshIdentity.Parse(SshKeys.Ed25519Pem()), SshEd25519Recipient.Parse(
                "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGJQGjgPbMDwrhAEaWNKLdSIHAxiKJDtMCmLj7Zeg844")),
        };

        using (identity)
        {
            var stanza = Assert.Single(otherRecipient.Wrap(new byte[FileKeySize]));
            var buffer = Enumerable.Repeat((byte)0xAA, FileKeySize).ToArray();

            if (type == "ssh-ed25519")
                stanza = new Stanza(stanza.Type, [Tag(identity), .. stanza.Args.Skip(1)], stanza.Body.ToArray());

            Assert.False(identity.TryUnwrap([stanza], buffer));
            Assert.All(buffer, b => Assert.Equal(0xAA, b));
        }
    }

    // Whatever the stanza is; a protected SSH key looks at the buffer only once a stanza is for it.
    [Theory]
    [InlineData("a passphrase")]
    [InlineData("X25519")]
    [InlineData("ML-KEM-768-X25519")]
    [InlineData("SSH Ed25519")]
    [InlineData("SSH RSA")]
    [InlineData("a file key")]
    [InlineData("a plugin")]
    [InlineData("a protected identity file")]
    public void AnIdentity_RefusesABufferThatIsNotAFileKeysSize(string kind)
    {
        using var identity = Identity(kind);

        var ex = Assert.Throws<ArgumentException>(() => identity.TryUnwrap([new Stanza("any", [], [])], new byte[FileKeySize - 1]));

        Assert.StartsWith("the file key buffer must be 16 bytes, got 15", ex.Message, StringComparison.Ordinal);
    }

    // For a plugin and a protected file: before the plugin is started, or the passphrase asked for.
    // There is no such plugin here, and the passphrase's source fails.
    [Theory]
    [InlineData("a passphrase")]
    [InlineData("a file key")]
    [InlineData("a plugin")]
    [InlineData("a protected identity file")]
    [MemberData(nameof(IdentitiesWithRecipients))]
    public void EveryIdentity_RefusesANullStanza(string kind)
    {
        using var identity = Identity(kind);

        Assert.Throws<ArgumentNullException>("stanzas", () => identity.TryUnwrap(null!, new byte[FileKeySize]));
        Assert.Throws<ArgumentNullException>("stanza", () => identity.TryUnwrap([null!], new byte[FileKeySize]));
    }

    [Theory]
    [InlineData("X25519")]
    [InlineData("ML-KEM-768-X25519")]
    [InlineData("SSH Ed25519")]
    [InlineData("SSH RSA")]
    [InlineData("protected SSH")]
    [InlineData("a file key")]
    public void ADisposedIdentity_SaysSo_WithNoStanzaToTry(string kind)
    {
        var identity = Identity(kind);
        identity.Dispose();

        Assert.Throws<ObjectDisposedException>(() => identity.TryUnwrap([], new byte[FileKeySize]));
    }

    // An SSH stanza is only tried by the key its tag names; this gives another key's stanza ours.
    private static string Tag(IIdentity sshIdentity) =>
        Assert.Single(((IIdentityWithRecipient)sshIdentity).Recipient.Wrap(new byte[FileKeySize])).Args[0];

    // As in go-age: an identity that asks the user for something need ask only once, and one that
    // needs several stanzas together has them.
    [Fact]
    public void AnIdentity_IsAskedOncePerFile_WithEveryStanzaInOrder()
    {
        using var inner = X25519Identity.Generate();
        using var someoneElse = X25519Identity.Generate();
        var ciphertext = Encrypt(someoneElse.Recipient, inner.Recipient);
        var identity = new RecordingIdentity(inner);

        Assert.Equal(Plaintext, Decrypt(ciphertext, identity));
        Assert.Equal(
            AgeHeader.Read(new MemoryStream(ciphertext)).Stanzas.Select(s => s.Args[0]),
            Assert.Single(identity.Asked).Select(s => s.Args[0]));
    }

    // A file may be for several keys of one type: an identity tries each stanza of its type, not
    // only the first.
    [Theory]
    [MemberData(nameof(IdentitiesWithRecipients))]
    public void AnIdentity_FindsItsStanza_AfterAnotherOfItsType(string kind)
    {
        using var identity = Assert.IsAssignableFrom<IIdentityWithRecipient>(Identity(kind));

        Assert.Equal(Plaintext, Decrypt(Encrypt(SomeoneElses(kind), identity.Recipient), identity));
    }

    // Held through the interface, as parsing returns it, an identity can be using-scoped without
    // knowing its type; one that holds nothing secret need not write a Dispose.
    [Fact]
    public void AnIdentity_IsDisposableThroughTheInterface()
    {
        using IIdentity identity = new RecordingIdentity(X25519Identity.Generate());

        Assert.IsAssignableFrom<IDisposable>(identity);
    }

    // AgeSharp's identities that hold their key say so, and their recipient is one they can
    // decrypt for. A plugin identity's recipient is the plugin's to honour; PluginIdentityRecipientTests
    // checks it against go-age's age-plugin-batchpass.
    public static TheoryData<string> IdentitiesWithRecipients => new() { "X25519", "ML-KEM-768-X25519", "SSH Ed25519", "SSH RSA", "protected SSH" };

    [Theory]
    [MemberData(nameof(IdentitiesWithRecipients))]
    public void AnIdentityThatKnowsItsRecipient_DecryptsWhatIsEncryptedToIt(string kind)
    {
        using var identity = Assert.IsAssignableFrom<IIdentityWithRecipient>(Identity(kind));

        Assert.Equal(Plaintext, Decrypt(Encrypt(identity.Recipient), identity));
    }

    private static IIdentity Identity(string kind) => kind switch
    {
        "a passphrase" => new Passphrase("pw", 10),
        "X25519" => X25519Identity.Generate(),
        "ML-KEM-768-X25519" => MlKem768X25519Identity.Generate(),
        "SSH Ed25519" => SshIdentity.Parse(SshKey("ed25519_plain")),
        "SSH RSA" => SshIdentity.Parse(SshKey("rsa_plain")),
        "protected SSH" => SshIdentity.Parse(SshKey("ed25519_aes256gcm"), () => "hunter2".ToCharArray()),
        "a file key" => new FileKeyIdentity(FileKey.From(new byte[FileKeySize])),
        "a plugin" => PluginIdentity.Parse(new AgePlugin("nosuchplugin").EncodeIdentity([1, 2, 3])),
        "a protected identity file" => new EncryptedIdentityFile(
            new Recipients(new Passphrase("pw", 1)).Encrypt("AGE-SECRET-KEY-1"u8), () => throw new InvalidOperationException("asked for the passphrase")),
        _ => throw new ArgumentOutOfRangeException(nameof(kind)),
    };

    // Another key's recipient, of the same type as the identity of that kind.
    private static IRecipient SomeoneElses(string kind) => kind switch
    {
        "X25519" => X25519Identity.Generate().Recipient,
        "ML-KEM-768-X25519" => MlKem768X25519Identity.Generate().Recipient,
        "SSH RSA" => Recipients.ParseOne(SshKey("rsa_other.pub").Trim()),
        _ => Recipients.ParseOne("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGJQGjgPbMDwrhAEaWNKLdSIHAxiKJDtMCmLj7Zeg844"),
    };

    // --- Helpers ------------------------------------------------------------------------------

    private sealed class GroupRecipient(params IRecipient[] members) : IRecipient
    {
        public IReadOnlyList<Stanza> Wrap(ReadOnlySpan<byte> fileKey)
        {
            var stanzas = new List<Stanza>();

            foreach (var member in members)
                stanzas.AddRange(member.Wrap(fileKey));

            return stanzas;
        }
    }

    private sealed class LabelledRecipient(IRecipient inner, params string[] labels) : IRecipientWithLabels
    {
        public IReadOnlyList<Stanza> Wrap(ReadOnlySpan<byte> fileKey) => inner.Wrap(fileKey);

        public LabelledStanzas WrapWithLabels(ReadOnlySpan<byte> fileKey) => new(inner.Wrap(fileKey), labels);

        public override string ToString() => "a secret";
    }

    private sealed class NullRecipient : IRecipient
    {
        public IReadOnlyList<Stanza> Wrap(ReadOnlySpan<byte> fileKey) => null!;
    }

    private sealed class NullStanzaRecipient(Stanza[] stanzas) : IRecipient
    {
        public IReadOnlyList<Stanza> Wrap(ReadOnlySpan<byte> fileKey) => stanzas;
    }

    private sealed class DefaultLabelledRecipient : IRecipientWithLabels
    {
        public IReadOnlyList<Stanza> Wrap(ReadOnlySpan<byte> fileKey) => WrapWithLabels(fileKey).Stanzas;

        public LabelledStanzas WrapWithLabels(ReadOnlySpan<byte> fileKey) => default;
    }

    /// <summary>The identity it wraps, recording what each call was given.</summary>
    private sealed class RecordingIdentity(X25519Identity inner) : IIdentity
    {
        public List<IReadOnlyList<Stanza>> Asked { get; } = [];

        public bool TryUnwrap(IReadOnlyList<Stanza> stanzas, Span<byte> fileKey)
        {
            Asked.Add(stanzas);
            return inner.TryUnwrap(stanzas, fileKey);
        }
    }

    private static string SshKey(string name) =>
        File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "TestData", "EncryptedSsh", name));

    // How an identity that asks a remote service says that it cannot tell whether a file is for it:
    // returning false would end in "no identity matched", which blames the file.
    [Fact]
    public async Task AnIdentityThatThrows_EndsTheDecryptionWithItsException()
    {
        using var alice = X25519Identity.Generate();
        var file = Encrypt(alice.Recipient);
        var outage = new TimeoutException("the key service does not answer");
        var after = new CountingIdentity();
        var with = new Identities(new FailingIdentity(outage), after);

        Assert.Same(outage, Assert.Throws<TimeoutException>(() => with.Decrypt(file)));
        Assert.Same(outage, Assert.Throws<TimeoutException>(() => with.DecryptReader(new MemoryStream(file))));
        Assert.Same(outage, await Assert.ThrowsAsync<TimeoutException>(() => with.DecryptAsync(new MemoryStream(file), new MemoryStream())));
        Assert.Equal(0, after.Calls);
    }

    // One of AgeSharp's own identities is tried first, so the failing one is not asked.
    [Fact]
    public void AnIdentityThatThrows_IsNotAskedForAFileAnotherOneOpens()
    {
        using var alice = X25519Identity.Generate();

        var with = new Identities(new FailingIdentity(new TimeoutException()), alice);

        Assert.Equal(Plaintext, with.Decrypt(Encrypt(alice.Recipient)));
    }

    [Fact]
    public void ARecipientThatThrows_EndsTheEncryptionWithItsException_BeforeAnythingIsWritten()
    {
        var outage = new TimeoutException("the key service does not answer");
        var written = new MemoryStream();

        Assert.Same(outage, Assert.Throws<TimeoutException>(
            () => new Recipients(new FailingRecipient(outage)).Encrypt(new MemoryStream(Plaintext), written)));
        Assert.Equal(0, written.Length);
    }

    private static byte[] Encrypt(params IRecipient[] recipients)
    {
        using var output = new MemoryStream();
        new Recipients(recipients).Encrypt(new MemoryStream(Plaintext), output);
        return output.ToArray();
    }

    private static byte[] Decrypt(byte[] ciphertext, IIdentity identity)
    {
        using var output = new MemoryStream();
        new Identities(identity).Decrypt(new MemoryStream(ciphertext), output);
        return output.ToArray();
    }

    private sealed class FailingIdentity(Exception failure) : IIdentity
    {
        public bool TryUnwrap(IReadOnlyList<Stanza> stanzas, Span<byte> fileKey) => throw failure;
    }

    private sealed class CountingIdentity : IIdentity
    {
        public int Calls { get; private set; }

        public bool TryUnwrap(IReadOnlyList<Stanza> stanzas, Span<byte> fileKey)
        {
            Calls++;
            return false;
        }
    }

    private sealed class FailingRecipient(Exception failure) : IRecipient
    {
        public IReadOnlyList<Stanza> Wrap(ReadOnlySpan<byte> fileKey) => throw failure;
    }
}
