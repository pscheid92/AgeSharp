using System.Text;
using AgeSharp;
using AgeSharp.Crypto.Encodings;
using Xunit;

namespace Age.Tests.Errors;

/// <summary>
/// The mistakes first-time users made in the API trials of 2026-12-08 and 2026-12-11, each
/// with an error that names it. The library refuses the same things as before; only the words
/// are new.
/// </summary>
public class NewcomerMistakesTests
{
    private static string Fixture(string name) =>
        File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "TestData", "EncryptedSsh", name));

    // go-age's words (scrypt.go), in the mismatch and so in the message.
    [Fact]
    public void AWrongPassphrase_IsCalledThat()
    {
        using var right = new Passphrase("right");
        using var wrong = new Passphrase("wrong");
        var file = new Recipients(right).Encrypt("x"u8);

        var ex = Assert.Throws<NoIdentityMatchException>(() => new Identities(wrong).Decrypt(file));

        var mismatch = Assert.Single(ex.Mismatches);
        Assert.Equal(IdentityMismatchReason.NoStanzaForIt, mismatch.Reason);
        Assert.Equal("incorrect passphrase", mismatch.Explanation);
        Assert.EndsWith("Passphrase: incorrect passphrase", ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void ARecipientParsedAsAnIdentity_IsCalledARecipient()
    {
        using var classic = X25519Identity.Generate();
        using var postQuantum = MlKem768X25519Identity.Generate();

        var x25519 = Assert.Throws<FormatException>(() => X25519Identity.Parse(classic.Recipient.ToString()));
        var hybrid = Assert.Throws<FormatException>(() => MlKem768X25519Identity.Parse(postQuantum.Recipient.ToString()!));

        Assert.StartsWith("this is a recipient (a public key), not an identity", x25519.Message, StringComparison.Ordinal);
        Assert.StartsWith("this is a recipient (a public key), not an identity", hybrid.Message, StringComparison.Ordinal);
    }

    // Refused as go-age refuses it (Bech32 allows printable ASCII only), in words that say what to do.
    [Fact]
    public void AKeyWithItsLineEnding_IsRefused_SayingToTrimIt()
    {
        using var identity = X25519Identity.Generate();

        var ex = Assert.Throws<FormatException>(() => X25519Identity.Parse(identity.ToSecretString() + "\n"));
        var recipientEx = Assert.Throws<FormatException>(() => Recipients.ParseOne(identity.Recipient + "\r\n"));

        Assert.Contains("a line break (U+000A)", ex.Message, StringComparison.Ordinal);
        Assert.Contains("a line break (U+000D)", recipientEx.Message, StringComparison.Ordinal);
        Assert.Contains("is not printable ASCII", Assert.Throws<FormatException>(() => X25519Identity.Parse(" " + identity.ToSecretString()[1..])).Message, StringComparison.Ordinal);
    }

    // A secret key given in place of a recipient is named as one, never repeated: that would put
    // the key in a log.
    [Fact]
    public void AnIdentityParsedAsARecipient_IsNotRepeated()
    {
        using var classic = X25519Identity.Generate();
        using var postQuantum = MlKem768X25519Identity.Generate();
        var plugin = new AgePlugin("example").EncodeIdentity([1, 2, 3]);

        foreach (var secret in new[] { classic.ToSecretString(), classic.ToSecretString().ToLowerInvariant(), postQuantum.ToSecretString(), plugin })
        {
            var ex = Assert.Throws<FormatException>(() => Recipients.ParseOne(secret));

            Assert.DoesNotContain(secret[15..], ex.Message, StringComparison.OrdinalIgnoreCase);
            Assert.StartsWith("unrecognized recipient: this is an identity (a secret key)", ex.Message, StringComparison.Ordinal);
        }
    }

    // An SSH private key given as a recipient: no line of it is repeated.
    [Fact]
    public void AnSshPrivateKeyParsedAsARecipient_IsNotRepeated()
    {
        var pem = Fixture("ed25519_plain");

        var ex = Assert.Throws<FormatException>(() => Recipients.ParseOne(pem));

        Assert.StartsWith("unrecognized recipient: this is an identity (a secret key)", ex.Message, StringComparison.Ordinal);
        foreach (var line in pem.Split('\n', StringSplitOptions.RemoveEmptyEntries))
            Assert.DoesNotContain(line, ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void ARecipientParseOneCannotRead_IsToldWhatOneLooksLike()
    {
        var ex = Assert.Throws<FormatException>(() => Recipients.ParseOne("NOT-A-VALID-RECIPIENT"));

        Assert.Equal("unrecognized recipient: a recipient starts with age1, ssh-ed25519 or ssh-rsa", ex.Message);
    }

    [Fact]
    public void IdentitiesParseOne_SaysInvalidIdentity_Once()
    {
        var ex = Assert.Throws<FormatException>(() => Identities.ParseOne("AGE-SECRET-KEY-1XYZ"));

        Assert.StartsWith("invalid identity: ", ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void AnSshKeyInAnIdentityFile_PointsToWhereSshKeysAreRead()
    {
        var ex = Assert.Throws<FormatException>(() => Identities.Parse(Fixture("ed25519_plain")));

        Assert.StartsWith("unrecognized identity (line 1 of the identity file): an identity file cannot hold an SSH private key", ex.Message, StringComparison.Ordinal);
        Assert.Contains("SshIdentity.Parse", ex.Message, StringComparison.Ordinal);
    }

    public static TheoryData<string, Func<Identities, Stream, Task>> WaysToReadAHeader => new()
    {
        { "Decrypt", (with, file) => { with.Decrypt(file, new MemoryStream()); return Task.CompletedTask; } },
        { "DecryptAsync", (with, file) => with.DecryptAsync(file, new MemoryStream()) },
        { "DecryptReader", (with, file) => { with.DecryptReader(file); return Task.CompletedTask; } },
        { "DecryptReaderAsync", async (with, file) => await with.DecryptReaderAsync(file) },
        { "DecryptDetached", (with, file) => { with.DecryptDetached(file, new MemoryStream(), new MemoryStream()); return Task.CompletedTask; } },
        { "AgeHeader.Read", (_, file) => { AgeHeader.Read(file); return Task.CompletedTask; } },
    };

    // What a stream written to and not rewound gives.
    [Theory]
    [MemberData(nameof(WaysToReadAHeader))]
    public async Task AStreamReadFromItsEnd_IsSaidToNeedRewinding(string way, Func<Identities, Stream, Task> read)
    {
        Assert.NotEmpty(way);
        using var identity = X25519Identity.Generate();
        var encrypted = new MemoryStream();
        new Recipients(identity.Recipient).Encrypt(new MemoryStream("x"u8.ToArray()), encrypted);

        var ex = await Assert.ThrowsAsync<AgeFormatException>(() => read(new Identities(identity), encrypted));

        Assert.Equal("empty input: no age header (the stream is at its end: one written to just before must be rewound to be read)", ex.Message);
    }

    // An empty file is the user's, who has no stream to rewind.
    [Theory]
    [MemberData(nameof(WaysToReadAHeader))]
    public async Task AnEmptyFile_IsOnlyCalledEmpty(string way, Func<Identities, Stream, Task> read)
    {
        Assert.NotEmpty(way);
        using var identity = X25519Identity.Generate();

        var ex = await Assert.ThrowsAsync<AgeFormatException>(() => read(new Identities(identity), new MemoryStream()));

        Assert.Equal("empty input: no age header", ex.Message);
    }

    // In a long recipients file, which one is in the way is the question.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void MixingPostQuantumAndClassical_NamesOneOfEach(bool classicalFirst)
    {
        using var classical = X25519Identity.Generate();
        using var postQuantum = MlKem768X25519Identity.Generate();
        var (old, pq) = (classical.Recipient.ToString(), postQuantum.Recipient.ToString());
        var to = Recipients.Parse(classicalFirst ? $"{old}\n{pq}\n" : $"{pq}\n{old}\n");

        var ex = Assert.Throws<AgeException>(() => to.Encrypt("x"u8));

        Assert.Equal($"cannot mix post-quantum and classical recipients ({pq[..16]}…{pq[^8..]} and {old[..16]}…{old[^8..]}): " +
                     "the file would be readable by a quantum computer, so the post-quantum recipient buys nothing", ex.Message);
    }

    [Fact]
    public void SeekingAnArmoredFile_SaysRandomAccessNeedsABinaryOne()
    {
        using var identity = X25519Identity.Generate();
        var armored = new Recipients(identity.Recipient).Encrypt("x"u8, new AgeEncryptOptions { Armor = true });
        using var reader = new Identities(identity).DecryptReader(new MemoryStream(armored));

        Assert.False(reader.CanSeek);
        foreach (var attempt in new Action[] { () => reader.Seek(1, SeekOrigin.Begin), () => _ = reader.Length, () => _ = reader.Position, () => reader.Position = 0 })
            Assert.Contains("random access needs a binary (not armored) file", Assert.Throws<NotSupportedException>(attempt).Message, StringComparison.Ordinal);
    }

    // Each SshIdentity.Parse returns an identity that knows its recipient, so this compiles.
    [Fact]
    public void EverySshIdentityParse_GivesTheRecipient()
    {
        var publicKey = Fixture("rsa_plain.pub");
        IIdentityWithRecipient[] identities =
        [
            SshIdentity.Parse(Fixture("ed25519_plain")),
            SshIdentity.Parse(Fixture("ed25519_aes256ctr"), () => null),
            SshIdentity.Parse(Fixture("rsa_legacy_pem"), publicKey, () => null),
        ];

        try
        {
            Assert.Equal(Fixture("ed25519_plain.pub").Split(' ')[..2], identities[0].Recipient.ToString()!.Split(' ')[..2]);
            Assert.Equal(publicKey.Split(' ')[..2], identities[2].Recipient.ToString()!.Split(' ')[..2]);
            Assert.NotNull(identities[1].Recipient);
        }
        finally
        {
            foreach (var identity in identities)
                identity.Dispose();
        }
    }

    // The second trial: the typed parsers, given a key of another kind.
    public static TheoryData<string, Func<string, object>, string> KeysOfAnotherKind()
    {
        var classic = X25519Identity.Generate();
        var postQuantum = MlKem768X25519Identity.Generate();
        var keygenFile = $"# created: 2026-12-11T10:00:00+01:00\n# public key: {postQuantum.Recipient}\n{postQuantum.ToSecretString()}\n";

        return new()
        {
            { postQuantum.ToSecretString(), s => X25519Identity.Parse(s), "this is a post-quantum identity: MlKem768X25519Identity.Parse reads it" },
            { classic.ToSecretString(), s => MlKem768X25519Identity.Parse(s), "this is an X25519 identity: X25519Identity.Parse reads it" },
            { postQuantum.Recipient.ToString()!, s => X25519Recipient.Parse(s), "this is a post-quantum recipient: MlKem768X25519Recipient.Parse reads it" },
            { classic.Recipient.ToString(), s => MlKem768X25519Recipient.Parse(s), "this is an X25519 recipient: X25519Recipient.Parse reads it" },
            { new AgePlugin("example").EncodeRecipient([1, 2, 3]), s => X25519Recipient.Parse(s), "expected HRP 'age', got 'age1example'; Recipients.ParseOne reads every type" },
            { keygenFile, s => X25519Identity.Parse(s), "this is an identity file (comments or several lines), not one identity; read it with Identities.Parse" },
            { keygenFile, s => MlKem768X25519Identity.Parse(s), "this is an identity file (comments or several lines), not one identity; read it with Identities.Parse" },
            { keygenFile, s => Identities.ParseOne(s), "unrecognized identity: this is an identity file" },
            { classic.Recipient.ToString(), s => Identities.ParseOne(s), "unrecognized identity: this is a recipient (a public key), not an identity" },
            { $"# mine\n{classic.Recipient}\n", s => Recipients.ParseOne(s), "unrecognized recipient: this is a recipients file (comments or several lines), not one recipient; read it with Recipients.Parse" },
            { Fixture("ed25519_plain.pub"), s => SshRsaRecipient.Parse(s), "expected ssh-rsa, got ssh-ed25519: SshEd25519Recipient.Parse reads it" },
            { Fixture("ed25519_plain.pub"), s => SshIdentity.Parse(s), "this is an SSH public key (an authorized_keys line), not a private key" },
            { Fixture("ed25519_plain.pub"), s => Identities.ParseOne(s), "unrecognized identity: this is an SSH public key" },
        };
    }

    [Theory]
    [MemberData(nameof(KeysOfAnotherKind))]
    public void AKeyOfAnotherKind_IsNamed(string text, Func<string, object> parse, string message)
    {
        var ex = Assert.Throws<FormatException>(() => parse(text));

        Assert.Contains(message, ex.Message, StringComparison.Ordinal);
    }

    // A secret key, alone or in a file, given to any recipient parser: named, never repeated.
    public static TheoryData<Func<string, object>> RecipientParsers() =>
    [
        s => X25519Recipient.Parse(s),
        s => MlKem768X25519Recipient.Parse(s),
        s => P256TagRecipient.Parse(s),
        s => MlKem768P256TagRecipient.Parse(s),
        s => SshEd25519Recipient.Parse(s),
        s => SshRsaRecipient.Parse(s),
        s => PluginRecipient.Parse(s),
        s => Recipients.ParseOne(s),
    ];

    [Theory]
    [MemberData(nameof(RecipientParsers))]
    public void ASecretKeyGivenToARecipientParser_IsNamed_NotRepeated(Func<string, object> parse)
    {
        using var identity = MlKem768X25519Identity.Generate();
        var secret = identity.ToSecretString();

        foreach (var text in new[] { secret, $"# created: today\n{secret}\n", Fixture("ed25519_plain") })
        {
            var ex = Assert.Throws<FormatException>(() => parse(text));

            Assert.Contains("this is an identity (a secret key), not a recipient", ex.Message, StringComparison.Ordinal);
            Assert.DoesNotContain(secret[20..40], ex.Message, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain(Fixture("ed25519_plain").Split('\n')[1], ex.Message, StringComparison.Ordinal);
        }
    }

    // Only the words of a refusal change. A plugin named after its own program has recipients that
    // hold what an identity starts with, and they are still read.
    [Fact]
    public void ARecipientOfAPluginNamedAfterItsProgram_IsStillRead()
    {
        var recipient = new AgePlugin("age-plugin-frood").EncodeRecipient([1, 2, 3]);

        Assert.Equal(recipient, PluginRecipient.Parse(recipient).ToString());
        Assert.Equal(recipient, Recipients.ParseOne(recipient, new NoUser()).ToString());
    }

    // go-age: "unexpected intro". Another age version is still named as one.
    [Theory]
    [InlineData("hello world, this is not age\n", "not an age file: its first line is \"hello world, this is n…\" (28 characters), not \"age-encryption.org/v1\"")]
    [InlineData("-----BEGIN PGP MESSAGE-----\nabc\n-----END PGP MESSAGE-----\n", "not an age file: its first line is \"-----BEGIN PGP MESSAGE…\" (27 characters), not \"age-encryption.org/v1\"")]
    [InlineData("age-encryption.org/v2\n--- AAAA\n", "unsupported version: \"age-encryption.org/v2\"")]
    public void NotAnAgeFile_IsCalledThat(string input, string message)
    {
        using var identity = X25519Identity.Generate();

        var ex = Assert.Throws<AgeFormatException>(() => new Identities(identity).Decrypt(Encoding.ASCII.GetBytes(input)));

        Assert.Equal(message, ex.Message);
    }

    [Fact]
    public void AFileLeftByEncryptingThatFailedEarly_SaysItEndsAfterItsHeader()
    {
        using var identity = X25519Identity.Generate();
        var file = new MemoryStream();

        static void Fail(Stream writer)
        {
            writer.Write("x"u8);
            throw new IOException();
        }

        Assert.Throws<IOException>(() => new Recipients(identity.Recipient).Encrypt(Fail, file));

        var ex = Assert.Throws<AgeAuthenticationException>(() => new Identities(identity).Decrypt(file.ToArray()));

        Assert.Contains("the file ends after its header", ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void ADamagedChunk_SaysTheFileIsDamaged()
    {
        using var identity = X25519Identity.Generate();
        var file = new Recipients(identity.Recipient).Encrypt("x"u8);
        file[^1] ^= 1;

        var ex = Assert.Throws<AgeAuthenticationException>(() => new Identities(identity).Decrypt(file));

        Assert.Equal("payload chunk 0, the last, authentication failed: the file is damaged, tampered with, or cut short", ex.Message);
    }
}
