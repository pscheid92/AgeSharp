using System.Text;
using AgeSharp;
using AgeSharp.Crypto.Encodings;
using Xunit;

namespace Age.Tests.Keys.Passphrases;

/// <summary>
/// A passphrase-protected identity file is an identity that asks for its passphrase only when a
/// file is tried against it, and then once, clearing what it was given.
/// </summary>
public class EncryptedIdentityFileLazinessTests
{
    private static readonly byte[] Plaintext = "for the key in the file"u8.ToArray();

    [Fact]
    public void ItOpensFilesForTheKeysItHolds()
    {
        using var key = X25519Identity.Generate();
        var asked = 0;
        using var identityFile = new EncryptedIdentityFile(Protect(key.ToSecretString()), () => { asked++; return "pw".ToCharArray(); });

        Assert.Equal(0, asked);

        var file = new Recipients(key.Recipient).Encrypt(Plaintext);
        Assert.Equal(Plaintext, new Identities(identityFile).Decrypt(file));
        Assert.Equal(Plaintext, new Identities(identityFile).Decrypt(file));
        Assert.Equal(1, asked);
    }

    // AgeSharp's own identities are tried first, so a file one of them opens never asks.
    [Fact]
    public void ItIsNotAsked_WhenAnotherIdentityOpensTheFile()
    {
        using var key = X25519Identity.Generate();
        using var other = X25519Identity.Generate();
        var asked = 0;
        using var identityFile = new EncryptedIdentityFile(Protect(key.ToSecretString()), () => { asked++; return "pw".ToCharArray(); });

        var file = new Recipients(other.Recipient).Encrypt(Plaintext);

        Assert.Equal(Plaintext, new Identities(identityFile, other).Decrypt(file));
        Assert.Equal(0, asked);
    }

    [Fact]
    public void ThePassphraseCharacters_AreClearedOnceUsed()
    {
        using var key = X25519Identity.Generate();
        var given = "pw".ToCharArray();
        using var identityFile = new EncryptedIdentityFile(Protect(key.ToSecretString()), () => given);

        Assert.Single(identityFile.GetRecipients());
        Assert.All(given, c => Assert.Equal('\0', c));
    }

    [Fact]
    public void AWrongPassphrase_IsSaid_AndAskedAgainNextTime()
    {
        using var key = X25519Identity.Generate();
        var answers = new Queue<string>(["wrong", "pw"]);
        using var identityFile = new EncryptedIdentityFile(Protect(key.ToSecretString()), () => answers.Dequeue().ToCharArray());
        var file = new Recipients(key.Recipient).Encrypt(Plaintext);

        var ex = Assert.Throws<AgeIncorrectPassphraseException>(() => new Identities(identityFile).Decrypt(file));
        Assert.Contains("passphrase is wrong", ex.Message, StringComparison.Ordinal);
        Assert.IsType<NoIdentityMatchException>(ex.InnerException);

        Assert.Equal(Plaintext, new Identities(identityFile).Decrypt(file));
    }

    // What the file is, the file, and the error, whose type says whether it is malformed.
    public static TheoryData<string, Func<X25519Identity, byte[]>, Type, string> FilesNoPassphraseOpens => new()
    {
        { "encrypted to a key", key => new Recipients(key.Recipient).Encrypt(Encoding.UTF8.GetBytes(key.ToSecretString())),
            typeof(AgeAuthenticationException), "the identity file is not encrypted to a passphrase" },
        { "not encrypted", key => Encoding.UTF8.GetBytes(key.ToSecretString()),
            typeof(AgeFormatException), "not an age file: its first line holds what looks like an identity (a secret key), so it is not shown" },
        { "empty", _ => [],
            typeof(AgeFormatException), "empty input: no age header (a stream written to just before must be rewound to be read)" },
        { "cut off in its header", key => Protect(key.ToSecretString(), armor: false)[..60],
            typeof(AgeFormatException), "unexpected end of stream (no trailing newline)" },
        { "encrypted to a passphrase and to a key", key => WithAStanzaMore(Protect(key.ToSecretString(), armor: false)),
            typeof(AgeFormatException), "scrypt stanza must be the only stanza in the header" },
    };

    // As in go-age: a passphrase typed for such a file could not be used, so none is asked for.
    [Theory]
    [MemberData(nameof(FilesNoPassphraseOpens))]
    public void AFileNoPassphraseOpens_IsRefusedBeforeOneIsAskedFor(string what, Func<X25519Identity, byte[]> contents, Type error, string message)
    {
        Assert.NotEmpty(what);
        using var key = X25519Identity.Generate();
        var asked = 0;
        using var identityFile = new EncryptedIdentityFile(contents(key), () => { asked++; return "pw".ToCharArray(); });
        var file = new Recipients(key.Recipient).Encrypt(Plaintext);

        foreach (var use in new Action[] { () => identityFile.GetRecipients(), () => new Identities(identityFile).Decrypt(file) })
        {
            var ex = Assert.Throws(error, use);
            Assert.Equal(message, ex.Message);
        }

        Assert.Equal(0, asked);
    }

    // As every passphrase source in the library: null cancels.
    [Fact]
    public void ACallbackReturningNull_Cancels()
    {
        using var key = X25519Identity.Generate();
        using var identityFile = new EncryptedIdentityFile(Protect(key.ToSecretString()), () => null);

        var ex = Assert.Throws<AgeException>(() => identityFile.GetRecipients());
        Assert.Contains("no passphrase was given for the identity file", ex.Message);
    }

    [Fact]
    public void ANullCallback_IsRefused()
    {
        Assert.Throws<ArgumentNullException>(() => new EncryptedIdentityFile([], null!));
    }

    // The file is copied: changing the caller's array afterwards changes nothing.
    [Fact]
    public void TheContents_AreCopied()
    {
        using var key = X25519Identity.Generate();
        var contents = Protect(key.ToSecretString());
        using var identityFile = new EncryptedIdentityFile(contents, () => "pw".ToCharArray());
        Array.Clear(contents);

        Assert.Equal(key.Recipient.ToString(), Assert.Single(identityFile.GetRecipients()).ToString());
    }

    [Fact]
    public void ItsPluginIdentities_GiveRecipientsToo()
    {
        using var key = X25519Identity.Generate();
        var plugin = AgeSharp.Crypto.Encodings.Bech32.Encode("age-plugin-example-", [1, 2, 3]).ToUpperInvariant();
        using var identityFile = new EncryptedIdentityFile(Protect($"{key.ToSecretString()}\n{plugin}\n"), () => "pw".ToCharArray());

        Assert.Equal(
            [key.Recipient.ToString(), "PluginRecipient(example, from identity)"],
            identityFile.GetRecipients().Select(r => r.ToString()));
    }

    [Fact]
    public void Disposing_ClearsTheIdentitiesItDecrypted_AndEndsIt()
    {
        using var key = X25519Identity.Generate();
        var identityFile = new EncryptedIdentityFile(Protect(key.ToSecretString()), () => "pw".ToCharArray());
        var file = new Recipients(key.Recipient).Encrypt(Plaintext);
        var stanza = AgeHeader.Read(new MemoryStream(file)).Stanzas[0];
        Assert.True(identityFile.TryUnwrap([stanza], new byte[16]));

        // The decrypted identities never leave the file, so only reflection can show that
        // disposing it clears their keys. A renamed field fails here, loudly.
        var decrypted = (Identities)typeof(EncryptedIdentityFile)
            .GetField("_identities", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance)!
            .GetValue(identityFile)!;
        var inner = (X25519Identity)decrypted[0];

        identityFile.Dispose();
        identityFile.Dispose();

        Assert.Throws<ObjectDisposedException>(() => inner.ToSecretString());
        Assert.Throws<ObjectDisposedException>(() => identityFile.TryUnwrap([stanza], new byte[16]));
        Assert.Throws<ObjectDisposedException>(() => identityFile.GetRecipients());
    }

    [Fact]
    public void DisposingBeforeUse_AsksForNothing()
    {
        var asked = false;
        var identityFile = new EncryptedIdentityFile([], () => { asked = true; return [] ; });

        identityFile.Dispose();

        Assert.False(asked);
    }

    [Fact]
    public void AStanzaForNoKeyInTheFile_IsNotMatched()
    {
        using var key = X25519Identity.Generate();
        using var other = X25519Identity.Generate();
        using var identityFile = new EncryptedIdentityFile(Protect(key.ToSecretString()), () => "pw".ToCharArray());
        var stanza = AgeHeader.Read(new MemoryStream(new Recipients(other.Recipient).Encrypt(Plaintext))).Stanzas[0];

        Assert.False(identityFile.TryUnwrap([stanza], new byte[16]));
    }

    // What age -p writes.
    // The passphrase opened the file, but what it holds is not an identity file: malformed, as
    // the decrypt entry points document, not a raw FormatException.
    [Fact]
    public void AFileThatIsNotAnIdentityFile_IsAFormatError()
    {
        using var key = X25519Identity.Generate();
        var file = new Recipients(key.Recipient).Encrypt(Plaintext);
        using var identityFile = new EncryptedIdentityFile(Protect("hello, not a key"), () => "pw".ToCharArray());

        Assert.Throws<AgeFormatException>(() => identityFile.GetRecipients());
        Assert.Throws<AgeFormatException>(() => new Identities(identityFile).Decrypt(file));
    }

    // Two threads that need the keys at once wait for one decryption: the passphrase is asked
    // for once, and no second set of keys is decrypted and left uncleared.
    [Fact]
    public void TwoThreadsAtOnce_AskForThePassphraseOnce()
    {
        using var key = X25519Identity.Generate();
        var asked = 0;
        using var identityFile = new EncryptedIdentityFile(Protect(key.ToSecretString()), () =>
        {
            Interlocked.Increment(ref asked);
            Thread.Sleep(200);
            return "pw".ToCharArray();
        });

        Parallel.For(0, 2, new ParallelOptions { MaxDegreeOfParallelism = 2 }, _ => identityFile.GetRecipients());

        Assert.Equal(1, asked);
    }

    // A passphrase source that decrypts with the file it answers for would ask itself again,
    // forever; it is refused, as EncryptedSshIdentity refuses it.
    [Fact]
    public void APassphraseSourceThatUsesItsOwnFile_IsRefused()
    {
        using var key = X25519Identity.Generate();
        EncryptedIdentityFile? identityFile = null;
        identityFile = new EncryptedIdentityFile(Protect(key.ToSecretString()), () =>
        {
            identityFile!.GetRecipients();
            return "pw".ToCharArray();
        });

        using (identityFile)
        {
            var ex = Assert.Throws<AgeException>(() => identityFile.GetRecipients());
            Assert.Contains("must not decrypt with the identity file it is answering for", ex.Message);
        }
    }

    [Fact]
    public void DisposedByItsOwnPassphraseSource_ItDoesNotUnlock()
    {
        using var key = X25519Identity.Generate();
        EncryptedIdentityFile? identityFile = null;
        identityFile = new EncryptedIdentityFile(Protect(key.ToSecretString()), () =>
        {
            identityFile!.Dispose();
            return "pw".ToCharArray();
        });

        Assert.Throws<ObjectDisposedException>(() => identityFile.GetRecipients());
    }

    private static byte[] Protect(string identityFileText, bool armor = true)
    {
        using var passphrase = new Passphrase("pw", 10);
        return new Recipients(passphrase).Encrypt(Encoding.UTF8.GetBytes(identityFileText), new AgeEncryptOptions { Armor = armor });
    }

    // No implementation writes such a header, so the second stanza is put into a finished one.
    private static byte[] WithAStanzaMore(byte[] file) =>
        Encoding.Latin1.GetBytes(Encoding.Latin1.GetString(file).Replace("\n--- ", "\n-> another\n\n--- ", StringComparison.Ordinal));
}
