using System.Security.Cryptography;
using AgeSharp;
using AgeSharp.Crypto.Encodings;
using AgeSharp.Plugins.Protocol;
using Org.BouncyCastle.Crypto.Parameters;
using Xunit;
using BigInteger = Org.BouncyCastle.Math.BigInteger;

namespace Age.Tests.Errors;

/// <summary>
/// Failures that used to come out as an exception nobody documented, or as one that blamed the
/// wrong party: a caller's null as a <see cref="NullReferenceException"/>, a plugin's mistake as
/// a malformed file, a small RSA key as a bad argument to a constructor the caller never called.
/// </summary>
public class DocumentedExceptionsTests
{
    // --- a caller's null is an ArgumentNullException -------------------------------------------

    public static TheoryData<string, Action> ParsersGivenNull => new()
    {
        { "Identities.Parse", () => Identities.Parse(null!) },
        { "Identities.ParseOne", () => Identities.ParseOne(null!) },
        { "Recipients.Parse", () => Recipients.Parse(null!) },
        { "Recipients.ParseOne", () => Recipients.ParseOne(null!) },
        { "X25519Identity.Parse", () => X25519Identity.Parse(null!) },
        { "X25519Recipient.Parse", () => X25519Recipient.Parse(null!) },
        { "MlKem768X25519Identity.Parse", () => MlKem768X25519Identity.Parse(null!) },
        { "MlKem768X25519Recipient.Parse", () => MlKem768X25519Recipient.Parse(null!) },
        { "P256TagRecipient.Parse", () => P256TagRecipient.Parse(null!) },
        { "MlKem768P256TagRecipient.Parse", () => MlKem768P256TagRecipient.Parse(null!) },
        { "PluginRecipient.Parse", () => PluginRecipient.Parse(null!) },
        { "PluginIdentity.Parse", () => PluginIdentity.Parse(null!) },
        { "SshIdentity.Parse(pem)", () => SshIdentity.Parse(null!) },
        { "SshIdentity.Parse(pem, passphrase)", () => SshIdentity.Parse(null!, () => []) },
        { "SshIdentity.Parse(pem, publicKey, passphrase)", () => SshIdentity.Parse(null!, "ssh-rsa AAAA", () => []) },
        { "SshEd25519Identity.Parse", () => SshEd25519Identity.Parse(null!) },
        { "SshRsaIdentity.Parse", () => SshRsaIdentity.Parse(null!) },
        { "SshEd25519Recipient.Parse", () => SshEd25519Recipient.Parse(null!) },
        { "SshRsaRecipient.Parse", () => SshRsaRecipient.Parse(null!) },
    };

    [Theory]
    [MemberData(nameof(ParsersGivenNull))]
    public void AParserGivenNull_ThrowsArgumentNullException(string which, Action parse)
    {
        Assert.True(which.Length > 0);
        Assert.Throws<ArgumentNullException>(parse);
    }

    private static readonly X25519Identity Alice = X25519Identity.Generate();
    private static readonly Recipients To = new(Alice.Recipient);
    private static readonly Identities With = new(Alice);
    private const Stream None = null!;

    private static Stream Empty => new MemoryStream();

    public static TheoryData<string, string, Func<Task>> MethodsGivenNull => new()
    {
        { "Encrypt", "plaintext", Sync(() => To.Encrypt(None, Empty)) },
        { "Encrypt", "ciphertext", Sync(() => To.Encrypt(Empty, None)) },
        { "Encrypt, written", "ciphertext", Sync(() => To.Encrypt(_ => { }, None)) },
        { "EncryptAsync", "plaintext", () => To.EncryptAsync(None, Empty) },
        { "EncryptAsync", "ciphertext", () => To.EncryptAsync(Empty, None) },
        { "EncryptAsync, written", "ciphertext", () => To.EncryptAsync((_, _) => Task.CompletedTask, None) },
        { "EncryptReader", "plaintext", Sync(() => To.EncryptReader(None)) },
        { "EncryptDetached", "plaintext", Sync(() => To.EncryptDetached(None, Empty, Empty)) },
        { "EncryptDetached", "header", Sync(() => To.EncryptDetached(Empty, None, Empty)) },
        { "EncryptDetached", "payload", Sync(() => To.EncryptDetached(Empty, Empty, None)) },
        { "EncryptDetachedAsync", "plaintext", () => To.EncryptDetachedAsync(None, Empty, Empty) },
        { "EncryptDetachedAsync", "header", () => To.EncryptDetachedAsync(Empty, None, Empty) },
        { "EncryptDetachedAsync", "payload", () => To.EncryptDetachedAsync(Empty, Empty, None) },
        { "Decrypt", "ciphertext", Sync(() => With.Decrypt(None, Empty)) },
        { "Decrypt", "plaintext", Sync(() => With.Decrypt(Empty, None)) },
        { "Decrypt, written", "plaintext", Sync(() => With.Decrypt(_ => { }, None)) },
        { "DecryptAsync", "ciphertext", () => With.DecryptAsync(None, Empty) },
        { "DecryptAsync", "plaintext", () => With.DecryptAsync(Empty, None) },
        { "DecryptAsync, written", "plaintext", () => With.DecryptAsync((_, _) => Task.CompletedTask, None) },
        { "DecryptReader", "ciphertext", Sync(() => With.DecryptReader(None)) },
        { "DecryptReaderAsync", "ciphertext", () => With.DecryptReaderAsync(None).AsTask() },
        { "DecryptDetached", "header", Sync(() => With.DecryptDetached(None, Empty, Empty)) },
        { "DecryptDetached", "payload", Sync(() => With.DecryptDetached(Empty, None, Empty)) },
        { "DecryptDetached", "plaintext", Sync(() => With.DecryptDetached(Empty, Empty, None)) },
        { "DecryptDetachedAsync", "header", () => With.DecryptDetachedAsync(None, Empty, Empty) },
        { "DecryptDetachedAsync", "payload", () => With.DecryptDetachedAsync(Empty, None, Empty) },
        { "DecryptDetachedAsync", "plaintext", () => With.DecryptDetachedAsync(Empty, Empty, None) },
        { "UnwrapFileKey", "header", Sync(() => With.UnwrapFileKey(null!)) },
    };

    // By the name of the parameter, so before anything is read or written: a copy to a null stream
    // fails too, but only once the header is out.
    [Theory]
    [MemberData(nameof(MethodsGivenNull))]
    public async Task AMethodGivenNull_SaysWhichArgumentItIs(string method, string parameter, Func<Task> call)
    {
        _ = method;
        await Assert.ThrowsAsync<ArgumentNullException>(parameter, call);
    }

    private static Func<Task> Sync(Action call) => () =>
    {
        call();
        return Task.CompletedTask;
    };

    public static TheoryData<string, Func<IIdentity>> EveryIdentity => new()
    {
        { "X25519", X25519Identity.Generate },
        { "ML-KEM-768-X25519", MlKem768X25519Identity.Generate },
        { "passphrase", () => new Passphrase("pw") },
        { "SSH Ed25519", () => SshEd25519Identity.Parse(SshKeys.Ed25519Pem()) },
        { "SSH RSA", () => SshRsaIdentity.Parse(SshKeys.RsaPem()) },
        { "plugin", () => PluginIdentity.Parse(Bech32.Encode("AGE-PLUGIN-FROOD-", [1]).ToUpperInvariant()) },
        { "file key", () => new FileKeyIdentity(FileKey.From(new byte[FileKey.Size])) },
    };

    [Theory]
    [MemberData(nameof(EveryIdentity))]
    public void AnIdentityGivenNull_ThrowsArgumentNullException(string which, Func<IIdentity> make)
    {
        Assert.True(which.Length > 0);
        using var identity = make();

        Assert.Throws<ArgumentNullException>(() => identity.TryUnwrap(null!, new byte[FileKey.Size]));
    }

    // --- a small RSA key is refused where it would be used, as go-age refuses it ----------------

    // go-age decrypts with an RSA key of any size, and so does AgeSharp; neither encrypts to one
    // under 2048 bits. The identity still has a recipient, as the interface says it has: it is
    // wrapping to it that is refused.
    [Fact]
    public void ASmallRsaIdentity_HasARecipient_WhichRefusesToWrap()
    {
        using var rsa = RSA.Create(1024);
        using var identity = SshRsaIdentity.Parse(rsa.ExportRSAPrivateKeyPem());

        var recipient = identity.Recipient;
        Assert.Same(recipient, ((IIdentityWithRecipient)identity).Recipient);
        Assert.StartsWith("ssh-rsa ", recipient.ToString(), StringComparison.Ordinal);

        var ex = Assert.Throws<AgeException>(() => new Recipients(recipient).Encrypt("x"u8));
        Assert.Equal("RSA key must be at least 2048 bits, got 1024", ex.Message);
    }

    // The same key read as a recipient is refused at once, as before.
    [Fact]
    public void ASmallRsaRecipientLine_IsStillRefusedWhenParsed()
    {
        using var rsa = RSA.Create(1024);
        using var identity = SshRsaIdentity.Parse(rsa.ExportRSAPrivateKeyPem());

        var ex = Assert.Throws<FormatException>(() => Recipients.ParseOne(identity.Recipient.ToString()));
        Assert.Equal("RSA key must be at least 2048 bits, got 1024", ex.Message);
    }

    // A passphrase-protected key is no different here. go-age refuses it when it is read, as AgeSharp
    // once did, so that a file made for it long ago cannot be opened at all.
    [Fact]
    public void ASmallProtectedRsaIdentity_Decrypts_AndRefusesToWrap()
    {
        var asked = 0;
        var pem = File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "TestData", "EncryptedSsh", "rsa_1024_aes256ctr"));

        using var identity = SshIdentity.Parse(pem, () =>
        {
            asked++;
            return "hunter2".ToCharArray();
        });

        var recipient = ((IIdentityWithRecipient)identity).Recipient;
        var refused = Assert.Throws<AgeException>(() => new Recipients(recipient).Encrypt("x"u8));
        Assert.Equal("RSA key must be at least 2048 bits, got 1024", refused.Message);
        Assert.Equal(0, asked);

        // Neither AgeSharp nor go-age writes such a stanza any more, so the test makes one: the
        // file key under RSA-OAEP with SHA-256 and age's label, tagged with the key's fingerprint.
        byte[] fileKey = [.. Enumerable.Range(1, 16).Select(i => (byte)i)];
        var wire = Convert.FromBase64String(recipient.ToString()!.Split(' ')[1]);
        var oaep = new Org.BouncyCastle.Crypto.Encodings.OaepEncoding(
            new Org.BouncyCastle.Crypto.Engines.RsaBlindedEngine(),
            new Org.BouncyCastle.Crypto.Digests.Sha256Digest(), new Org.BouncyCastle.Crypto.Digests.Sha256Digest(),
            "age-encryption.org/v1/ssh-rsa"u8.ToArray());
        oaep.Init(true, Org.BouncyCastle.Crypto.Utilities.OpenSshPublicKeyUtilities.ParsePublicKey(wire));
        var stanza = new Stanza("ssh-rsa", [Base64Unpadded.Encode(SHA256.HashData(wire).AsSpan(0, 4))], oaep.ProcessBlock(fileKey, 0, fileKey.Length));

        var unwrapped = new byte[FileKey.Size];
        Assert.True(identity.TryUnwrap([stanza], unwrapped));
        Assert.Equal(fileKey, unwrapped);
        Assert.Equal(1, asked);
    }

    // --- an RSA key whose primes are none opens nothing -----------------------------------------

    // A key file does not say so. go-age finds out about the first prime when it reads the key, which
    // takes more than a second for the largest ones, and about the second when it decrypts: that is no
    // match, as every RSA decryption that fails. BouncyCastle finds out in two ways: the result is
    // wrong, or the random number it blinds with has a factor in common with the modulus. If that is
    // made of small primes, one number in seven has.
    [Theory]
    [InlineData(false, 1)]
    [InlineData(true, 100)]
    public void AnRsaIdentityWhosePrimesAreNone_MatchesNoFile(bool ofSmallPrimes, int times)
    {
        using var identity = SshIdentity.Parse(SshKeys.RsaOpenSshPem(ofSmallPrimes ? OfSmallPrimes : WithAWrongSecondPrime)) as SshRsaIdentity;
        var file = new Recipients(identity!.Recipient).Encrypt("x"u8);

        for (; times > 0; times--)
            Assert.Throws<NoIdentityMatchException>(() => new Identities(identity).Decrypt(file));
    }

    [SkippableFact]
    public void Interop_AnRsaIdentityWithAWrongSecondPrime_MatchesNoFileInGoAgeEither()
    {
        Skip.IfNot(AgeCli.Available, "age CLI not found on PATH");
        var file = AgeCli.Encrypt("x"u8.ToArray(), armored: false, SshKeys.RsaAuthorizedKey(WithAWrongSecondPrime));

        var ex = Assert.Throws<InvalidOperationException>(() => AgeCli.Decrypt(SshKeys.RsaOpenSshPem(WithAWrongSecondPrime), file));

        Assert.Contains("no identity matched", ex.Message, StringComparison.Ordinal);
    }

    private static readonly RsaPrivateCrtKeyParameters WithAWrongSecondPrime = SshKeys.RsaKey(SshKeys.NewRsaKey().P, SshKeys.NoSmallFactors(1025));

    // Of primes that BouncyCastle, which looks for smaller ones, does not find.
    private static readonly RsaPrivateCrtKeyParameters OfSmallPrimes = SshKeys.RsaKey(ProductOfPrimes(751, 1481), ProductOfPrimes(1483, 2207));

    private static BigInteger ProductOfPrimes(int from, int to) =>
        Enumerable.Range(from, to - from + 1).Where(n => Enumerable.Range(2, n - 2).All(d => n % d != 0))
            .Aggregate(BigInteger.One, (product, prime) => product.Multiply(BigInteger.ValueOf(prime)));

    // --- a plugin's mistake is the plugin's -----------------------------------------------------

    [Theory]
    [InlineData("QUFB", 3)]
    [InlineData("", 0)]
    [InlineData("AAAAAAAAAAAAAAAAAAAAAAA", 17)]
    public void AFileKeyOfTheWrongSizeFromAPlugin_IsAPluginException(string body, int size)
    {
        var identity = PluginIdentity.Parse(Bech32.Encode("AGE-PLUGIN-FROOD-", [1]).ToUpperInvariant());
        var conn = new PluginConnection(new StringReader($"-> file-key 0\n{body}\n-> done\n\n"), new StringWriter());

        var ex = Assert.Throws<AgePluginException>(() => identity.UnwrapWithConnection(conn, [new Stanza("frood", [], [1])]));

        Assert.Equal($"the plugin sent a file key of {size} bytes; a file key is 16 bytes", ex.Message);
    }

    // --- a plugin author's mistake still ends in an exit code -----------------------------------

    private static readonly string FroodRecipient = Bech32.Encode("age1frood", [1]);
    private static readonly string FroodIdentity = Bech32.Encode("AGE-PLUGIN-FROOD-", [1]).ToUpperInvariant();

    [Fact]
    public void AnIdentityHandlerThatReturnsNull_IsThatIdentitysError()
    {
        var plugin = new AgePlugin("frood");
        plugin.HandleIdentity(_ => null!);

        var outcome = InProcessPlugin.Run(plugin, "identity-v1", conn =>
        {
            conn.WriteStanza("add-identity", [FroodIdentity], []);
            conn.WriteStanza("recipient-stanza", ["0", "frood"], [1]);
            conn.WriteStanza("done", [], []);
            var reply = conn.ReadStanza();
            conn.WriteStanza("ok", [], []);
            return reply;
        });

        AssertItsError(outcome, "identity");
    }

    [Fact]
    public void ARecipientHandlerThatReturnsNull_IsThatRecipientsError()
    {
        var plugin = new AgePlugin("frood");
        plugin.HandleRecipient(_ => null!);

        var outcome = InProcessPlugin.Run(plugin, "recipient-v1", conn =>
        {
            conn.WriteStanza("add-recipient", [FroodRecipient], []);
            conn.WriteStanza("wrap-file-key", [], new byte[16]);
            conn.WriteStanza("done", [], []);
            var reply = conn.ReadStanza();
            conn.WriteStanza("ok", [], []);
            return reply;
        });

        AssertItsError(outcome, "recipient");
    }

    [Fact]
    public void ARecipientThatWrapsToANullStanza_IsThatRecipientsError()
    {
        var plugin = new AgePlugin("frood");
        plugin.HandleRecipient(_ => new WrapsToNull());

        var outcome = InProcessPlugin.Run(plugin, "recipient-v1", conn =>
        {
            conn.WriteStanza("add-recipient", [FroodRecipient], []);
            conn.WriteStanza("wrap-file-key", [], new byte[16]);
            conn.WriteStanza("done", [], []);
            var reply = conn.ReadStanza();
            conn.WriteStanza("ok", [], []);
            return reply;
        });

        AssertItsError(outcome, "recipient");
    }

    // The plugin told the client which key failed, and exited as go-age's plugins do for one.
    private static void AssertItsError(InProcessPlugin.Outcome<(string Type, string[] Args, byte[] Body)?> outcome, string kind)
    {
        Assert.Null(outcome.ClientFailure);
        Assert.Equal(3, outcome.ExitCode);

        var reply = Assert.NotNull(outcome.Result);
        Assert.Equal("error", reply.Type);
        Assert.Equal([kind, "0"], reply.Args);
    }

    private sealed class WrapsToNull : IRecipient
    {
        public IReadOnlyList<Stanza> Wrap(ReadOnlySpan<byte> fileKey) => [null!];
    }
}
