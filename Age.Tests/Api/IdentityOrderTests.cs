using AgeSharp;
using Xunit;

namespace Age.Tests.Api;

/// <summary>
/// The library's own identities are tried before any other, whatever order the caller gives,
/// as in go-age (age.go, decryptHdr). An SSH key or a plugin may ask the user something, a
/// passphrase or a touch; one that is not needed should not.
/// </summary>
public class IdentityOrderTests
{
    private static readonly byte[] Plaintext = "tried in order"u8.ToArray();

    public static TheoryData<string> DecryptionPaths => ["Decrypt", "DecryptReader", "DecryptDetached", "SeekableDecryptReader"];

    // go-age's TestDecryptNativeIdentitiesFirst, on every way in.
    [Theory]
    [MemberData(nameof(DecryptionPaths))]
    public void NativeIdentitiesAreTriedFirst(string path)
    {
        using var correct = X25519Identity.Generate();
        using var unrelated = X25519Identity.Generate();
        var other = new Probe("other");

        Assert.Equal(Plaintext, Decrypt(path, Encrypt(correct.Recipient), unrelated, other, correct));
        Assert.Empty(other.Calls);
    }

    [Theory]
    [InlineData("X25519")]
    [InlineData("ML-KEM-768-X25519")]
    [InlineData("a passphrase")]
    public void EveryNativeKind_IsTriedBeforeTheOthers(string kind)
    {
        IIdentity correct = kind switch
        {
            "X25519" => X25519Identity.Generate(),
            "ML-KEM-768-X25519" => MlKem768X25519Identity.Generate(),
            _ => new Passphrase("correct horse", 10),
        };
        using var disposed = (IDisposable)correct;
        var recipient = correct as IRecipient ?? ((IIdentityWithRecipient)correct).Recipient;
        var other = new Probe("other");

        Assert.Equal(Plaintext, Decrypt("Decrypt", Encrypt(recipient), other, correct));
        Assert.Empty(other.Calls);
    }

    [Fact]
    public void OtherIdentitiesKeepTheirOrder()
    {
        using var unrelated = X25519Identity.Generate();
        using var intended = X25519Identity.Generate();
        var calls = new List<string>();
        var first = new Probe("first", calls);
        var second = new Probe("second", calls);

        Assert.Throws<NoIdentityMatchException>(() =>
            Decrypt("Decrypt", Encrypt(intended.Recipient), first, unrelated, second));

        Assert.Equal(["first", "second"], calls);
    }

    // go-age's TestDecryptDoesNotReorderIdentities: the order is the library's to choose, not
    // the caller's array to rearrange.
    [Fact]
    public void TheCallersIdentitiesAreLeftAsTheyWere()
    {
        using var correct = X25519Identity.Generate();
        var other = new Probe("other");
        IIdentity[] identities = [other, correct];

        Decrypt("Decrypt", Encrypt(correct.Recipient), identities);

        Assert.Equal<IIdentity>([other, correct], identities);
    }

    [Fact]
    public void APassphraseProtectedSshKeyListedFirst_IsNotAskedFor_WhenAnotherKeyMatches()
    {
        using var x25519 = X25519Identity.Generate();
        var plainSsh = (SshEd25519Identity)SshIdentity.Parse(Fixture("ed25519_plain"));
        var ciphertext = Encrypt(plainSsh.Recipient, x25519.Recipient);
        using var protectedSsh = (EncryptedSshIdentity)SshIdentity.Parse(Fixture("ed25519_aes256ctr"),
            () => throw new InvalidOperationException("the passphrase was asked for"));

        Assert.Equal(Plaintext, Decrypt("Decrypt", ciphertext, protectedSsh, x25519));
    }

    private static string Fixture(string name) =>
        File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "TestData", "EncryptedSsh", name));

    private static byte[] Encrypt(params IRecipient[] recipients)
    {
        using var output = new MemoryStream();
        new Recipients(recipients).Encrypt(new MemoryStream(Plaintext), output);
        return output.ToArray();
    }

    private static byte[] Decrypt(string path, byte[] ciphertext, params IIdentity[] identities)
    {
        switch (path)
        {
            case "Decrypt":
            {
                using var output = new MemoryStream();
                new Identities(identities).Decrypt(new MemoryStream(ciphertext), output);
                return output.ToArray();
            }
            case "DecryptReader":
            {
                using var reader = new Identities(identities).DecryptReader(new NonSeekableStream(new MemoryStream(ciphertext)));
                using var output = new MemoryStream();
                reader.CopyTo(output);
                return output.ToArray();
            }
            case "DecryptDetached":
            {
                using var header = new MemoryStream();
                using var payload = new MemoryStream();
                // Split the file the way EncryptDetached would have: the header ends at the MAC line.
                var offset = AgeHeader.Read(new MemoryStream(ciphertext)).PayloadOffset!.Value;
                header.Write(ciphertext, 0, (int)offset);
                payload.Write(ciphertext, (int)offset, ciphertext.Length - (int)offset);
                header.Position = payload.Position = 0;
                using var output = new MemoryStream();
                new Identities(identities).DecryptDetached(header, payload, output);
                return output.ToArray();
            }
            case "SeekableDecryptReader":
            {
                using var seekable = new Identities(identities).DecryptReader(new MemoryStream(ciphertext));
                var plaintext = new byte[seekable.Length];
                seekable.ReadAt(0, plaintext);
                return plaintext;
            }
            default:
                throw new ArgumentOutOfRangeException(nameof(path));
        }
    }

    /// <summary>An identity that matches nothing, and records that it was asked.</summary>
    private sealed class Probe(string name, List<string>? log = null) : IIdentity
    {
        public List<string> Calls { get; } = log ?? [];

        public bool TryUnwrap(IReadOnlyList<Stanza> stanzas, Span<byte> fileKey)
        {
            Calls.Add(name);
            return false;
        }
    }
}
