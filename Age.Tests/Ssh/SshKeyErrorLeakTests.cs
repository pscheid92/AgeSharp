using System.Buffers.Binary;
using System.Text;
using AgeSharp;
using Xunit;

namespace Age.Tests.Ssh;

/// <summary>
/// What a damaged passphrase-protected SSH key says when it fails to decrypt. The ciphers
/// ssh-keygen uses by default (aes256-ctr) are not authenticated, so a damaged key decrypts to
/// something, and whatever reads that sees the private key: nothing it says about what it found
/// may reach an exception.
/// </summary>
public class SshKeyErrorLeakTests
{
    [Theory]
    // The key-type length, 0x0000000b, becomes 0x0000007b: "ssh-ed25519", the public key, then the private field.
    [InlineData("ed25519_aes256ctr", "ed25519_plain", 11, 0x70)]
    // The key-type length, 0x00000007, becomes 0x00000307: "ssh-rsa", n, e, d, iqmp and the start of p.
    [InlineData("rsa_aes256ctr", "rsa_plain", 10, 0x03)]
    public void AFlippedCiphertextByte_PutsNothingOfThePrivateKeyInTheError(string protectedKey, string plainKey, int offset, byte flip)
    {
        using var intact = SshIdentity.Parse(Key(protectedKey), () => "hunter2".ToCharArray());
        var file = new Recipients(((IIdentityWithRecipient)intact).Recipient).Encrypt("x"u8);

        var blob = Blob(Key(protectedKey));
        blob[SectionStart(blob) + offset] ^= flip;
        using var damaged = SshIdentity.Parse(Pem(blob), () => "hunter2".ToCharArray());

        var ex = Assert.Throws<AgeException>(() => new Identities(damaged).Decrypt(file));

        // Everything a log would hold: every message in the chain, and the types and traces.
        var said = ex.ToString();

        Assert.Equal("failed to decrypt the SSH key: unreadable SSH private key: what the passphrase decrypts is not a usable key", ex.Message);
        Assert.Null(ex.InnerException?.InnerException);
        Assert.DoesNotContain("key type", said, StringComparison.OrdinalIgnoreCase);

        foreach (var run in PrintableRuns(PrivateSection(plainKey), length: 6))
            Assert.DoesNotContain(run, said, StringComparison.Ordinal);
    }

    // A wrong passphrase for a legacy PEM key decrypts to bytes that are not a key, and SSH.NET
    // says what it made of them; the exception carries none of that either.
    [Fact]
    public void AWrongPassphraseForALegacyPemKey_CarriesNoInnerException()
    {
        using var identity = SshIdentity.Parse(Key("rsa_legacy_pem"), Key("rsa_plain.pub"), () => "hunter3".ToCharArray());
        var file = new Recipients(((IIdentityWithRecipient)identity).Recipient).Encrypt("x"u8);

        var ex = Assert.Throws<AgeIncorrectPassphraseException>(() => new Identities(identity).Decrypt(file));

        Assert.Null(ex.InnerException?.InnerException);
    }

    private static string Key(string name) =>
        File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "TestData", "EncryptedSsh", name));

    private static byte[] Blob(string pem) =>
        Convert.FromBase64String(string.Concat(pem.Split('\n').Where(l => !l.StartsWith("-----", StringComparison.Ordinal)).Select(l => l.Trim())));

    private static string Pem(byte[] blob) =>
        $"-----BEGIN OPENSSH PRIVATE KEY-----\n{Convert.ToBase64String(blob, Base64FormattingOptions.InsertLineBreaks)}\n-----END OPENSSH PRIVATE KEY-----\n";

    private static byte[] ReadString(byte[] data, ref int pos)
    {
        var length = (int)BinaryPrimitives.ReadUInt32BigEndian(data.AsSpan(pos));
        var value = data[(pos + 4)..(pos + 4 + length)];
        pos += 4 + length;
        return value;
    }

    // Where the private section starts in an openssh-key-v1 blob: after the magic, the cipher,
    // the KDF and its options, the key count, the public key, and the section's own length.
    private static int SectionStart(byte[] blob)
    {
        var pos = "openssh-key-v1\0".Length;
        ReadString(blob, ref pos);
        ReadString(blob, ref pos);
        ReadString(blob, ref pos);
        pos += 4;
        ReadString(blob, ref pos);
        return pos + 4;
    }

    // The private section of the unprotected twin of a fixture, after its check values and key
    // type: the same key the protected fixture holds.
    private static byte[] PrivateSection(string plainKey)
    {
        var blob = Blob(Key(plainKey));
        var section = blob[SectionStart(blob)..];
        var pos = 8;
        ReadString(section, ref pos);
        return section[pos..];
    }

    // Every run of printable ASCII in the bytes, as it would read in a message.
    private static IEnumerable<string> PrintableRuns(byte[] bytes, int length)
    {
        for (var i = 0; i + length <= bytes.Length; i++)
        {
            var run = bytes.AsSpan(i, length);

            if (!run.ContainsAnyExceptInRange((byte)0x21, (byte)0x7e))
                yield return Encoding.ASCII.GetString(run);
        }
    }
}
