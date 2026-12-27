using System.Security.Cryptography;
using System.Text;
using AgeSharp;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Utilities;
using OuterLoop;
using Xunit;

namespace Age.Tests.Interop;

/// <summary>
/// Interop with Rust's <c>rage</c>, the second implementation AgeSharp must agree with, in the
/// shape of <see cref="InteropTests"/>. Every test skips cleanly when rage is not on PATH.
/// The post-quantum tests need rage 0.13 or later: with an earlier one they fail, because it
/// can't read an <c>AGE-SECRET-KEY-PQ-1…</c> identity.
/// </summary>
public class RageInteropTests
{
    private static byte[] MakePlaintext(int size)
    {
        var data = new byte[size];
        for (var i = 0; i < size; i++)
            data[i] = (byte)((i * 31 + 7) & 0xFF);
        return data;
    }


    // --- X25519: sizes straddling the 64 KiB chunk boundary × armor, both directions ---

    [SkippableTheory]
    [InlineData(0, false)]
    [InlineData(1, false)]
    [InlineData(65535, false)]
    [InlineData(65536, false)]
    [InlineData(65537, false)]
    [InlineData(1048576, false)]
    [InlineData(0, true)]
    [InlineData(1, true)]
    [InlineData(65535, true)]
    [InlineData(65536, true)]
    [InlineData(65537, true)]
    [InlineData(1048576, true)]
    public void X25519_EncryptWithCSharp_DecryptWithRage(int size, bool armored)
    {
        Skip.IfNot(RageCli.Available, "rage CLI not found on PATH");

        var identity = AgeUnderTest.GenerateX25519();
        var plaintext = MakePlaintext(size);

        var ciphertext = AgeUnderTest.Encrypt(plaintext, armored, identity.Recipient);

        Assert.Equal(plaintext, RageCli.Decrypt(identity.Identity + "\n", ciphertext));
    }

    // Every other way of decrypting (async over a pipe, the two writers, the seekable reader)
    // on files rage wrote, at the chunk boundaries.
    public static IEnumerable<object[]> DecryptionWays() =>
        from way in new[] { "PipeAsync", "Pushed", "PushedAsync", "Seekable", "SeekableAsync" }
        from size in new[] { 0, 65536, 65537 }
        from armored in new[] { false, true }
        select new object[] { way, size, armored };

    [SkippableTheory]
    [MemberData(nameof(DecryptionWays))]
    public void X25519_EncryptWithRage_DecryptEveryWayWithCSharp(string way, int size, bool armored)
    {
        Skip.IfNot(RageCli.Available, "rage CLI not found on PATH");

        var identity = AgeUnderTest.GenerateX25519();
        var plaintext = MakePlaintext(size);

        var ciphertext = RageCli.Encrypt(plaintext, armored, identity.Recipient);

        Assert.Equal(plaintext, AgeUnderTest.Decrypt(ciphertext, Enum.Parse<AgeUnderTest.Decryption>(way), identity.Identity));
    }

    // Every other way of encrypting (async, the two writers), judged by rage at the chunk
    // boundaries.
    public static IEnumerable<object[]> EncryptionWays() =>
        from way in new[] { "StreamAsync", "Pushed", "PushedAsync" }
        from size in new[] { 0, 65536, 65537 }
        from armored in new[] { false, true }
        select new object[] { way, size, armored };

    [SkippableTheory]
    [MemberData(nameof(EncryptionWays))]
    public void X25519_EncryptEveryWayWithCSharp_DecryptWithRage(string way, int size, bool armored)
    {
        Skip.IfNot(RageCli.Available, "rage CLI not found on PATH");

        var identity = AgeUnderTest.GenerateX25519();
        var plaintext = MakePlaintext(size);

        var ciphertext = AgeUnderTest.Encrypt(plaintext, armored, Enum.Parse<AgeUnderTest.Encryption>(way), identity.Recipient);

        Assert.Equal(plaintext, RageCli.Decrypt(identity.Identity + "\n", ciphertext));
    }

    [SkippableTheory]
    [InlineData(0, false)]
    [InlineData(1, false)]
    [InlineData(65535, false)]
    [InlineData(65536, false)]
    [InlineData(65537, false)]
    [InlineData(1048576, false)]
    [InlineData(0, true)]
    [InlineData(1, true)]
    [InlineData(65535, true)]
    [InlineData(65536, true)]
    [InlineData(65537, true)]
    [InlineData(1048576, true)]
    public void X25519_EncryptWithRage_DecryptWithCSharp(int size, bool armored)
    {
        Skip.IfNot(RageCli.Available, "rage CLI not found on PATH");

        var identity = AgeUnderTest.GenerateX25519();
        var plaintext = MakePlaintext(size);

        var ciphertext = RageCli.Encrypt(plaintext, armored, identity.Recipient);

        Assert.Equal(plaintext, AgeUnderTest.Decrypt(ciphertext, identity.Identity));
    }

    // --- Several recipients: every identity must decrypt what the other side produced ---

    [SkippableFact]
    public void MultipleRecipients_EncryptWithCSharp_EachIdentityDecryptsWithRage()
    {
        Skip.IfNot(RageCli.Available, "rage CLI not found on PATH");

        var first = AgeUnderTest.GenerateX25519();
        var second = AgeUnderTest.GenerateX25519();
        var plaintext = MakePlaintext(1000);

        var ciphertext = AgeUnderTest.Encrypt(plaintext, false, first.Recipient, second.Recipient);

        Assert.Equal(plaintext, RageCli.Decrypt(first.Identity + "\n", ciphertext));
        Assert.Equal(plaintext, RageCli.Decrypt(second.Identity + "\n", ciphertext));
    }

    [SkippableFact]
    public void MultipleRecipients_EncryptWithRage_EachIdentityDecryptsWithCSharp()
    {
        Skip.IfNot(RageCli.Available, "rage CLI not found on PATH");

        var first = AgeUnderTest.GenerateX25519();
        var second = AgeUnderTest.GenerateX25519();
        var plaintext = MakePlaintext(1000);

        var ciphertext = RageCli.Encrypt(plaintext, false, first.Recipient, second.Recipient);

        Assert.Equal(plaintext, AgeUnderTest.Decrypt(ciphertext, first.Identity));
        Assert.Equal(plaintext, AgeUnderTest.Decrypt(ciphertext, second.Identity));
    }

    // --- ML-KEM-768-X25519: both directions, binary + armored ---

    [SkippableTheory]
    [InlineData(false)]
    [InlineData(true)]
    public void MlKem_EncryptWithCSharp_DecryptWithRage(bool armored)
    {
        Skip.IfNot(RageCli.Available, "rage CLI not found on PATH");

        var identity = AgeUnderTest.GeneratePostQuantum();
        var plaintext = MakePlaintext(131072);

        var ciphertext = AgeUnderTest.Encrypt(plaintext, armored, identity.Recipient);

        Assert.Equal(plaintext, RageCli.Decrypt(identity.Identity + "\n", ciphertext));
    }

    [SkippableTheory]
    [InlineData(false)]
    [InlineData(true)]
    public void MlKem_EncryptWithRage_DecryptWithCSharp(bool armored)
    {
        Skip.IfNot(RageCli.Available, "rage CLI not found on PATH");

        var identity = AgeUnderTest.GeneratePostQuantum();
        var plaintext = MakePlaintext(131072);

        var ciphertext = RageCli.Encrypt(plaintext, armored, identity.Recipient);

        Assert.Equal(plaintext, AgeUnderTest.Decrypt(ciphertext, identity.Identity));
    }

    // rage keeps to the same policy as go-age and AgeSharp. Its error names the label that differs,
    // which tells this refusal from any other.
    [SkippableFact]
    public void MixedPqAndClassicRecipients_RejectedByBothImplementations()
    {
        Skip.IfNot(RageCli.Available, "rage CLI not found on PATH");

        var x25519 = AgeUnderTest.GenerateX25519();
        var pq = AgeUnderTest.GeneratePostQuantum();
        var plaintext = MakePlaintext(64);

        Assert.Throws<AgeUnderTest.Refused>(() =>
            AgeUnderTest.Encrypt(plaintext, armored: false, x25519.Recipient, pq.Recipient));
        var refusal = Assert.Throws<InvalidOperationException>(() =>
            RageCli.Encrypt(plaintext, armored: false, x25519.Recipient, pq.Recipient));
        Assert.Contains("postquantum", refusal.Message);
    }

    // --- SSH Ed25519, both directions ---

    [SkippableFact]
    public void SshEd25519_EncryptWithCSharp_DecryptWithRage()
    {
        Skip.IfNot(RageCli.Available, "rage CLI not found on PATH");

        var (authorizedKey, privateKeyPem) = GenerateSshEd25519();
        var plaintext = MakePlaintext(1000);

        var ciphertext = AgeUnderTest.Encrypt(plaintext, false, authorizedKey);

        Assert.Equal(plaintext, RageCli.Decrypt(privateKeyPem, ciphertext));
    }

    [SkippableFact]
    public void SshEd25519_EncryptWithRage_DecryptWithCSharp()
    {
        Skip.IfNot(RageCli.Available, "rage CLI not found on PATH");

        var (authorizedKey, privateKeyPem) = GenerateSshEd25519();
        var plaintext = MakePlaintext(1000);

        var ciphertext = RageCli.Encrypt(plaintext, false, authorizedKey);

        Assert.Equal(plaintext, AgeUnderTest.Decrypt(ciphertext, privateKeyPem));
    }

    private static (string AuthorizedKey, string PrivateKeyPem) GenerateSshEd25519()
    {
        var privateKey = new Ed25519PrivateKeyParameters(RandomNumberGenerator.GetBytes(32));
        var wire = OpenSshPublicKeyUtilities.EncodePublicKey(privateKey.GeneratePublicKey());
        var blob = Convert.ToBase64String(OpenSshPrivateKeyUtilities.EncodePrivateKey(privateKey));

        var pem = new StringBuilder("-----BEGIN OPENSSH PRIVATE KEY-----\n");
        for (var i = 0; i < blob.Length; i += 70)
            pem.Append(blob.AsSpan(i, Math.Min(70, blob.Length - i))).Append('\n');
        pem.Append("-----END OPENSSH PRIVATE KEY-----\n");

        return ($"ssh-ed25519 {Convert.ToBase64String(wire)} test@example.com", pem.ToString());
    }
}
