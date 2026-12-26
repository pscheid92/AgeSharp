using AgeSharp;
using AgeSharp.Ssh.Keys;
using Xunit;

namespace Age.Tests.Ssh;

/// <summary>
/// Unprotected OpenSSH keys that ssh-keygen would not write but OpenSSH and go-age read:
/// padding longer than a block (PuTTYgen pads 1–16 bytes), a comment ending in a byte that
/// looks like padding, and numbers with a redundant leading zero. The fixtures are
/// <c>ed25519_plain</c> and <c>rsa_plain</c> rewritten; each one is checked with
/// <c>ssh-keygen -y</c>, and go-age decrypts with it. <see cref="MalformedOpenSshKeyTests"/> has
/// files that OpenSSH refuses.
/// </summary>
public class OpenSshKeyQuirksTests
{
    private static readonly byte[] Plaintext = "read as openssh reads it"u8.ToArray();

    public static TheoryData<string, string> Quirky => new()
    {
        { "ed25519_plain_padding_full_block", "ed25519_plain" },
        { "ed25519_plain_padding_29_bytes", "ed25519_plain" },
        { "ed25519_plain_comment_ends_in_01", "ed25519_plain" },
        { "rsa_plain_leading_zeros", "rsa_plain" },
    };

    [Theory]
    [MemberData(nameof(Quirky))]
    public void DecryptsWhatThePlainKeyWasEncryptedTo(string quirky, string plain)
    {
        var ciphertext = Encrypt(RecipientOf(SshIdentity.Parse(Key(plain))));

        Assert.Equal(Plaintext, Decrypt(ciphertext, SshIdentity.Parse(Key(quirky))));
    }

    [Theory]
    [MemberData(nameof(Quirky))]
    public void ItsRecipientIsThePlainKeys(string quirky, string plain)
    {
        var ciphertext = Encrypt(RecipientOf(SshIdentity.Parse(Key(quirky))));

        Assert.Equal(Plaintext, Decrypt(ciphertext, SshIdentity.Parse(Key(plain))));
    }

    [Theory]
    [MemberData(nameof(Quirky))]
    public void ThePassphraseOverloads_ReadItToo_WithoutAsking(string quirky, string plain)
    {
        var ciphertext = Encrypt(RecipientOf(SshIdentity.Parse(Key(plain))));

        Assert.Equal(Plaintext, Decrypt(ciphertext, SshIdentity.Parse(Key(quirky), NeverAsked)));
        Assert.Equal(Plaintext, Decrypt(ciphertext, SshIdentity.Parse(Key(quirky), Key(plain + ".pub"), NeverAsked)));
    }

    // Zeros besides the one that the modulus needs. The tag of the key's stanzas does not count them,
    // and neither does the fingerprint that ssh-keygen shows.
    [Theory]
    [InlineData(1, 0)]
    [InlineData(0, 1)]
    [InlineData(10, 10)]
    public void AnRsaPublicKeyWithMoreZerosThanItNeeds_IsThePlainKey(int beforeExponent, int beforeModulus)
    {
        var recipient = SshRsaRecipient.Parse(RsaPublicKeyWithZeros(beforeExponent, beforeModulus));

        Assert.Equal(SshRsaRecipient.Parse(Key("rsa_plain.pub")).ToString(), recipient.ToString());
        Assert.Equal(Plaintext, Decrypt(Encrypt(recipient), SshIdentity.Parse(Key("rsa_plain"))));
    }

    [SkippableFact]
    public void Interop_AgeEncryptsToAnRsaPublicKeyWithMoreZerosThanItNeeds_ThePlainKeyDecrypts()
    {
        Skip.IfNot(AgeCli.Available, "age CLI not found on PATH");
        var ciphertext = AgeCli.Encrypt(Plaintext, false, RsaPublicKeyWithZeros(1, 10));

        Assert.Equal(Plaintext, Decrypt(ciphertext, SshIdentity.Parse(Key("rsa_plain"))));
    }

    private static string RsaPublicKeyWithZeros(int beforeExponent, int beforeModulus)
    {
        var numbers = OpenSshKeyParts.Read(PemBlock.Read(Key("rsa_plain")).Content).Key;
        return $"ssh-rsa {Convert.ToBase64String(SshKeys.RsaPublicWire([.. new byte[beforeExponent], .. numbers[1]], [.. new byte[beforeModulus], .. numbers[0]]))}";
    }

    // Changed like these, the files are refused, by OpenSSH and go-age too.
    [Theory]
    [InlineData("ed25519_plain_padding_zeros", "its padding is not 1, 2, 3")]
    [InlineData("ed25519_plain_check_mismatch", "check values differ")]
    [InlineData("ed25519_plain_two_keys", "exactly one key, got 2")]
    public void AKeyOpenSshRefuses_IsRefused(string key, string because)
    {
        var ex = Assert.Throws<FormatException>(() => SshIdentity.Parse(Key(key)));

        Assert.Contains(because, ex.Message);
    }

    // With redundant leading zeros too, the numbers must make an RSA key: here n is not p·q.
    [Fact]
    public void AnRsaKeyWhoseNumbersDoNotBelongTogether_IsRefused()
    {
        var ex = Assert.Throws<FormatException>(() => SshIdentity.Parse(Key("rsa_plain_leading_zeros_unsound")));

        Assert.Contains("do not belong together", ex.Message);
    }

    [Fact]
    public void WhateverIsDoneToAQuirkyKey_OnlyFormatExceptionComesOut()
    {
        var original = KeyBlob("ed25519_plain_padding_29_bytes");
        var random = new Random(20261120);
        var attempts = int.Parse(Environment.GetEnvironmentVariable("AGESHARP_MUTATIONS") ?? "300");

        for (var attempt = 0; attempt < attempts; attempt++)
        {
            var blob = (byte[])original.Clone();

            for (var flips = random.Next(1, 4); flips > 0; flips--)
                blob[random.Next(blob.Length)] ^= (byte)(1 << random.Next(8));

            try
            {
                SshIdentity.Parse(Pem(blob));
            }
            catch (FormatException)
            {
            }
        }
    }

    [SkippableFact]
    public void Interop_AgeEncryptsToThePublicKey_TheQuirkyKeyDecrypts()
    {
        Skip.IfNot(AgeCli.Available, "age CLI not found on PATH");
        var ciphertext = AgeCli.Encrypt(Plaintext, false, Key("rsa_plain.pub").Trim());

        Assert.Equal(Plaintext, Decrypt(ciphertext, SshIdentity.Parse(Key("rsa_plain_leading_zeros"))));
    }

    private static char[]? NeverAsked() => throw new InvalidOperationException("the passphrase was asked for");

    private static string Key(string name) =>
        File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "TestData", "EncryptedSsh", name));

    private static byte[] KeyBlob(string name) =>
        Convert.FromBase64String(string.Concat(Key(name).Split('\n').Where(line => line.Length > 0 && !line.StartsWith("-----", StringComparison.Ordinal))));

    private static string Pem(byte[] blob) =>
        "-----BEGIN OPENSSH PRIVATE KEY-----\n"
        + Convert.ToBase64String(blob, Base64FormattingOptions.InsertLineBreaks).Replace("\r\n", "\n")
        + "\n-----END OPENSSH PRIVATE KEY-----\n";

    private static IRecipient RecipientOf(IIdentity identity) => identity switch
    {
        SshEd25519Identity ed25519 => ed25519.Recipient,
        SshRsaIdentity rsa => rsa.Recipient,
        _ => throw new InvalidOperationException(identity.GetType().Name),
    };

    private static byte[] Encrypt(IRecipient recipient)
    {
        using var output = new MemoryStream();
        new Recipients(recipient).Encrypt(new MemoryStream(Plaintext), output);
        return output.ToArray();
    }

    private static byte[] Decrypt(byte[] ciphertext, IIdentity identity)
    {
        using var output = new MemoryStream();
        new Identities(identity).Decrypt(new MemoryStream(ciphertext), output);
        return output.ToArray();
    }
}
