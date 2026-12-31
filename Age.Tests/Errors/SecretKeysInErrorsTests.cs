using System.Text;
using AgeSharp;
using AgeSharp.Crypto.Encodings;
using Xunit;

namespace Age.Tests.Errors;

/// <summary>
/// No error repeats a secret key given in the wrong place, which would put it in a log: not
/// where the encrypted file belongs, not as a line inside one, and not where armor begins. The
/// error says that a key is there, and does not show the line that holds it. For a key given
/// where a recipient belongs, see <see cref="NewcomerMistakesTests"/>.
/// </summary>
public class SecretKeysInErrorsTests
{
    private const string NotShown = "holds what looks like an identity (a secret key), so it is not shown";
    private const string BeginMarker = "-----BEGIN AGE ENCRYPTED FILE-----";

    // Where the key is in the file, and what the error says. Where something else stands before
    // the key, that is shown, and nothing after it.
    public static TheoryData<string, Func<string, string>, string> FilesHoldingAKey => new()
    {
        { "the key", key => key, $"not an age file: its first line {NotShown}" },
        { "the key and a line end", key => key + "\n", $"not an age file: its first line {NotShown}" },
        { "the key and a CRLF", key => key + "\r\n", $"not an age file: its first line {NotShown}" },
        { "the key in lower case", key => key.ToLowerInvariant() + "\n", $"not an age file: its first line {NotShown}" },
        { "the key after a space", key => " " + key + "\n", $"not an age file: its first line {NotShown}" },
        { "the key after other text", key => "my key: " + key, $"not an age file: its first line {NotShown}" },
        { "the key before text that is not ASCII", key => key + " \u2014 mine\n", $"not an age file: its first line {NotShown}" },
        { "the key after a byte order mark", key => "\uFEFF" + key + "\n", "not an age file: it starts with \"\\xef\", not \"age-encryption.org/v1\"" },
        { "a key file with comments", key => $"# created: 2026-12-24\n# public key: age1...\n{key}\n", "not an age file: its first line is \"# created: 2026-12-24\", not \"age-encryption.org/v1\"" },
        { "the key after the version", key => $"age-encryption.org/v1 {key}\n", $"unsupported version: a line that {NotShown}" },
        { "the key as a line of the header", key => $"age-encryption.org/v1\n{key}\n--- mac\n", $"unexpected line in header: a line that {NotShown}" },
        { "the key after the dashes of the MAC line", key => $"age-encryption.org/v1\n---{key}\n", $"expected MAC line starting with '--- ', got: a line that {NotShown}" },
    };

    [Theory]
    [MemberData(nameof(FilesHoldingAKey))]
    public async Task AnIdentityInTheFile_IsNeverRepeated(string what, Func<string, string> file, string message)
    {
        using var identity = X25519Identity.Generate();
        var with = new Identities(identity);

        foreach (var key in Keys())
        {
            var bytes = Encoding.UTF8.GetBytes(file(key));

            foreach (var (way, read) in WaysToRead.All(with))
                AssertHides(key, message, $"{what}, {way}", await Assert.ThrowsAsync<AgeFormatException>(() => read(bytes)));
        }
    }

    // The likeliest way to do it: a key file that was never encrypted, given as one that is.
    [Theory]
    [MemberData(nameof(FilesHoldingAKey))]
    public void APlainKeyFileGivenAsAnEncryptedOne_IsNeverRepeated(string what, Func<string, string> file, string message)
    {
        using var recipient = X25519Identity.Generate();
        var ciphertext = new Recipients(recipient.Recipient).Encrypt("x"u8);

        foreach (var key in Keys())
        {
            using var keyFile = new EncryptedIdentityFile(Encoding.UTF8.GetBytes(file(key)), () => "passphrase".ToCharArray());

            AssertHides(key, message, what, Assert.Throws<AgeFormatException>(() => new Identities(keyFile).Decrypt(ciphertext)));
        }
    }

    public static TheoryData<string, Func<string, string>> ArmorHoldingAKey => new()
    {
        { "the key", key => key + "\n" },
        { "the key without a line end", key => key },
        { "the key in lower case", key => key.ToLowerInvariant() + "\n" },
        { "the key after a space", key => " " + key + "\n" },
        { "the key before the begin marker", key => key + BeginMarker + "\n" },
        { "the key after the begin marker", key => BeginMarker + key + "\n" },
    };

    // Armor.Decode reads armor and nothing else. The ways that decrypt take a file for armor when
    // it starts with the marker.
    [Theory]
    [MemberData(nameof(ArmorHoldingAKey))]
    public async Task AnIdentityWhereArmorBegins_IsNeverRepeated(string what, Func<string, string> armor)
    {
        using var identity = X25519Identity.Generate();

        foreach (var key in Keys())
        {
            var text = armor(key);
            var decrypting = text.StartsWith(BeginMarker, StringComparison.Ordinal) ? WaysToRead.Decrypting(new Identities(identity)) : [];

            foreach (var (way, read) in decrypting.Append(WaysToRead.DecodingArmor))
                AssertHides(key, $"expected begin marker, got: a line that {NotShown}", $"{what}, {way}",
                    await Assert.ThrowsAsync<AgeFormatException>(() => read(Encoding.ASCII.GetBytes(text))));
        }
    }

    // The marker starts as a private key's PEM block does. One that is not quite right is no
    // secret, and has to be seen to be put right.
    [Fact]
    public void ABeginMarkerThatIsNotQuiteRight_IsStillShown()
    {
        var ex = Assert.Throws<AgeFormatException>(() =>
            Armor.Decode(new MemoryStream(Encoding.ASCII.GetBytes(BeginMarker + " \n")), Stream.Null));

        Assert.Equal($"expected begin marker, got: \"{BeginMarker} \"", ex.Message);
    }

    // Something after the key makes the line look like an SSH public key: a type, then the key.
    [Fact]
    public void AnIdentityGivenAsAnSshRecipient_IsNeverRepeated()
    {
        foreach (var key in Keys())
        {
            foreach (var text in new[] { $"{key} work", $"{key.ToLowerInvariant()} work", $"{key}\twork laptop", $"ssh-ed25519 {key}", $"ssh-ed25519 AAAA {key}", $"# mine\n{key} work\n" })
                AssertNoSshRecipientParserRepeats(key[(key.LastIndexOf('1') + 1)..], text);
        }
    }

    // Nothing says of these that they are secret: a key whose name is misspelt, and a line from the
    // middle of a private key file. So a type that no SSH key has is not repeated.
    [Fact]
    public void ASecretThatDoesNotLookLikeOne_IsNeverRepeatedAsAnSshKeyType()
    {
        using var identity = X25519Identity.Generate();
        var key = identity.ToSecretString();
        var line = SshKeys.RsaPem().Split('\n')[3].Trim();

        AssertNoSshRecipientParserRepeats(key[(key.LastIndexOf('1') + 1)..], key.Replace("SECRET", "SECERT", StringComparison.Ordinal) + " work");
        AssertNoSshRecipientParserRepeats(line, line + " work");
        AssertNoSshRecipientParserRepeats(line, "ssh-" + line + " work");
    }

    // The same key, given to everything else that reads keys, alone, in a file and in a protected one.
    [Fact]
    public void AMisspeltIdentity_IsNeverRepeated()
    {
        using var identity = X25519Identity.Generate();
        using var postQuantum = MlKem768X25519Identity.Generate();
        using var passphrase = new Passphrase("pw", 1);

        foreach (var key in new[] { identity.ToSecretString(), postQuantum.ToSecretString(), Bech32.Encode("age-plugin-test-", new byte[32]).ToUpperInvariant() })
        {
            var data = key[(key.LastIndexOf('1') + 1)..];

            foreach (var text in new[]
                     {
                         key.Replace("SECRET", "SECERT").Replace("PLUGIN", "PLUIGN"), key[4..], data, key[..^1] + "b", key.Replace("AGE-", "AGE- ").Replace("KEY", "KYE").Replace("PLUGIN", "PLUIGN"),
                     })
            {
                var file = $"# mine\n{text}\n";
                var locked = new Recipients(passphrase).Encrypt(System.Text.Encoding.UTF8.GetBytes(file));

                foreach (var parse in new Action[]
                         {
                             () => Identities.Parse(file), () => Identities.ParseOne(text), () => X25519Identity.Parse(text), () => MlKem768X25519Identity.Parse(text),
                             () => PluginIdentity.Parse(text), () => SshIdentity.Parse(text), () => SshIdentity.Parse(text, () => null),
                             () => new Identities(new EncryptedIdentityFile(locked, () => "pw".ToCharArray())).Decrypt(new Recipients(identity.Recipient).Encrypt("x"u8.ToArray())),
                             () => Recipients.Parse(file), () => Recipients.ParseOne(text), () => X25519Recipient.Parse(text), () => MlKem768X25519Recipient.Parse(text),
                             () => P256TagRecipient.Parse(text), () => MlKem768P256TagRecipient.Parse(text), () => PluginRecipient.Parse(text), () => Recipients.ParsePostQuantum(file),
                         })
                {
                    var ex = Record.Exception(parse);
                    Assert.True(ex is FormatException or AgeException, $"{ex}");
                    Assert.DoesNotContain(data[..6], ex.ToString(), StringComparison.OrdinalIgnoreCase);
                    Assert.DoesNotContain(data[^7..^1], ex.ToString(), StringComparison.OrdinalIgnoreCase);
                }
            }
        }
    }

    // The likeliest one: a Nostr secret key, which is Bech32 as well.
    [Fact]
    public void AnotherProgramsSecretKey_IsNotRepeatedByThePluginRecipientParser()
    {
        var key = Bech32.Encode("nsec", new byte[32]);

        var ex = Assert.Throws<FormatException>(() => PluginRecipient.Parse(key));

        Assert.Equal("invalid recipient encoding: a plugin recipient starts with age1 and the plugin's name", ex.Message);
        Assert.DoesNotContain(key[5..], ex.ToString(), StringComparison.Ordinal);
    }

    // --- helpers ------------------------------------------------------------------------------

    private static IEnumerable<string> Keys()
    {
        using var x25519 = X25519Identity.Generate();
        using var postQuantum = MlKem768X25519Identity.Generate();

        yield return x25519.ToSecretString();
        yield return postQuantum.ToSecretString();
        yield return new AgePlugin("example").EncodeIdentity([1, 2, 3, 4, 5, 6, 7, 8]);
    }

    private static void AssertNoSshRecipientParserRepeats(string secret, string text)
    {
        foreach (var parse in new Action<string>[]
                 {
                     s => SshEd25519Recipient.Parse(s), s => SshRsaRecipient.Parse(s), s => Recipients.ParseOne(s),
                     s => Recipients.Parse(s), s => SshIdentity.Parse(SshKeys.Ed25519Pem(), s, () => null),
                 })
        {
            var shown = Assert.Throws<FormatException>(() => parse(text)).ToString();

            foreach (var part in new[] { secret[..6], secret[^6..] })
                Assert.DoesNotContain(part, shown, StringComparison.OrdinalIgnoreCase);
        }
    }

    // The whole exception, as a log shows it: its message, and those inside it. What is secret
    // starts after the last 1, which separates a Bech32 key's name from its data.
    private static void AssertHides(string key, string message, string what, AgeFormatException ex)
    {
        var secret = key[(key.LastIndexOf('1') + 1)..];

        foreach (var part in new[] { secret[..6], secret[^6..] })
            Assert.False(ex.ToString().Contains(part, StringComparison.OrdinalIgnoreCase), $"{what}: the key is repeated");

        Assert.Equal(message, ex.Message);
    }
}
