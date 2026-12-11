using AgeSharp;
using Xunit;

namespace Age.Tests.Keys.Tagged;

/// <summary>
/// The tagged recipient types (<c>age1tag1…</c>, <c>age1tagpq1…</c>) against go-age. Their keys
/// live on hardware, so no implementation decrypts for them itself: a plugin does. go-age has a
/// test plugin, <c>age-plugin-tagtest</c>, that holds two fixed keys in place of the hardware,
/// and the recipients here are that plugin's.
/// </summary>
/// <remarks>
/// What matters most is the first pairing: AgeSharp encrypts, and go-age's plugin, run by
/// go-age's <c>age</c>, decrypts. That is AgeSharp's HPKE, both KEMs and the tag, read by an
/// implementation that shares no code with it; until this test, the suite opened such a stanza
/// only with code of its own. The other pairings put AgeSharp's plugin client in front of a
/// plugin written in Go.
/// <para>
/// The plugin is not in go-age's release archives. CI builds it from the source of the same
/// version (<c>go install filippo.io/age/tag/internal/age-plugin-tagtest@v…</c>) and checks it
/// is there; without it on PATH the tests are skipped, as the other interop tests are without
/// <c>age</c>.
/// </para>
/// </remarks>
[Collection(ProcessPath.Collection)]
public class TaggedRecipientInteropTests
{
    private const string Plugin = "age-plugin-tagtest";

    private static readonly byte[] Plaintext = "for a hardware key, read by another implementation"u8.ToArray();

    // The plugin's identity carries no data: every copy of the plugin holds the same two keys.
    // It is what age -j tagtest uses.
    private static readonly string Identity = new AgePlugin("tagtest").EncodeIdentity([]);

    public static TheoryData<string, string, string> Pairings()
    {
        var data = new TheoryData<string, string, string>();

        foreach (var kind in new[] { "p256tag", "mlkem768p256tag" })
        {
            data.Add(kind, "agesharp", "age");
            data.Add(kind, "agesharp", "agesharp");
            data.Add(kind, "age", "agesharp");
        }

        return data;
    }

    [SkippableTheory]
    [MemberData(nameof(Pairings))]
    public void WhatOneEncryptsToATaggedRecipient_GoAgesPluginDecrypts(string kind, string encryptor, string decryptor)
    {
        Skip.IfNot(AgeCli.Available, "age CLI not found on PATH");
        Skip.If(ReferenceCli.Find(Plugin) is null, $"{Plugin} not found on PATH");

        var recipient = GoAgeRecipient(kind);

        var ciphertext = encryptor == "agesharp"
            ? new Recipients(Recipients.ParseOne(recipient)).Encrypt(Plaintext)
            : AgeCli.Encrypt(Plaintext, armored: false, recipient);

        var plaintext = decryptor == "agesharp"
            ? new Identities(PluginIdentity.Parse(Identity)).Decrypt(ciphertext)
            : AgeCli.Decrypt(Identity + "\n", ciphertext);

        Assert.Equal(Plaintext, plaintext);
    }

    // The recipients are native ones here, not plugin recipients: nothing but AgeSharp's own
    // code runs to encrypt to them.
    [Theory]
    [InlineData("p256tag", typeof(P256TagRecipient))]
    [InlineData("mlkem768p256tag", typeof(MlKem768P256TagRecipient))]
    public void TheRecipientsEncryptedToHere_AreAgeSharpsOwn(string kind, Type expected) =>
        Assert.IsType(expected, Recipients.ParseOne(GoAgeRecipient(kind)));

    private static string GoAgeRecipient(string kind) =>
        File.ReadAllLines(Path.Combine(AppContext.BaseDirectory, "TestData", "Hpke", "goage-plugin-tagtest-recipients.txt"))
            .Where(line => !line.StartsWith('#'))
            .Select(line => line.Split(' '))
            .Single(fields => fields[0] == kind)[1];
}
