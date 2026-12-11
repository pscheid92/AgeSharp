using AgeSharp;
using Xunit;

namespace Age.Tests.Crypto;

/// <summary>
/// An X25519 identity derives its public key on first use, not when it is created. These
/// pin that the first use gives the right key however it comes: by asking for the recipient,
/// by unwrapping, or by both at once on several threads.
/// </summary>
public class X25519IdentityPublicKeyTests
{
    private static readonly byte[] Plaintext = "derived on first use"u8.ToArray();

    [Fact]
    public void UnwrappingFirst_DerivesTheSameRecipient()
    {
        using var original = X25519Identity.Generate();
        var expected = original.Recipient.ToString();
        var ciphertext = Encrypt(original.Recipient);

        using var parsed = X25519Identity.Parse(original.ToSecretString());

        Assert.Equal(Plaintext, Decrypt(ciphertext, parsed));
        Assert.Equal(expected, parsed.Recipient.ToString());
    }

    [Fact]
    public async Task ConcurrentFirstUse_GivesEveryThreadTheSameKey()
    {
        using var original = X25519Identity.Generate();
        var expected = original.Recipient.ToString();
        var ciphertext = Encrypt(original.Recipient);
        var secret = original.ToSecretString();

        for (var round = 0; round < 50; round++)
        {
            using var identity = X25519Identity.Parse(secret);
            using var start = new Barrier(8);

            var results = Enumerable.Range(0, 8)
                .Select(i => Task.Factory.StartNew(() =>
                {
                    start.SignalAndWait();
                    return i % 2 == 0
                        ? identity.Recipient.ToString()
                        : Decrypt(ciphertext, identity).SequenceEqual(Plaintext) ? expected : "unwrap failed";
                }, TaskCreationOptions.LongRunning))
                .ToArray();

            Assert.All(await Task.WhenAll(results), r => Assert.Equal(expected, r));
        }
    }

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
