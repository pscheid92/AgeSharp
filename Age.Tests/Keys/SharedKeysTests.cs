using System.Diagnostics;
using System.Text;
using AgeSharp;
using Xunit;

namespace Age.Tests.Keys;

/// <summary>
/// One recipient and one identity serve several threads at once, as in a web server that encrypts and
/// decrypts for everyone: each kind of key but a plugin's, from its first use on, when the identity may
/// still have to be unlocked or derive its public key.
/// </summary>
public class SharedKeysTests
{
    private const int Threads = 8;

    // Long enough for the threads to meet in a step that takes only microseconds.
    private static readonly TimeSpan Round = TimeSpan.FromMilliseconds(100);

    // Two chunks, so that the threads are inside the payload at the same time too.
    private static readonly byte[] Plaintext = Enumerable.Range(0, 100_000).Select(i => (byte)(i * 31)).ToArray();

    private static readonly Dictionary<string, Func<Func<char[]>, (IRecipient Recipient, IIdentity Identity)>> Kinds = new()
    {
        ["X25519"] = _ => Load(X25519Identity.Parse, X25519Identity.Generate().ToSecretString()),
        ["post-quantum"] = _ => Load(MlKem768X25519Identity.Parse, MlKem768X25519Identity.Generate().ToSecretString()),
        ["ssh-ed25519"] = _ => Load(SshIdentity.Parse, SshKey("ed25519_plain")),
        ["ssh-rsa"] = _ => Load(SshIdentity.Parse, SshKey("rsa_plain")),
        ["ssh-ed25519, protected"] = ask => Load(key => SshIdentity.Parse(key, ask), SshKey("ed25519_aes256ctr")),
        ["ssh-rsa, protected"] = ask => Load(key => SshIdentity.Parse(key, ask), SshKey("rsa_aes256ctr")),
        ["passphrase"] = _ =>
        {
            var passphrase = new Passphrase("hunter2", workFactor: 2);
            return (passphrase, passphrase);
        },
        ["identity file, protected"] = ask =>
        {
            var identity = X25519Identity.Generate();
            using var passphrase = new Passphrase("hunter2", workFactor: 2);
            var file = new Recipients(passphrase).Encrypt(Encoding.UTF8.GetBytes(identity.ToSecretString()));
            return (identity.Recipient, new EncryptedIdentityFile(file, ask));
        },
    };

    public static TheoryData<string> EveryKind => [.. Kinds.Keys];

    [Theory]
    [MemberData(nameof(EveryKind))]
    public async Task ManyThreads_ShareOneKey(string kind)
    {
        for (var round = 0; round < 5; round++)
        {
            var asked = 0;
            var (recipient, identity) = Kinds[kind](() =>
            {
                Interlocked.Increment(ref asked);
                return "hunter2".ToCharArray();
            });
            var to = new Recipients(recipient);
            using var with = new Identities(identity);
            using var start = new Barrier(Threads);

            var threads = Enumerable.Range(0, Threads).Select(_ => Task.Factory.StartNew(() =>
            {
                start.SignalAndWait();
                var time = Stopwatch.StartNew();

                do
                    Assert.Equal(Plaintext, with.Decrypt(to.Encrypt(Plaintext)));
                while (time.Elapsed < Round);
            }, TaskCreationOptions.LongRunning));

            await Task.WhenAll(threads);
            Assert.Equal(kind.EndsWith("protected") ? 1 : 0, asked);
        }
    }

    // Loaded twice, so that the identity the threads get has not been used for the recipient.
    private static (IRecipient, IIdentity) Load(Func<string, IIdentity> parse, string key) =>
        (((IIdentityWithRecipient)parse(key)).Recipient, parse(key));

    private static string SshKey(string name) =>
        File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "TestData", "EncryptedSsh", name));
}
