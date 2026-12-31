using System.Diagnostics;
using System.Text;
using AgeSharp;
using Xunit;

namespace Age.Tests.Keys;

/// <summary>
/// A key that one thread disposes while another uses it, as a timer that locks a password manager
/// does. The use ends as it would have, or in an <see cref="ObjectDisposedException"/>: never in
/// something made with a key that was cleared under it, such as a file that nobody can open, or the
/// recipient of the all-zero key, whose secret everybody knows.
/// </summary>
public class DisposedWhileInUseTests
{
    // Enough for a step of a microsecond to be hit a few times, and one of milliseconds too.
    private static readonly TimeSpan Time = TimeSpan.FromMilliseconds(300);

    private const string Plaintext = "the only copy";
    private const string WorkingPassphrase = "correct horse battery staple";

    // What is done with a key: how to load the key, what to do with it, and what that gives.
    private static readonly Dictionary<string, Func<(Func<IDisposable> Load, Func<IDisposable, string> Use, string Right)>> Uses = new()
    {
        ["taking the recipient of an X25519 key"] = () =>
        {
            var key = X25519Identity.Generate();
            var text = key.ToSecretString();
            return (() => X25519Identity.Parse(text), k => ((X25519Identity)k).Recipient.ToString(), key.Recipient.ToString());
        },
        ["taking the recipient of a post-quantum key"] = () =>
        {
            var key = MlKem768X25519Identity.Generate();
            var text = key.ToSecretString();
            return (() => MlKem768X25519Identity.Parse(text), k => ((MlKem768X25519Identity)k).Recipient.ToString()!, key.Recipient.ToString()!);
        },
        ["writing out an X25519 key"] = () =>
        {
            var text = X25519Identity.Generate().ToSecretString();
            return (() => X25519Identity.Parse(text), k => ((X25519Identity)k).ToSecretString(), text);
        },
        ["writing out a post-quantum key"] = () =>
        {
            var text = MlKem768X25519Identity.Generate().ToSecretString();
            return (() => MlKem768X25519Identity.Parse(text), k => ((MlKem768X25519Identity)k).ToSecretString(), text);
        },
        ["encrypting to a passphrase"] = () =>
            (NewPassphrase, k => Decrypt((Passphrase)NewPassphrase(), Encrypt((Passphrase)k)), Plaintext),
        ["decrypting with a passphrase"] = () => Decrypting(NewPassphrase, Encrypt((Passphrase)NewPassphrase())),
        ["decrypting with an X25519 key"] = () => Decrypting(UsedBefore, X25519Identity.Generate().ToSecretString()),
        ["decrypting with a post-quantum key"] = () => Decrypting(MlKem768X25519Identity.Parse, MlKem768X25519Identity.Generate().ToSecretString()),
        ["decrypting with an ssh-ed25519 key"] = () => Decrypting(SshIdentity.Parse,
            File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "TestData", "EncryptedSsh", "ed25519_plain"))),
        ["decrypting with a file key"] = () =>
        {
            using var alice = X25519Identity.Generate();
            var file = Encrypt(alice.Recipient);
            var bytes = new Identities(alice).UnwrapFileKey(AgeHeader.Read(new MemoryStream(file))).Bytes.ToArray();
            return Decrypting(() => new FileKeyIdentity(FileKey.From(bytes)), file);
        },
    };

    public static TheoryData<string> EveryUse => [.. Uses.Keys];

    [Theory]
    [MemberData(nameof(EveryUse))]
    public async Task AKeyDisposedWhileItIsUsed_IsNeverUsedHalfCleared(string what)
    {
        var (load, use, right) = Uses[what]();
        var takes = HowLongItTakes(load, use);
        var random = new Random(1);
        var wrong = new Dictionary<string, int>();
        var rounds = 0;

        for (var time = Stopwatch.StartNew(); rounds < 20 || time.Elapsed < Time; rounds++)
        {
            var key = load();
            using var start = new Barrier(2);

            // At any moment of the use, and most often near its start: some uses read the key in the
            // first microsecond and are at work with what they made of it for a hundred more.
            var after = Math.Pow(1.2 * takes, random.NextDouble());
            var disposing = Task.Factory.StartNew(() =>
            {
                start.SignalAndWait();
                for (var waited = Stopwatch.StartNew(); waited.ElapsedTicks < after;)
                {
                }

                key.Dispose();
            }, TaskCreationOptions.LongRunning);

            start.SignalAndWait();
            var gave = Outcome(() => use(key));
            await disposing;

            if (gave != right && gave != nameof(ObjectDisposedException))
                wrong[gave] = wrong.GetValueOrDefault(gave) + 1;
        }

        Assert.True(wrong.Count == 0, $"{what}, {rounds} times: {string.Join(", ", wrong.Select(w => $"{w.Value} times {Shortened(w.Key)}"))}");
    }

    // The promise of ToString holds whenever the key is disposed: a log line does not throw.
    [Fact]
    public async Task ToString_OfAKeyDisposedMeanwhile_DoesNotThrow()
    {
        for (var time = Stopwatch.StartNew(); time.Elapsed < Time;)
        {
            IIdentity[] keys = [X25519Identity.Generate(), MlKem768X25519Identity.Generate()];
            using var start = new Barrier(2);

            var disposing = Task.Factory.StartNew(() =>
            {
                start.SignalAndWait();
                foreach (var key in keys)
                    key.Dispose();
            }, TaskCreationOptions.LongRunning);

            start.SignalAndWait();
            Assert.All(keys, key => Assert.Contains("Identity(", key.ToString(), StringComparison.Ordinal));
            await disposing;
        }
    }

    // Its public key is known by then. To derive it is one more use of the key, which would find it cleared.
    private static X25519Identity UsedBefore(string key)
    {
        var identity = X25519Identity.Parse(key);
        _ = identity.Recipient;
        return identity;
    }

    private static IDisposable NewPassphrase() => new Passphrase(WorkingPassphrase, workFactor: 6);

    private static (Func<IDisposable>, Func<IDisposable, string>, string) Decrypting(Func<string, IIdentityWithRecipient> parse, string key) =>
        Decrypting(() => parse(key), Encrypt(parse(key).Recipient));

    private static (Func<IDisposable>, Func<IDisposable, string>, string) Decrypting(Func<IDisposable> load, byte[] file) =>
        (load, key => Decrypt((IIdentity)key, file), Plaintext);

    private static byte[] Encrypt(IRecipient recipient) => new Recipients(recipient).Encrypt(Encoding.UTF8.GetBytes(Plaintext));

    private static string Decrypt(IIdentity identity, byte[] file) => Encoding.UTF8.GetString(new Identities(identity).Decrypt(file));

    private static string Outcome(Func<string> use)
    {
        try
        {
            return use();
        }
        catch (Exception ex) when (ex is ObjectDisposedException or AgeException)
        {
            return ex.GetType().Name;
        }
    }

    // In ticks, undisturbed, once it has run a few times.
    private static long HowLongItTakes(Func<IDisposable> load, Func<IDisposable, string> use) =>
        Enumerable.Range(0, 10).Select(_ =>
        {
            using var key = load();
            var time = Stopwatch.StartNew();
            use(key);
            return time.ElapsedTicks;
        }).Min();

    private static string Shortened(string text) => text.Length > 40 ? $"{text[..40]}…" : text;
}
