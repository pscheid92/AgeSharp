using Age.TestKit;
using AgeSharp;
using OuterLoop;
using Xunit;

// Checks what README.md says AgeSharp does in the browser, on the runtime a browser has. The tests run the
// browser's managed crypto too, but on an ordinary runtime, where they have to ask for it. Only here does it
// show that a browser gets it unasked, what a browser refuses, and what its runtime does differently.

var plaintext = new byte[200_000]; // four chunks
Random.Shared.NextBytes(plaintext);
var failed = 0;

// An app may read many files before anyone reloads the page. This comes first, because when the runtime
// optimizes a method depends on what ran before: like this, it crashed after some 75 (see Stanza.Clear).
await Check("reading 1,000 files in one session", () =>
{
    var file = Resource("go-age/ssh_rsa.age");

    for (var i = 0; i < 1000; i++)
        AgeHeader.Read(new MemoryStream(file));

    return Task.CompletedTask;
});

using var x25519 = X25519Identity.Generate();
using var hybrid = MlKem768X25519Identity.Generate();
using var passphrase = new Passphrase("hunter2", workFactor: 10);

await Check("X25519", () => RoundTrip(x25519.Recipient, x25519));
await Check("ML-KEM-768 and X25519", () => RoundTrip(hybrid.Recipient, hybrid));
await Check("a passphrase", () => RoundTrip(passphrase, passphrase));
await Check("ssh-ed25519", () => RoundTrip(PublicKey("ed25519_plain"), SshIdentity.Parse(Key("ed25519_plain"))));
await Check("ssh-rsa", () => RoundTrip(PublicKey("rsa_plain"), SshIdentity.Parse(Key("rsa_plain"))));

// The tagged recipients only encrypt: decrypting is up to the hardware that holds the key.
foreach (var type in new[] { "p256tag", "mlkem768p256tag" })
    await Check($"encrypting to {type}", () =>
    {
        var line = Text("tagged-recipients").Split('\n').Single(line => line.StartsWith(type + " "));
        var file = new Recipients(Recipients.ParseOne(line.Split(' ')[1])).Encrypt(plaintext);

        Assert.Single(AgeHeader.Read(new MemoryStream(file)).Stanzas);
        return Task.CompletedTask;
    });

// Of the SSH keys protected with a passphrase, these two decrypt in a browser ...
foreach (var key in new[] { "ed25519_aes256gcm", "ed25519_chacha20poly1305" })
    await Check($"the protected SSH key {key}", () =>
        RoundTrip(PublicKey("ed25519_plain"), SshIdentity.Parse(Key(key), () => "hunter2".ToCharArray())));

// ... and the others are refused, before anyone is asked for a passphrase that cannot be used.
await Check("refusing ed25519_aes256ctr", () => IsRefused("ed25519_plain", SshIdentity.Parse(Key("ed25519_aes256ctr"), NeverAsked)));
await Check("refusing rsa_aes256gcm", () => IsRefused("rsa_plain", SshIdentity.Parse(Key("rsa_aes256gcm"), NeverAsked)));
await Check("refusing rsa_legacy_pem", () => IsRefused("rsa_plain", SshIdentity.Parse(Key("rsa_legacy_pem"), Key("rsa_plain.pub"), NeverAsked)));

// Not protected, but only SSH.NET reads it, and that needs the platform's RSA.
await Check("refusing rsa_plain_leading_zeros", () =>
{
    Assert.Throws<FormatException>(() => SshIdentity.Parse(Key("rsa_plain_leading_zeros")));
    return Task.CompletedTask;
});

// The conformance test xunit runs in Age.TestKit, for every way of reading a file but one: PipeAsync waits
// for a task, and in a browser there is no second thread to finish it.
await Check("the conformance vectors", () =>
{
    Directory.CreateDirectory(Path.Combine(AppContext.BaseDirectory, "testdata"));

    foreach (var name in typeof(Program).Assembly.GetManifestResourceNames().Where(name => name.StartsWith("testdata/")))
        File.WriteAllBytes(Path.Combine(AppContext.BaseDirectory, name), Resource(name));

    var vectors = CctvTestRunner.GetTestVectors()
        .Select(vector => (Name: (string)vector[0], Path: (string)vector[1], Way: (string)vector[2]))
        .Where(vector => vector.Way != nameof(AgeUnderTest.Decryption.PipeAsync))
        .ToList();

    Assert.NotEmpty(vectors);

    foreach (var (name, path, way) in vectors)
    {
        try
        {
            new CctvTestRunner().RunTestVector(name, path, way);
        }
        catch (Exception ex)
        {
            throw new InvalidOperationException($"{name}, read by {way}", ex);
        }
    }

    return Task.CompletedTask;
});

Console.WriteLine(failed == 0 ? "All checks passed." : $"{failed} checks failed.");
return failed == 0 ? 0 : 1;

async Task Check(string what, Func<Task> check)
{
    try
    {
        await check();
        Console.WriteLine($"ok    {what}");
    }
    catch (Exception ex)
    {
        failed++;
        Console.WriteLine($"FAIL  {what}: {ex}");
    }
}

// Once with bytes, and once with streams.
async Task RoundTrip(IRecipient recipient, IIdentity identity)
{
    var file = new Recipients(recipient).Encrypt(plaintext, new AgeEncryptOptions { Armor = true });
    Assert.Equal(plaintext, new Identities(identity).Decrypt(file));

    var encrypted = new MemoryStream();
    await new Recipients(recipient).EncryptAsync(new LateStream(plaintext), encrypted);

    var decrypted = new MemoryStream();
    await new Identities(identity).DecryptAsync(new LateStream(encrypted.ToArray()), decrypted);
    Assert.Equal(plaintext, decrypted.ToArray());
}

Task IsRefused(string plainKey, IIdentity protectedKey)
{
    var file = new Recipients(PublicKey(plainKey)).Encrypt(plaintext);

    var ex = Assert.Throws<AgeException>(() => new Identities(protectedKey).Decrypt(file));

    Assert.Contains("cannot be decrypted in the browser", ex.Message);
    return Task.CompletedTask;
}

static char[]? NeverAsked() => throw new InvalidOperationException("the passphrase was asked for");

static IRecipient PublicKey(string name) => Recipients.ParseOne(Key(name + ".pub"));

static string Key(string name) => Text("ssh/" + name);

static string Text(string name) => System.Text.Encoding.UTF8.GetString(Resource(name));

static byte[] Resource(string name)
{
    using var resource = typeof(Program).Assembly.GetManifestResourceStream(name)
                         ?? throw new InvalidOperationException($"{name} is not embedded");
    using var bytes = new MemoryStream();
    resource.CopyTo(bytes);
    return bytes.ToArray();
}

// Like a file the user picked, or a download: its bytes arrive later.
internal sealed class LateStream(byte[] contents) : MemoryStream(contents)
{
    public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        await Task.Yield();
        return Read(buffer.Span);
    }
}
