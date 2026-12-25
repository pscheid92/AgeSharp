using Age.Tests;
using AgeSharp;

namespace Age.Fuzz;

/// <summary>
/// Files that AgeSharp writes, in each of its seven ways, of sizes on both sides of a chunk's end, to
/// every kind of recipient that go-age has a key for. It must read them with one of those keys.
/// </summary>
internal sealed class WrittenFiles(string repo, Random random)
{
    private const int ChunkSize = 65536;

    public Case Next()
    {
        var way = random.Pick("bytes", "stream", "async", "reader", "written", "written-async", "detached");
        var size = random.Next(4) == 0 ? ChunkSize * random.Next(4) + random.Next(-1, 2) : random.Next(3000);
        var plaintext = new byte[Math.Max(0, size)];
        random.NextBytes(plaintext);

        var (recipients, keys) = Recipients();
        var armored = way != "detached" && random.Next(3) == 0;
        var file = Encrypt(way, new Recipients(recipients), plaintext, new AgeEncryptOptions { Armor = armored });

        return new Case(way, new GoAgeOracle.Question(armored ? "decrypt-armored" : "decrypt", File: file, Identities: [keys[random.Next(keys.Count)]]), new Answer.Reads(Answer.Hash(plaintext)));
    }

    // A passphrase, or up to five keys that are either all post-quantum or all not, as only such can be combined.
    private (List<IRecipient> Recipients, List<string> Keys) Recipients()
    {
        if (random.Next(5) == 0)
        {
            var passphrase = $"passphrase {random.Next()} äö";
            return ([new Passphrase(passphrase, workFactor: random.Next(1, 11))], [passphrase]);
        }

        var postQuantum = random.Next(3) == 0;
        List<string> keys = [.. Enumerable.Range(0, random.Next(1, 6)).Select(_ => postQuantum ? MlKem768X25519Identity.Generate().ToSecretString() : ClassicKey())];
        return ([.. keys.Select(key => ((IIdentityWithRecipient)Identities.ParseOne(key)).Recipient)], keys);
    }

    private string ClassicKey() => random.Next(4) switch
    {
        0 => File.ReadAllText(Path.Combine(Seeds.SshKeyDir(repo), "ed25519_plain")),
        1 => File.ReadAllText(Path.Combine(Seeds.SshKeyDir(repo), "rsa_plain")),
        _ => X25519Identity.Generate().ToSecretString(),
    };

    private byte[] Encrypt(string way, Recipients recipients, byte[] plaintext, AgeEncryptOptions options)
    {
        using var file = new MemoryStream();
        var pipe = new Pipe(plaintext, random.Next(1, 70_000));
        var pieces = plaintext.Chunk(random.Next(1, 90_000)).ToList();

        switch (way)
        {
            case "bytes":
                return recipients.Encrypt(plaintext, options);
            case "stream":
                recipients.Encrypt(pipe, file, options);
                break;
            case "async":
                recipients.EncryptAsync(pipe, file, options).GetAwaiter().GetResult();
                break;
            case "reader":
                using (var reader = recipients.EncryptReader(pipe, options))
                    reader.CopyTo(file, random.Next(1, 80_000));
                break;
            case "written":
                recipients.Encrypt(stream => pieces.ForEach(piece => stream.Write(piece)), file, options);
                break;
            case "written-async":
                recipients.EncryptAsync(async (stream, cancel) =>
                {
                    foreach (var piece in pieces)
                        await stream.WriteAsync(piece, cancel);
                }, file, options).GetAwaiter().GetResult();
                break;
            case "detached":
                using (var payload = new MemoryStream())
                {
                    recipients.EncryptDetached(pipe, file, payload);
                    file.Write(payload.ToArray());
                }
                break;
        }

        return file.ToArray();
    }
}
