using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using Age.Tests;
using AgeSharp;

namespace Age.Fuzz;

/// <summary>
/// Age files with nothing wrong, or with one part wrong: a stanza, the header's text, the payload or
/// the armor. The parts after it fit the wrong one: a wrong header has the right MAC, and wrong chunks
/// are sealed with the right key. So nothing but the wrong part gives a reader a reason to refuse.
/// </summary>
internal sealed class AgeFiles
{
    private const string PassphraseText = "correct horse battery staple";
    private const int ChunkSize = 65536;

    public static readonly KnownDifference[] KnownDifferences =
    [
        new("a scrypt stanza next to others, which the spec forbids: go-age checks that only when it tries a passphrase, and opens the file with another key",
            (question, goAge, ageSharp) => (goAge, ageSharp) is (Answer.Reads, Answer.Refuses)
                && AgeHeader.Read(new MemoryStream(question.File!)).Stanzas is { Count: > 1 } stanzas && stanzas.Any(stanza => stanza.Type == "scrypt")),
    ];

    private readonly Random _random;

    // Those the files may be for, and what opens them: for the last two there is nothing that does.
    private readonly (IRecipient Recipient, string? Key)[] _keys;

    public AgeFiles(string repo, Random random)
    {
        _random = random;

        string[] keys =
        [
            X25519Identity.Generate().ToSecretString(),
            MlKem768X25519Identity.Generate().ToSecretString(),
            File.ReadAllText(Path.Combine(Seeds.SshKeyDir(repo), "ed25519_plain")),
            File.ReadAllText(Path.Combine(Seeds.SshKeyDir(repo), "rsa_plain")),
        ];

        _keys =
        [
            .. keys.Select(key => (((IIdentityWithRecipient)Identities.ParseOne(key)).Recipient, (string?)key)),
            (X25519Identity.Generate().Recipient, null),
            (MlKem768X25519Identity.Generate().Recipient, null),
        ];
    }

    public Case Next()
    {
        var wrong = _random.Pick(null, "stanza", "header", "payload", "armor");
        var fileKey = Bytes(16);
        var stanzas = Stanzas(fileKey);

        if (wrong == "stanza")
            ChangeOne(stanzas);

        // The header's text is wrong either before the MAC, which is right for it, or in the MAC.
        var wrongMac = wrong == "header" && _random.Next(4) == 0;
        var header = $"age-encryption.org/v1\n{string.Concat(stanzas)}";
        header = (wrong == "header" && !wrongMac ? Alterations.Alter(header, _random, "-> ", "---") : header) + "---";

        var macKey = HKDF.DeriveKey(HashAlgorithmName.SHA256, fileKey, 32, salt: [], info: "header"u8.ToArray());
        var mac = $" {Base64(HMACSHA256.HashData(macKey, Encoding.Latin1.GetBytes(header)))}\n";
        header += wrongMac ? Alterations.Alter(mac, _random) : mac;

        byte[] file = [.. Encoding.Latin1.GetBytes(header), .. Payload(fileKey, wrong == "payload")];
        var armored = wrong == "armor" || _random.Next(4) == 0;

        if (armored)
        {
            var armor = PemEncoding.WriteString("AGE ENCRYPTED FILE", file) + "\n";
            file = Encoding.Latin1.GetBytes(wrong == "armor" ? Alterations.Alter(armor, _random) : armor);
        }

        // Most of what may open it, in any order.
        string[] identities = [PassphraseText, .. _keys.Select(key => key.Key).OfType<string>()];
        _random.Shuffle(identities);

        return new Case(wrong is null ? "right" : $"wrong {wrong}", new GoAgeOracle.Question(armored ? "decrypt-armored" : "decrypt", File: file, Identities: identities[_random.Next(3)..]));
    }

    // A stanza as it is written. The spec wants lines of 64 columns, and a last one that is shorter.
    private sealed record WrittenStanza(string Type, string[] Args, byte[] Body, int Columns = 64, bool ShortLastLine = true)
    {
        public override string ToString()
        {
            var body = Base64(Body);
            var lines = body.Chunk(Columns).Select(line => new string(line) + "\n");
            return $"-> {string.Join(' ', [Type, .. Args])}\n{string.Concat(lines)}{(ShortLastLine && body.Length % Columns == 0 ? "\n" : "")}";
        }
    }

    // For a passphrase, or for one to four keys; and sometimes a stanza that no reader knows.
    private List<WrittenStanza> Stanzas(byte[] fileKey)
    {
        var recipients = new List<IRecipient>();

        if (_random.Next(5) == 0)
            recipients.Add(new Passphrase(PassphraseText, workFactor: _random.Next(3, 6)));

        if (recipients.Count == 0 || _random.Next(8) == 0)
            recipients.AddRange(Enumerable.Range(0, _random.Next(1, 5)).Select(_ => _random.Pick(_keys).Recipient));

        var stanzas = recipients.SelectMany(recipient => recipient.Wrap(fileKey))
            .Select(stanza => new WrittenStanza(stanza.Type, [.. stanza.Args], stanza.Body.ToArray())).ToList();

        if (_random.Next(4) == 0)
        {
            string[] args = [.. Enumerable.Range(0, _random.Next(4)).Select(_ => _random.Pick("a", "bc", "!~", "123", new string('z', 90)))];
            stanzas.Insert(_random.Next(stanzas.Count + 1), new(_random.Pick("grease", "X25519x", "x25519", "scrypt2", "~!"), args, Bytes(_random.Pick(0, 1, 32, 47, 48, 49, 95, 96, 97, 144))));
        }

        return stanzas;
    }

    private void ChangeOne(List<WrittenStanza> stanzas)
    {
        var at = _random.Next(stanzas.Count);

        switch (_random.Next(12))
        {
            case 0:
                stanzas.RemoveAt(at);
                break;
            case 1:
                stanzas.Add(stanzas[at]);
                break;
            default:
                stanzas[at] = Changed(stanzas[at]);
                break;
        }
    }

    private WrittenStanza Changed(WrittenStanza stanza) => _random.Next(9) switch
    {
        0 => stanza with { Type = _random.Pick("X25519", "x25519", "scrypt", "ssh-ed25519", "ssh-rsa", "mlkem768x25519", "p256tag", "") },
        1 => stanza with { Args = [.. stanza.Args, _random.Pick("x", "", "AAAA")] },
        2 => stanza with { Args = [.. stanza.Args.Skip(1)] },
        3 or 4 => stanza with { Args = OddArgs(stanza) },
        5 => stanza with { Body = [.. stanza.Body, .. Bytes(_random.Next(1, 20))] },
        6 => stanza with { Body = stanza.Body[..^_random.Next(stanza.Body.Length + 1)] },
        7 => stanza with { Columns = _random.Pick(60, 63, 65, 68, 76, 128) },
        _ => stanza with { ShortLastLine = false },
    };

    // An X25519 share of a small order or of another length, a work factor written oddly or out of
    // bounds. Between 6 and 22 it would be valid, and slow.
    private string[] OddArgs(WrittenStanza stanza) => stanza.Type switch
    {
        "X25519" => [Base64(_random.Pick(
            new byte[32], [1, .. new byte[31]], Convert.FromHexString("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800"),
            Convert.FromHexString("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"), Bytes(31), Bytes(33)))],
        "scrypt" => [stanza.Args[0], _random.Pick("0", "05", "+5", " 5", "5 ", "23", "64", "-1", "", "5x", "5e0", "4294967301", "18446744073709551621")],
        _ => [.. stanza.Args.Select(arg => Alterations.Alter(arg, _random).ReplaceLineEndings("/"))],
    };

    private sealed record Chunk(byte[] Plaintext, long Counter, bool Last);

    // The nonce, and the chunks sealed as they are given.
    private byte[] Payload(byte[] fileKey, bool wrong)
    {
        var nonce = Bytes(16);
        using var aead = new ChaCha20Poly1305(HKDF.DeriveKey(HashAlgorithmName.SHA256, fileKey, 32, nonce, "payload"u8.ToArray()));
        var payload = new List<byte>(nonce);
        var wrongBytes = wrong && _random.Next(3) == 0;

        foreach (var chunk in Chunks(wrong && !wrongBytes))
        {
            var chunkNonce = new byte[12];
            BinaryPrimitives.WriteInt64BigEndian(chunkNonce.AsSpan(3), chunk.Counter);
            chunkNonce[11] = (byte)(chunk.Last ? 1 : 0);

            var (ciphertext, tag) = (new byte[chunk.Plaintext.Length], new byte[16]);
            aead.Encrypt(chunkNonce, chunk.Plaintext, ciphertext, tag);
            payload.AddRange([.. ciphertext, .. tag]);
        }

        if (wrongBytes)
        {
            switch (_random.Next(3))
            {
                case 0:
                    payload.AddRange(Bytes(_random.Next(1, 40)));
                    break;
                case 1:
                    var cut = _random.Next(1, 33);
                    payload.RemoveRange(payload.Count - cut, cut);
                    break;
                default:
                    payload[_random.Next(payload.Count)] ^= 1;
                    break;
            }
        }

        return [.. payload];
    }

    private List<Chunk> Chunks(bool wrong)
    {
        var size = wrong || _random.Next(40) == 0 ? Math.Max(0, ChunkSize * _random.Next(3) + _random.Next(-1, 2)) : _random.Next(300);
        var chunks = Bytes(size).Chunk(ChunkSize).DefaultIfEmpty([]).Select((plaintext, i) => new Chunk(plaintext, i, Last: false)).ToList();
        chunks[^1] = chunks[^1] with { Last = true };

        if (!wrong)
            return chunks;

        var at = _random.Next(chunks.Count);
        switch (_random.Next(7))
        {
            case 0: // cut off where a chunk ends
                chunks[^1] = chunks[^1] with { Last = false };
                break;
            case 1: // an empty chunk after the last one
                chunks[^1] = chunks[^1] with { Last = false };
                chunks.Add(new([], chunks.Count, Last: true));
                break;
            case 2:
                chunks[at] = chunks[at] with { Last = true };
                break;
            case 3: // too short, unless it is the last one
                chunks[at] = chunks[at] with { Plaintext = [.. chunks[at].Plaintext.Skip(1)] };
                break;
            case 4: // too long, if it was full
                chunks[at] = chunks[at] with { Plaintext = [.. chunks[at].Plaintext, 0] };
                break;
            case 5:
                chunks.Insert(at, chunks[at]);
                break;
            default:
                chunks[at] = chunks[at] with { Counter = chunks[at].Counter + 1 };
                break;
        }

        return chunks;
    }

    private static string Base64(byte[] bytes) => Convert.ToBase64String(bytes).TrimEnd('=');

    private byte[] Bytes(int count)
    {
        var bytes = new byte[count];
        _random.NextBytes(bytes);
        return bytes;
    }
}
