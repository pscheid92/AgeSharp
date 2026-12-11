using System.Text;
using System.Text.Json;
using AgeSharp;
using AgeSharp.Crypto.Encodings;
using Xunit;

namespace Age.Tests.Interop;

/// <summary>
/// AgeSharp's key parsers accept exactly what go-age's library accepts. Each parser is paired
/// with the go-age function it follows, both are given the same inputs (fixed keys in many
/// shapes, and junk), and every input one accepts and the other refuses is a failure, unless
/// <see cref="KnownDifferences"/> names it with its reason.
/// </summary>
/// <remarks>
/// <para>
/// go-age's answers come from <c>tools/go-age-oracle</c>, which only calls go-age's functions.
/// The pairing (which go-age function, and which of its facts, stands for which AgeSharp
/// parser) is the table in <see cref="Pairs"/>, and nowhere else.
/// </para>
/// <para>
/// <c>Recipients.ParseOne</c>, <c>Identities.ParseOne</c>, and <c>Recipients.Parse</c> and
/// <c>Identities.Parse</c> on SSH, tagged or plugin lines are not compared: they follow go-age's
/// <c>age</c> command, whose parsing is not part of its library. The file parsers are compared on
/// files of native keys (X25519 and ML-KEM-768-X25519), comments, blank lines and junk.
/// </para>
/// </remarks>
public class GoAgeParsingTests
{
    // Fixed keys, so a failure names the same input every run: from the C2SP vectors, the tagv2
    // vectors and the SSH fixtures.
    private const string X25519Identity = "AGE-SECRET-KEY-1EGTZVFFV20835NWYV6270LXYVK2VKNX2MMDKWYKLMGR48UAWX40Q2P2LM0";
    private const string HybridIdentity = "AGE-SECRET-KEY-PQ-1HZLGZUPT4ETPKDEV8HSGFDCYZ4E522W0A7PU2LHT8EH9W6YLNC3SW78XKG";

    private static string TestData(params string[] path) =>
        File.ReadAllText(Path.Combine([AppContext.BaseDirectory, "TestData", .. path]));

    private static string TagV2Recipient(string stanzaType) =>
        JsonDocument.Parse(TestData("Hpke", "c2sp-tagv2-vectors.json")).RootElement.GetProperty("vectors").EnumerateArray()
            .First(v => v.GetProperty("stanzaType").GetString() == stanzaType).GetProperty("recipient").GetString()!;

    private static Dictionary<string, string> Keys()
    {
        using var x25519 = AgeSharp.X25519Identity.Parse(X25519Identity);
        using var hybrid = MlKem768X25519Identity.Parse(HybridIdentity);

        return new()
        {
            ["x25519-identity"] = X25519Identity,
            ["x25519-recipient"] = x25519.Recipient.ToString(),
            ["hybrid-identity"] = HybridIdentity,
            ["hybrid-recipient"] = hybrid.Recipient.ToString(),
            ["tag-recipient"] = TagV2Recipient("p256tagv2"),
            ["tagpq-recipient"] = TagV2Recipient("mlkem768p256tagv2"),
            ["ssh-ed25519-public"] = TestData("EncryptedSsh", "ed25519_plain.pub").TrimEnd('\n'),
            ["ssh-rsa-public"] = TestData("EncryptedSsh", "rsa_plain.pub").TrimEnd('\n'),
            ["ssh-ed25519-public-bare"] = string.Join(' ', TestData("EncryptedSsh", "ed25519_plain.pub").Split(' ').Take(2)),
            ["ssh-ed25519-private"] = TestData("EncryptedSsh", "ed25519_plain"),
            ["ssh-rsa-private"] = TestData("EncryptedSsh", "rsa_plain"),
            ["ssh-ed25519-protected"] = TestData("EncryptedSsh", "ed25519_aes256ctr"),
            ["ssh-rsa-legacy-pem"] = TestData("EncryptedSsh", "rsa_legacy_pem"),
            ["plugin-recipient"] = Bech32.Encode("age1example", [1, 2, 3]),
            ["plugin-identity"] = Bech32.Encode("age-plugin-example-", [1, 2, 3]).ToUpperInvariant(),
        };
    }

    private static readonly (string Name, Func<string, string> Shape)[] Shapes =
    [
        ("as-is", k => k),
        ("trailing-lf", k => k + "\n"),
        ("trailing-crlf", k => k + "\r\n"),
        ("two-trailing-lf", k => k + "\n\n"),
        ("leading-lf", k => "\n" + k),
        ("leading-space", k => " " + k),
        ("trailing-space", k => k + " "),
        ("leading-tab", k => "\t" + k),
        ("uppercase", k => k.ToUpperInvariant()),
        ("lowercase", k => k.ToLowerInvariant()),
        ("comment-line-before", k => "# a comment\n" + k),
        ("comment-line-after", k => k + "\n# a comment"),
        ("twice-on-two-lines", k => k + "\n" + k),
        ("word-after", k => k + " comment"),
        ("age-plugin-after", k => k + " me@age-plugin-host"),
        ("secret-key-after", k => k + " AGE-SECRET-KEY-backup"),
        ("begin-after", k => k + " -----BEGIN"),
        ("hash-after", k => k + " # comment"),
    ];

    private static readonly string[] Junk = ["", " ", "#", "\n", "hello", "age1", "age1pq1", "age1tag1", "ssh-ed25519", "-----BEGIN", "AGE-SECRET-KEY-1", "AGE-PLUGIN-"];

    /// <summary>Every key in every shape, and the junk.</summary>
    private static IEnumerable<(string Name, string Input)> SingleInputs() =>
        Keys().SelectMany(key => Shapes.Select(shape => ($"{key.Key} {shape.Name}", shape.Shape(key.Value))))
            .Concat(Junk.Select(j => ($"junk {JsonSerializer.Serialize(j)}", j)));

    /// <summary>Files of native keys, comments, blank lines and junk, for the file parsers.</summary>
    private static IEnumerable<(string Name, string Input)> NativeFiles(bool withTagPq = false)
    {
        var keys = Keys();
        string[] native = ["x25519-identity", "x25519-recipient", "hybrid-identity", "hybrid-recipient"];

        foreach (var name in native)
            foreach (var (shape, apply) in Shapes)
                yield return ($"{name} {shape}", apply(keys[name]));

        yield return ("x25519 and hybrid recipients", $"{keys["x25519-recipient"]}\n{keys["hybrid-recipient"]}\n");
        yield return ("x25519 and hybrid identities", $"{X25519Identity}\n{HybridIdentity}\n");
        yield return ("recipient, blank lines, comments", $"# created\n\n{keys["x25519-recipient"]}\n\n# end\n");
        yield return ("recipient lines with crlf", $"{keys["x25519-recipient"]}\r\n{keys["hybrid-recipient"]}\r\n");
        yield return ("identity among recipients", $"{keys["x25519-recipient"]}\n{X25519Identity}\n");
        yield return ("recipient among identities", $"{X25519Identity}\n{keys["x25519-recipient"]}\n");
        // Not native, but what the post-quantum file parsers are about.
        if (withTagPq)
        {
            yield return ("tagpq recipient line", keys["tagpq-recipient"] + "\n");
            yield return ("hybrid and tagpq recipient lines", $"{keys["hybrid-recipient"]}\n{keys["tagpq-recipient"]}\n");
        }
        yield return ("only comments", "# one\n# two\n");
        yield return ("indented comment", $"  # comment\n{keys["x25519-recipient"]}\n");

        foreach (var j in Junk)
            yield return ($"junk {JsonSerializer.Serialize(j)}", j);
    }

    /// <summary>
    /// An AgeSharp parser, the go-age function it follows (an op of the oracle), and what in
    /// go-age's verdict counts as accepting.
    /// </summary>
    private sealed record Pair(string Parser, Func<string, object> Parse, string Op, Func<GoAgeOracle.Verdict, bool> GoAccepts, Func<IEnumerable<(string Name, string Input)>>? Inputs = null);

    private static readonly Pair[] Pairs =
    [
        new("X25519Recipient.Parse", s => X25519Recipient.Parse(s), "x25519-recipient", v => v.Ok),
        new("X25519Identity.Parse", s => AgeSharp.X25519Identity.Parse(s), "x25519-identity", v => v.Ok),
        new("MlKem768X25519Recipient.Parse", s => MlKem768X25519Recipient.Parse(s), "hybrid-recipient", v => v.Ok),
        new("MlKem768X25519Identity.Parse", s => MlKem768X25519Identity.Parse(s), "hybrid-identity", v => v.Ok),
        // go-age's tag.ParseRecipient reads both tagged types; AgeSharp has a type for each.
        new("P256TagRecipient.Parse", s => P256TagRecipient.Parse(s), "tag-recipient", v => v.Ok && v.Fact("hybrid") == "false"),
        new("MlKem768P256TagRecipient.Parse", s => MlKem768P256TagRecipient.Parse(s), "tag-hybrid-recipient", v => v.Ok),
        // agessh.ParseRecipient reads both SSH types; AgeSharp has a type for each.
        new("SshEd25519Recipient.Parse", s => SshEd25519Recipient.Parse(s), "ssh-recipient", v => v.Ok && v.Fact("type") == "ssh-ed25519"),
        new("SshRsaRecipient.Parse", s => SshRsaRecipient.Parse(s), "ssh-recipient", v => v.Ok && v.Fact("type") == "ssh-rsa"),
        new("SshIdentity.Parse(pem)", s => SshIdentity.Parse(s), "ssh-identity", v => v.Ok),
        // With a passphrase source, a protected key is read too. go-age reads one through
        // agessh.NewEncryptedSSHIdentity, which needs the public key: in the file, or a .pub.
        new("SshIdentity.Parse(pem, passphrase)", s => SshIdentity.Parse(s, () => "hunter2".ToCharArray()), "ssh-identity",
            v => v.Ok || (v.Fact("passphrase-missing") == "true" && v.Fact("public-key-in-file") == "true")),
        new("PluginRecipient.Parse", s => PluginRecipient.Parse(s), "plugin-recipient", v => v.Ok),
        new("PluginIdentity.Parse", s => PluginIdentity.Parse(s), "plugin-identity", v => v.Ok),
        new("Recipients.Parse", s => Recipients.Parse(s), "recipients-file", v => v.Ok, () => NativeFiles()),
        new("Recipients.ParsePostQuantum", s => Recipients.ParsePostQuantum(s), "post-quantum-recipients-file", v => v.Ok, () => NativeFiles(withTagPq: true)),
        new("Identities.Parse", s => Identities.Parse(s), "identities-file", v => v.Ok, () => NativeFiles()),
    ];

    private enum Kind
    {
        /// <summary>AgeSharp differs on purpose; the reason says why.</summary>
        Deliberate,

        /// <summary>Found by this test, not yet decided: to be made to agree, or documented as deliberate.</summary>
        Undecided,
    }

    /// <summary>
    /// Every input on which AgeSharp and go-age disagree, by parser and input name. A difference
    /// not listed here fails the test, and so does one listed here that no longer differs.
    /// </summary>
    private const string CommentLineBefore =
        "go-age's agessh.ParseRecipient passes over comment lines before the key (ssh.ParseAuthorizedKey does); AgeSharp has refused this since before #165";

    private const string LinesAfterABareKey =
        "go-age reads the key on the first line and ignores the lines after it; AgeSharp, given a key without a comment, reads the next line as part of the key and refuses it (since before #165)";

    private const string LeadingWhitespace =
        "AgeSharp reads a private key after leading spaces or tabs; go-age's agessh.ParseIdentity finds no key there";

    private const string TagPqInPostQuantumFile =
        "go-age's ParsePostQuantumRecipients refuses an age1tagpq1 line (its library reads no tagged recipient); AgeSharp reads it as post-quantum";

    private static readonly Dictionary<(string Parser, string Input), (Kind Kind, string Reason)> KnownDifferences = new()
    {
        [("SshEd25519Recipient.Parse", "ssh-ed25519-public comment-line-before")] = (Kind.Undecided, CommentLineBefore),
        [("SshRsaRecipient.Parse", "ssh-rsa-public comment-line-before")] = (Kind.Undecided, CommentLineBefore),
        [("SshEd25519Recipient.Parse", "ssh-ed25519-public-bare comment-line-before")] = (Kind.Undecided, CommentLineBefore),
        [("SshEd25519Recipient.Parse", "ssh-ed25519-public-bare comment-line-after")] = (Kind.Undecided, LinesAfterABareKey),
        [("SshEd25519Recipient.Parse", "ssh-ed25519-public-bare twice-on-two-lines")] = (Kind.Undecided, LinesAfterABareKey),
        [("SshIdentity.Parse(pem)", "ssh-ed25519-private leading-space")] = (Kind.Undecided, LeadingWhitespace),
        [("SshIdentity.Parse(pem)", "ssh-ed25519-private leading-tab")] = (Kind.Undecided, LeadingWhitespace),
        [("SshIdentity.Parse(pem)", "ssh-rsa-private leading-space")] = (Kind.Undecided, LeadingWhitespace),
        [("SshIdentity.Parse(pem)", "ssh-rsa-private leading-tab")] = (Kind.Undecided, LeadingWhitespace),
        [("SshIdentity.Parse(pem, passphrase)", "ssh-ed25519-private leading-space")] = (Kind.Undecided, LeadingWhitespace),
        [("SshIdentity.Parse(pem, passphrase)", "ssh-ed25519-private leading-tab")] = (Kind.Undecided, LeadingWhitespace),
        [("SshIdentity.Parse(pem, passphrase)", "ssh-rsa-private leading-space")] = (Kind.Undecided, LeadingWhitespace),
        [("SshIdentity.Parse(pem, passphrase)", "ssh-rsa-private leading-tab")] = (Kind.Undecided, LeadingWhitespace),
        [("SshIdentity.Parse(pem, passphrase)", "ssh-ed25519-protected leading-space")] = (Kind.Undecided, LeadingWhitespace),
        [("SshIdentity.Parse(pem, passphrase)", "ssh-ed25519-protected leading-tab")] = (Kind.Undecided, LeadingWhitespace),
        [("Recipients.ParsePostQuantum", "tagpq recipient line")] = (Kind.Undecided, TagPqInPostQuantumFile),
        [("Recipients.ParsePostQuantum", "hybrid and tagpq recipient lines")] = (Kind.Undecided, TagPqInPostQuantumFile),
    };

    [SkippableFact]
    public void EveryParser_AcceptsWhatGoAgeAccepts()
    {
        Skip.IfNot(GoAgeOracle.Available, $"{GoAgeOracle.Name} not found on PATH (go install -C tools/go-age-oracle .)");

        var cases = Pairs.SelectMany(pair => (pair.Inputs?.Invoke() ?? SingleInputs()).Select(input => (pair, input))).ToList();
        var verdicts = GoAgeOracle.Ask([.. cases.Select(c => (c.pair.Op, c.input.Input))]);

        var problems = new List<string>();
        var bothAccept = new HashSet<string>();

        for (var i = 0; i < cases.Count; i++)
        {
            var (pair, (name, input)) = cases[i];
            var goAccepts = pair.GoAccepts(verdicts[i]);
            var agesharpAccepts = Accepts(pair.Parse, input, out var why);

            if (goAccepts && agesharpAccepts)
                bothAccept.Add(pair.Parser);

            var listed = KnownDifferences.ContainsKey((pair.Parser, name));

            if (goAccepts != agesharpAccepts && !listed)
            {
                problems.Add(goAccepts
                    ? $"{pair.Parser} refuses [{name}], which go-age accepts: {why}"
                    : $"{pair.Parser} accepts [{name}], which go-age refuses: {verdicts[i].Error}");
            }
            else if (goAccepts == agesharpAccepts && listed)
            {
                problems.Add($"{pair.Parser} [{name}] is listed as a difference, but both now {(goAccepts ? "accept" : "refuse")} it");
            }
        }

        // A pairing that refuses everything on both sides would agree on every input and test nothing.
        problems.AddRange(Pairs.Where(p => !bothAccept.Contains(p.Parser)).Select(p => $"{p.Parser}: no input that both accept"));

        Assert.True(problems.Count == 0, $"{problems.Count} differences from go-age:\n{string.Join("\n", problems)}");
    }

    private static bool Accepts(Func<string, object> parse, string input, out string why)
    {
        try
        {
            var parsed = parse(input);
            (parsed as IDisposable)?.Dispose();
            why = "";
            return true;
        }
        catch (Exception ex)
        {
            why = $"{ex.GetType().Name}: {ex.Message}";
            return false;
        }
    }

    // go-age reads a file AgeSharp encrypted to a passphrase, through its batchpass plugin,
    // which takes the passphrase from the environment: the only output AgeSharp writes that no
    // other implementation read back before.
    [SkippableFact]
    public void Interop_AFileEncryptedToAPassphrase_IsDecryptedByGoAge()
    {
        var age = new ReferenceCli("age", new Dictionary<string, string> { ["AGE_PASSPHRASE"] = "correct horse battery staple" });
        Skip.IfNot(age.Available && ReferenceCli.Find("age-plugin-batchpass") is not null, "age and age-plugin-batchpass not found on PATH");
        var plaintext = Encoding.UTF8.GetBytes("encrypted to a passphrase by AgeSharp");
        using var passphrase = new Passphrase("correct horse battery staple", workFactor: 10);

        var ciphertext = new Recipients(passphrase).Encrypt(plaintext);
        var identity = Bech32.Encode("age-plugin-batchpass-", []).ToUpperInvariant();

        Assert.Equal(plaintext, age.Decrypt(identity + "\n", ciphertext));
    }
}
