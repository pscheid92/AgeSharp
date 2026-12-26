using System.Security.Cryptography;
using Age.Tests;
using AgeSharp;

namespace Age.Fuzz;

/// <summary>What one of the two libraries makes of an input.</summary>
internal abstract record Answer
{
    /// <summary>It reads the input.</summary>
    /// <param name="Found">What it finds: a file's plaintext, for which its hash stands, or an SSH key's public key.</param>
    /// <param name="IsProtected">Whether a key file needs a passphrase. Then the key found is the one the file names.</param>
    internal sealed record Reads(string Found, bool IsProtected = false) : Answer
    {
        public override string ToString() => $"reads {(IsProtected ? "a protected " : "")}{Found}";
    }

    internal sealed record Refuses(string Why) : Answer
    {
        public override string ToString() => $"refuses it ({Why})";
    }

    /// <summary>AgeSharp does what it never may: it throws something undocumented, or one way of it contradicts another.</summary>
    internal sealed record Fails(Exception How) : Answer
    {
        public override string ToString() => $"fails ({How})";
    }

    /// <summary>Whether both read the same, or both refuse it, for whatever reason.</summary>
    public bool AgreesWith(Answer other) => (this, other) is (Refuses, Refuses) || (this is Reads && this == other);

    /// <summary>The answer without what differs from one input to the next.</summary>
    public string Summary => this switch
    {
        Reads read => read.IsProtected ? "reads it as protected" : "reads it",
        Fails failure => $"fails ({failure.How.GetType().Name}: {failure.How.Message})",
        _ => ToString(),
    };

    public static Answer OfGoAge(GoAgeOracle.Verdict verdict) =>
        verdict.Ok ? new Reads(verdict.Fact("sha256") ?? verdict.Fact("public-key")!)
        : verdict.Fact("public-key") is { } key ? new Reads(key, IsProtected: true)
        : new Refuses(verdict.Error!);

    public static Answer OfAgeSharp(GoAgeOracle.Question question)
    {
        try
        {
            return question.Op switch
            {
                "ssh-identity" => OfKeyFile(question.Input!),
                "ssh-recipient" => OfPublicKey(question.Input!),
                _ => OfFile(question.File!, question.Identities!),
            };
        }
        catch (Exception ex)
        {
            return new Fails(ex);
        }
    }

    // In five ways: the four of the fuzzer, and asynchronously. That one reads the nonce before it
    // tries the identities, so of two things that are wrong with a file it may name the other.
    private static Answer OfFile(byte[] file, string[] keys)
    {
        using var identities = new Identities(keys.Select(Identity));

        var answer = Of(DecryptTarget.FourWays(identities, file));
        var asynchronous = Of(DecryptTarget.Outcome(() =>
        {
            using var output = new MemoryStream();
            identities.DecryptAsync(new Pipe(file, 1000), output).GetAwaiter().GetResult();
            return output.ToArray();
        }));

        return asynchronous.AgreesWith(answer)
            ? answer
            : throw new Finding("DecryptAsync ends differently", $"the other ways: {answer}\nDecryptAsync: {asynchronous}");
    }

    private static Answer Of((byte[]? Plaintext, AgeException? Failure) outcome) =>
        outcome.Plaintext is { } plaintext ? new Reads(Hash(plaintext)) : Refusal(outcome.Failure!);

    // As the oracle: what is no key is a passphrase.
    private static IIdentity Identity(string key) =>
        key.StartsWith("AGE-SECRET-KEY-", StringComparison.Ordinal) || key.StartsWith("-----BEGIN ", StringComparison.Ordinal)
            ? Identities.ParseOne(key)
            : new Passphrase(key);

    // Without a passphrase and with one, which must make a difference for protected files only.
    private static Answer OfKeyFile(string pem)
    {
        var without = OfParsing(() => SshIdentity.Parse(pem));
        var with = OfParsing(() => SshIdentity.Parse(pem, () => "hunter2".ToCharArray()));

        return (with is Reads { IsProtected: true } ? without is Refuses : without.AgreesWith(with))
            ? with
            : throw new Finding("a passphrase changes what a key file is", $"without one: {without}\nwith one: {with}");
    }

    private static Answer OfParsing(Func<IIdentityWithRecipient> parse)
    {
        try
        {
            var identity = parse();
            using var _ = identity as IDisposable;
            return new Reads(identity.Recipient.ToString()!, identity is EncryptedSshIdentity);
        }
        catch (FormatException ex)
        {
            return Refusal(ex);
        }
    }

    // Each type of SSH key has a parser, which refuses the other type. What is read must encrypt.
    private static Answer OfPublicKey(string text)
    {
        IRecipient recipient;

        try
        {
            recipient = SshEd25519Recipient.Parse(text);
        }
        catch (FormatException)
        {
            try
            {
                recipient = SshRsaRecipient.Parse(text);
            }
            catch (FormatException ex)
            {
                return Refusal(ex);
            }
        }

        new Recipients(recipient).Encrypt("x"u8);
        return new Reads(recipient.ToString()!);
    }

    private static Refuses Refusal(Exception ex) => new($"{ex.GetType().Name}: {ex.Message}");

    public static string Hash(byte[] plaintext) => Convert.ToHexStringLower(SHA256.HashData(plaintext));
}
