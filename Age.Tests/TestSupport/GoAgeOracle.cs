using System.Diagnostics;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Age.Tests;

/// <summary>
/// <c>go-age-oracle</c> (tools/go-age-oracle): go-age's own library, asked whether it
/// accepts each input given to one of its functions. Tests that need it skip when it is not on
/// PATH; CI builds it and fails if it is missing. Age.Fuzz asks it too.
/// </summary>
internal static class GoAgeOracle
{
    public const string Name = "go-age-oracle";

    public static string? Path { get; } = Programs.Find(Name);

    public static bool Available => Path is not null;

    /// <summary>
    /// What go-age is asked: an op of the oracle, and what that op is given. The ops that parse take
    /// a text; those that decrypt take a file, and the keys or passphrases that are to open it.
    /// </summary>
    public sealed record Question(
        [property: JsonPropertyName("op")] string Op,
        [property: JsonPropertyName("input")] string? Input = null,
        [property: JsonPropertyName("file")] byte[]? File = null,
        [property: JsonPropertyName("identities")] string[]? Identities = null);

    /// <summary>What go-age said about one input: accepted or not, and the facts it reported.</summary>
    public sealed record Verdict(
        [property: JsonPropertyName("ok")] bool Ok,
        [property: JsonPropertyName("error")] string? Error,
        [property: JsonPropertyName("facts")] Dictionary<string, string>? Facts)
    {
        public string? Fact(string name) => Facts is not null && Facts.TryGetValue(name, out var value) ? value : null;
    }

    /// <summary>Asks go-age every question at once, in one process, and returns its verdicts in order.</summary>
    public static IReadOnlyList<Verdict> Ask(IReadOnlyList<Question> questions)
    {
        var psi = new ProcessStartInfo(Path!)
        {
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
        };

        using var process = Process.Start(psi)!;

        // The program reads all of its input before it writes anything, so writing first cannot deadlock.
        JsonSerializer.Serialize(process.StandardInput.BaseStream, questions);
        process.StandardInput.Close();

        var stdout = process.StandardOutput.ReadToEnd();
        var stderr = process.StandardError.ReadToEnd();
        process.WaitForExit();

        if (process.ExitCode != 0)
            throw new InvalidOperationException($"{Name} exited with code {process.ExitCode}: {stderr}");

        var verdicts = JsonSerializer.Deserialize<List<Verdict>>(stdout)
                       ?? throw new InvalidOperationException($"{Name} wrote no verdicts");

        return verdicts.Count == questions.Count
            ? verdicts
            : throw new InvalidOperationException($"{Name} answered {verdicts.Count} of {questions.Count} questions");
    }
}
