using System.Collections.Concurrent;
using System.Diagnostics;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;

namespace Age.MemoryCheck;

/// <summary>Does each case in a process of its own, and compares what is left in its memory with the known copies.</summary>
internal static class Check
{
    private static readonly TimeSpan Patience = TimeSpan.FromMinutes(1);

    /// <summary>
    /// Runs the cases that have one of the given texts in their names, or all. Returns 0 if only the
    /// known copies are left, 1 if not, and 2 if that could not be found out for every case.
    /// </summary>
    public static int Run(string[] names)
    {
        if (!OperatingSystem.IsMacOS())
            return NothingChecked("this reads its memory with functions of macOS");

        if (typeof(AgeSharp.Identities).Assembly.GetCustomAttribute<AssemblyConfigurationAttribute>()?.Configuration != "Release")
            return NothingChecked("the known copies are those of a release build, so use make memory");

        var cases = Cases.All.Where(@case => names.Length == 0 || names.Any(@case.Name.Contains)).ToList();
        if (cases.Count == 0)
            return NothingChecked($"no case has {string.Join(" or ", names)} in its name");

        Console.WriteLine($"{cases.Count} cases, with BouncyCastle {VersionOf(typeof(Org.BouncyCastle.Crypto.IDigest))}, "
                          + $"SSH.NET {VersionOf(typeof(Renci.SshNet.PrivateKeyFile))} and {RuntimeInformation.FrameworkDescription}");

        // This program is the plugin that some of the cases are the client of.
        Environment.SetEnvironmentVariable("PATH", $"{AppContext.BaseDirectory}:{Environment.GetEnvironmentVariable("PATH")}");

        var inputs = new Inputs();
        var results = new ConcurrentDictionary<Case, Result>();
        Parallel.ForEach(cases, new ParallelOptions { MaxDegreeOfParallelism = 4 }, @case => results[@case] = ResultOf(@case, inputs));

        foreach (var @case in cases)
            Console.WriteLine($"  {@case.Name,-60} {results[@case]}");

        Console.WriteLine();
        var leaks = cases.Count(@case => results[@case].More.Length > 0);
        var stale = cases.Count(@case => results[@case].Fewer.Length > 0);
        var failed = cases.Count(@case => results[@case].WhyNot is not null);

        if (leaks > 0)
            Console.WriteLine($"{leaks} cases left more than the known copies: AgeSharp may have left a secret");
        if (stale > 0)
            Console.WriteLine($"{stale} cases left fewer than the known copies: KnownCopies.cs may be out of date");
        if (failed > 0)
            Console.WriteLine($"{failed} of {cases.Count} cases could not be checked");
        if (leaks + stale + failed == 0)
            Console.WriteLine($"nothing is left but the known copies, in all {cases.Count} cases");

        return failed > 0 ? 2 : leaks + stale > 0 ? 1 : 0;
    }

    private static int NothingChecked(string why)
    {
        Console.Error.WriteLine($"nothing was checked: {why}");
        return 2;
    }

    private static string VersionOf(Type type) =>
        type.Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()!.InformationalVersion.Split('+')[0];

    /// <summary>What a case left more or fewer copies of than are known, or why that could not be found out.</summary>
    private sealed record Result(string[] More, string[] Fewer, string? WhyNot = null)
    {
        public override string ToString() =>
            WhyNot is not null ? $"NOT CHECKED: {WhyNot}"
            : More.Length + Fewer.Length == 0 ? "as known"
            : string.Concat([.. More.Select(copies => $"\n      MORE: {copies}"), .. Fewer.Select(copies => $"\n      FEWER: {copies}")]);
    }

    private static Result ResultOf(Case @case, Inputs inputs)
    {
        using var process = Process.Start(new ProcessStartInfo(Environment.ProcessPath!, ["case", @case.Name])
        {
            RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true,
        })!;
        using var timer = new Timer(_ => process.Kill(), null, Patience, Timeout.InfiniteTimeSpan);

        try
        {
            using var output = new BinaryWriter(process.StandardInput.BaseStream);
            SearchedProcess.Write(output, inputs.Given);

            if (@case.Session is { } session)
            {
                output.Write(inputs.Given.Bytes(session));
                output.Flush();
            }

            var made = Listen(process).Made;
            var secrets = made is null ? inputs.Secrets : inputs.Secrets.Concat(inputs.SecretsOf(made));
            SearchedProcess.Write(output, secrets.DistinctBy(secret => Convert.ToHexString(secret.End.Bytes)));
            return Compare(Listen(process).Found!, @case.Known);
        }
        catch (Exception ex)
        {
            return new Result([], [], ex.Message);
        }
    }

    // The next thing the process says. Whatever else is on standard error is the reason if it says nothing.
    private static Said Listen(Process process)
    {
        var rest = new StringBuilder();

        while (process.StandardError.ReadLine() is { } line)
        {
            if (line.StartsWith('{'))
                return JsonSerializer.Deserialize<Said>(line)!;
            rest.AppendLine(line);
        }

        throw new InvalidOperationException(rest.Length > 0 ? rest.ToString().Trim() : "its process ended without a word, or took too long");
    }

    private static Result Compare(IReadOnlyList<Copies> found, Copies[] known)
    {
        // The platform's cipher leaves some of the plaintext in memory of its own, sometimes more and sometimes less.
        var (left, expected) = (Sum(found.Where(copies => copies is not { Secret: "plaintext", Place: ProcessMemory.Elsewhere })), Sum(known));
        var differences = left.Keys.Union(expected.Keys)
            .Select(place => (place.Secret, place.Place, Left: left.GetValueOrDefault(place), Expected: expected.GetValueOrDefault(place))).ToList();

        return new Result(
            [.. differences.Where(copies => copies.Left > copies.Expected).Select(Describe)],
            [.. differences.Where(copies => copies.Left < copies.Expected).Select(Describe)]);

        static Dictionary<(string Secret, string Place), int> Sum(IEnumerable<Copies> copies) =>
            copies.GroupBy(some => (some.Secret, some.Place)).ToDictionary(same => same.Key, same => same.Sum(some => some.Count));

        static string Describe((string Secret, string Place, int Left, int Expected) copies) =>
            $"{copies.Secret}, {copies.Left} times in {copies.Place}, of which {copies.Expected} are known";
    }
}
