using System.Text.Json;
using Age.Tests;

namespace Age.Fuzz;

/// <summary>An input for both libraries.</summary>
/// <param name="Kind">What kind of input it is, by which the results are counted.</param>
/// <param name="Question">What both are asked, in go-age-oracle's terms.</param>
/// <param name="Expected">The answer both must give, if that is known.</param>
internal sealed record Case(string Kind, GoAgeOracle.Question Question, Answer? Expected = null);

/// <summary>A kind of input that go-age and AgeSharp are known to answer differently.</summary>
/// <param name="What">What differs, and why.</param>
/// <param name="Explains">
/// Whether it is the reason for two answers, go-age's and AgeSharp's. The answers say who reads the
/// input and who does not; that it is of this kind must be seen in the input itself.
/// </param>
/// <param name="IsDecided">Whether the difference is there on purpose. If not, it was found and is yet to be decided on.</param>
internal sealed record KnownDifference(string What, Func<GoAgeOracle.Question, Answer, Answer, bool> Explains, bool IsDecided = true)
{
    /// <summary>As <see cref="Explains"/>, and false where that fails: then the input is not of this kind.</summary>
    public bool IsReasonFor(GoAgeOracle.Question question, Answer goAge, Answer ageSharp)
    {
        try
        {
            return Explains(question, goAge, ageSharp);
        }
        catch (Exception)
        {
            return false;
        }
    }
}

/// <summary>A comparison.</summary>
/// <param name="Start">Gives, for the repository's folder and random numbers, what makes one case after the other.</param>
/// <param name="KnownDifferences">Where the two are known to differ.</param>
internal sealed record Comparison(Func<string, Random, Func<Case>> Start, KnownDifference[] KnownDifferences);

/// <summary>
/// Asks AgeSharp and go-age's own library the same, and reports where their answers differ: whether
/// they read an input, and what they find in it.
/// </summary>
internal static class Comparisons
{
    // As many as one process of the oracle is asked, and the fewest there can be: enough that every
    // known difference comes up.
    private const int BatchSize = 1000;

    private static readonly Dictionary<string, Comparison> All = new()
    {
        ["read"] = new((repo, random) => new AgeFiles(repo, random).Next, AgeFiles.KnownDifferences),
        ["written"] = new((repo, random) => new WrittenFiles(repo, random).Next, []),
        ["ssh"] = new((repo, random) => new SshKeyFiles(repo, random).Next, SshKeyFiles.KnownDifferences),
    };

    public static int Run(string[] args)
    {
        if (Options.Parse(args, "--cases", 20_000, [.. All.Keys]) is not { } options)
            return 2;

        if (!GoAgeOracle.Available)
        {
            Console.Error.WriteLine($"{GoAgeOracle.Name} is not on PATH: use make compare, or go install -C tools/go-age-oracle .");
            return 2;
        }

        Directory.CreateDirectory(options.OutDir);
        var batches = (options.Amount + BatchSize - 1) / BatchSize;
        Console.WriteLine($"comparing with go-age: {string.Join(", ", options.Names)}, {batches * BatchSize} inputs each, seed {options.Seed}; new differences go to {options.OutDir}");

        var problems = 0;
        foreach (var name in options.Names)
        {
            var report = new Report(name, All[name]);
            Parallel.For(0, batches, batch => CompareBatch(report, new Random(options.Seed * 1_000_003 + batch))); // two seeds share no batch
            problems += report.Write(options.OutDir);
        }

        Console.WriteLine();
        Console.WriteLine(problems == 0 ? "no differences but the known ones" : $"{problems} problems");
        return problems == 0 ? 0 : 1;
    }

    private static void CompareBatch(Report report, Random random)
    {
        var next = report.Comparison.Start(Repo.Root(), random);
        var cases = Enumerable.Range(0, BatchSize).Select(_ => next()).ToList();

        foreach (var (asked, verdict) in cases.Zip(GoAgeOracle.Ask([.. cases.Select(asked => asked.Question)])))
            report.Add(asked, Answer.OfGoAge(verdict), Answer.OfAgeSharp(asked.Question));
    }

    /// <summary>Asks both again what a saved difference was about.</summary>
    public static int Replay(string file)
    {
        var questions = JsonSerializer.Deserialize<GoAgeOracle.Question[]>(File.ReadAllBytes(file))!;
        var same = true;

        foreach (var (question, verdict) in questions.Zip(GoAgeOracle.Ask(questions)))
        {
            var (goAge, ageSharp) = (Answer.OfGoAge(verdict), Answer.OfAgeSharp(question));
            Console.WriteLine($"go-age {goAge}\nAgeSharp {ageSharp}");
            same &= goAge.AgreesWith(ageSharp);
        }

        return same ? 0 : 1;
    }

    /// <summary>Counts the answers of one comparison, and keeps an example of each difference.</summary>
    private sealed class Report(string name, Comparison comparison)
    {
        private sealed class Count
        {
            public int Read, Refused, Known, Different;
        }

        private sealed record Difference(Case Asked, Answer GoAge, Answer AgeSharp)
        {
            public int Times { get; set; } = 1;
        }

        private readonly SortedDictionary<string, Count> _kinds = [];
        private readonly int[] _known = new int[comparison.KnownDifferences.Length];
        private readonly Dictionary<string, Difference> _differences = [];

        public Comparison Comparison => comparison;

        public void Add(Case asked, Answer goAge, Answer ageSharp)
        {
            lock (_kinds)
            {
                if (!_kinds.TryGetValue(asked.Kind, out var count))
                    _kinds[asked.Kind] = count = new Count();

                if (goAge.AgreesWith(ageSharp) && goAge.AgreesWith(asked.Expected ?? goAge))
                {
                    if (goAge is Answer.Reads) count.Read++;
                    else count.Refused++;
                }
                else if (Array.FindIndex(comparison.KnownDifferences, known => known.IsReasonFor(asked.Question, goAge, ageSharp)) is var index and >= 0)
                {
                    count.Known++;
                    _known[index]++;
                }
                else
                {
                    count.Different++;
                    var key = $"{asked.Kind}: go-age {goAge.Summary}, AgeSharp {ageSharp.Summary}{(goAge.AgreesWith(ageSharp) ? ", but not what was encrypted" : "")}";
                    if (!_differences.TryAdd(key, new Difference(asked, goAge, ageSharp)))
                        _differences[key].Times++;
                }
            }
        }

        /// <summary>Writes the counts, and each kind of difference with an example in a file. Returns the number of problems.</summary>
        public int Write(string outDir)
        {
            Console.WriteLine();
            Console.WriteLine($"{name,-28} {"both read",10} {"both refuse",12} {"known",8} {"different",10}");
            foreach (var (kind, count) in _kinds)
                Console.WriteLine($"  {kind,-26} {count.Read,10} {count.Refused,12} {count.Known,8} {count.Different,10}");

            foreach (var (known, times) in comparison.KnownDifferences.Zip(_known))
                Console.WriteLine($"  {(known.IsDecided ? "known" : "known, but UNDECIDED")}, {times} times: {known.What}");

            // A kind that go-age never reads tests nothing, and a known difference that never comes
            // up may be none any more.
            string[] problems =
            [
                .. _kinds.Where(kind => kind.Value is { Read: 0, Known: 0 }).Select(kind => $"{kind.Key}: go-age and AgeSharp never both read one"),
                .. comparison.KnownDifferences.Zip(_known).Where(known => known.Second == 0).Select(known => $"listed as a known difference, but it did not come up: {known.First.What}"),
                .. _differences.Select((difference, i) => $"{difference.Value.Times} times {difference.Key}\n    {Save(difference.Value, Path.Combine(outDir, $"{name}-{i + 1}"))}"),
            ];

            foreach (var problem in problems)
                Console.WriteLine($"  PROBLEM: {problem}");

            return problems.Length;
        }

        private static string Save(Difference difference, string path)
        {
            File.WriteAllBytes(path + ".json", JsonSerializer.SerializeToUtf8Bytes(new[] { difference.Asked.Question }));
            File.WriteAllText(path + ".txt", $"{difference.Asked.Kind}\ngo-age {difference.GoAge}\nAgeSharp {difference.AgeSharp}\n" +
                                             (difference.Asked.Expected is { } expected ? $"expected {expected}\n" : ""));
            return path + ".json";
        }
    }
}
