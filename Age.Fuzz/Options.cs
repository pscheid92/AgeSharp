namespace Age.Fuzz;

/// <summary>What <c>run</c> and <c>compare</c> are given: how much to do, the seed, where findings go, and what to try.</summary>
internal sealed record Options(int Amount, int Seed, string OutDir, IReadOnlyList<string> Names)
{
    /// <summary>
    /// Reads the arguments, or says what is wrong with them and returns null. Without a seed it
    /// draws one, and without a name it takes all of them.
    /// </summary>
    public static Options? Parse(string[] args, string amountOption, int defaultAmount, IReadOnlyList<string> allNames)
    {
        var amount = defaultAmount;
        var seed = Random.Shared.Next(1, 1_000_000);
        var outDir = Path.Combine(Path.GetTempPath(), "agesharp-fuzz", DateTime.Now.ToString("yyyyMMdd-HHmmss"));
        var names = new List<string>();

        for (var i = 0; i < args.Length; i++)
        {
            if (args[i] == amountOption && i + 1 < args.Length)
                amount = int.Parse(args[++i]);
            else if (args[i] == "--seed" && i + 1 < args.Length)
                seed = int.Parse(args[++i]);
            else if (args[i] == "--out" && i + 1 < args.Length)
                outDir = Path.GetFullPath(args[++i]);
            else if (allNames.Contains(args[i]))
                names.Add(args[i]);
            else
            {
                Console.Error.WriteLine($"unknown argument \"{args[i]}\"; there are {string.Join(", ", allNames)}");
                return null;
            }
        }

        return new Options(amount, seed, outDir, names.Count > 0 ? names : allNames);
    }
}
