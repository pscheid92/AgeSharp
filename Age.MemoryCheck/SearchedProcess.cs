using System.Runtime;
using System.Runtime.CompilerServices;
using System.Text.Json;

namespace Age.MemoryCheck;

/// <summary>What a searched process says: what its case made, and then which copies it found in its memory.</summary>
internal sealed record Said(Masked? Made, IReadOnlyList<Copies>? Found = null);

/// <summary>
/// The process that does one case and then searches its own memory. It reads the inputs and the secrets
/// from standard input, and answers on standard error: a plugin needs standard output.
/// </summary>
internal static class SearchedProcess
{
    // More than any case takes. While there is room, no garbage is collected: a collection moves arrays,
    // which leaves copies behind that AgeSharp has nothing to do with.
    private const long Room = 240_000_000;

    public static int Run(string name)
    {
        var input = new BinaryReader(Console.OpenStandardInput());
        var given = Read<Given>(input);
        var @case = Cases.All.Single(@case => @case.Name == name);

        if (!GC.TryStartNoGCRegion(Room))
            throw new InvalidOperationException("there is no room to do this without collecting garbage");

        var collections = GC.CollectionCount(0);
        Say(new Said(DoFarDown(@case, given)));
        var found = ProcessMemory.Find(Read<Secret[]>(input));

        if (GC.CollectionCount(0) != collections)
            throw new InvalidOperationException("garbage was collected");

        Say(new Said(Made: null, found));
        return 0;
    }

    // Far down the stack, where nothing that comes after it writes over what it leaves there.
    [MethodImpl(MethodImplOptions.NoInlining)]
    private static Masked? DoFarDown(Case @case, Given given)
    {
        Span<byte> above = stackalloc byte[1 << 18];
        above.Fill(1);
        return @case.Do(given);
    }

    // With its length first, so nothing after it is read: that may be for the plugin.
    public static void Write<T>(BinaryWriter output, T value)
    {
        var json = JsonSerializer.SerializeToUtf8Bytes(value);
        output.Write(json.Length);
        output.Write(json);
    }

    private static T Read<T>(BinaryReader input) => JsonSerializer.Deserialize<T>(input.ReadBytes(input.ReadInt32()))!;

    private static void Say(Said said) => Console.Error.WriteLine(JsonSerializer.Serialize(said));
}
