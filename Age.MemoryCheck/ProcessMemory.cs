using System.Buffers.Binary;
using System.Runtime.InteropServices;

namespace Age.MemoryCheck;

/// <summary>Searches all memory that this process can write to, with functions of macOS.</summary>
internal static unsafe class ProcessMemory
{
    /// <summary>The place of what is neither in an array nor on the stack.</summary>
    public const string Elsewhere = "outside the arrays";

    private const int ChunkSize = 4 << 20;

    // The most bytes of an array that are looked through for its start.
    private const int FarthestStart = 1 << 20;

    private static readonly (nint Type, string Name, int Size)[] ArrayTypes =
    [
        (typeof(byte[]).TypeHandle.Value, "byte", 1), (typeof(char[]).TypeHandle.Value, "char", 2),
        (typeof(int[]).TypeHandle.Value, "int", 4), (typeof(uint[]).TypeHandle.Value, "uint", 4),
        (typeof(long[]).TypeHandle.Value, "long", 8), (typeof(ulong[]).TypeHandle.Value, "ulong", 8),
    ];

    /// <summary>Finds the copies of secrets, except for those in strings, which nobody can clear.</summary>
    public static IReadOnlyList<Copies> Find(IReadOnlyList<Secret> secrets)
    {
        var onStack = 0;
        var byStart = secrets.ToLookup(secret => BinaryPrimitives.ReadUInt32LittleEndian(secret.End.Bytes));
        var firstTwoBytes = new bool[1 << 16];
        foreach (var start in byStart)
            firstTwoBytes[(ushort)start.Key] = true;

        var places = new List<(string Secret, string Place)>();
        var chunk = (byte*)NativeMemory.Alloc(ChunkSize + Secret.LongestEnd);

        foreach (var (region, size) in WritableRegions())
        {
            for (nuint offset = 0; offset < size; offset += ChunkSize)
            {
                var wanted = nuint.Min(ChunkSize + Secret.LongestEnd, size - offset);
                if (mach_vm_read_overwrite(task_self_trap(), region + offset, wanted, (nuint)chunk, out _) != 0)
                    throw new InvalidOperationException("a part of the memory could not be read");

                foreach (var (secret, at) in FindIn(new ReadOnlySpan<byte>(chunk, (int)wanted), firstTwoBytes, byStart))
                {
                    // Not in the chunk that the search itself reads.
                    var address = region + offset + (nuint)at;
                    if (address >= (nuint)chunk && address < (nuint)chunk + ChunkSize + Secret.LongestEnd)
                        continue;

                    if (PlaceOf(address, secret.End.Bytes.Length, region, (nuint)(&onStack)) is { } place)
                        places.Add((secret.Name, place));
                }
            }
        }

        NativeMemory.Free(chunk);
        return [.. places.CountBy(found => found).Select(found => new Copies(found.Key.Secret, found.Key.Place, found.Value))];
    }

    private static List<(nuint Start, nuint Size)> WritableRegions()
    {
        const int basicInfo = 9;
        var regions = new List<(nuint, nuint)>();
        var info = stackalloc int[basicInfo];
        nuint start = 0, size = 0;

        for (uint count = basicInfo; mach_vm_region(task_self_trap(), ref start, ref size, basicInfo, info, ref count, out _) == 0; start += size)
        {
            // Its protection: 1 is to read, 2 to write.
            if ((info[0] & 3) != 3)
                continue;

            // An array may lie across the border of two.
            if (regions.Count > 0 && regions[^1] is var (last, length) && last + length == start)
                regions[^1] = (last, length + size);
            else
                regions.Add((start, size));
        }

        return regions;
    }

    private static List<(Secret, int)> FindIn(ReadOnlySpan<byte> memory, bool[] firstTwoBytes, ILookup<uint, Secret> byStart)
    {
        var found = new List<(Secret, int)>();
        const uint mask = Masked.Mask * 0x01010101u;

        for (var i = 0; i < Math.Min(memory.Length - 3, ChunkSize); i++)
        {
            var start = BinaryPrimitives.ReadUInt32LittleEndian(memory[i..]);

            // Most memory is empty, and no secret starts with four zeros.
            if (start == 0)
            {
                var empty = memory[i..].IndexOfAnyExcept((byte)0);
                i = empty < 0 ? memory.Length : i + empty - 4;
                continue;
            }

            if (!firstTwoBytes[(ushort)(start ^ mask)])
                continue;

            foreach (var secret in byStart[start ^ mask])
            {
                if (IsAt(memory[i..], secret.End.Bytes))
                    found.Add((secret, i));
            }
        }

        return found;
    }

    private static bool IsAt(ReadOnlySpan<byte> memory, ReadOnlySpan<byte> masked)
    {
        if (memory.Length < masked.Length)
            return false;

        for (var i = 0; i < masked.Length; i++)
        {
            if ((memory[i] ^ Masked.Mask) != masked[i])
                return false;
        }

        return true;
    }

    // What holds the bytes at an address, or null for a string. An array or a string starts with eight
    // empty bytes, its type and its length: it is the nearest one before the bytes that reaches over them.
    private static string? PlaceOf(nuint address, int length, nuint region, nuint stack)
    {
        const int stackSize = 8 << 20;
        if (address > stack - stackSize && address < stack + stackSize)
            return "the stack";

        for (var start = address & ~(nuint)7; start > region && address - start < FarthestStart; start -= 8)
        {
            if (*(long*)(start - 8) != 0)
                continue;

            var type = *(nint*)start;
            var count = *(int*)(start + 8);

            if (type == typeof(string).TypeHandle.Value && Holds(start + 12, 2))
                return null;

            foreach (var (arrayType, name, size) in ArrayTypes)
            {
                if (type == arrayType && Holds(start + 16, size))
                    return $"{name}[{count}]";
            }

            bool Holds(nuint first, int size) => count > 0 && address >= first && address + (nuint)length <= first + (nuint)count * (nuint)size;
        }

        return Elsewhere;
    }

    [DllImport("libSystem")]
    private static extern uint task_self_trap();

    [DllImport("libSystem")]
    private static extern int mach_vm_region(uint task, ref nuint address, ref nuint size, int flavor, int* info, ref uint count, out uint name);

    [DllImport("libSystem")]
    private static extern int mach_vm_read_overwrite(uint task, nuint address, nuint size, nuint data, out nuint read);
}
