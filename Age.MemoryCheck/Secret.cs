using System.Text;

namespace Age.MemoryCheck;

/// <summary>Something that must not stay in memory.</summary>
/// <param name="Name">What the results call it.</param>
/// <param name="End">Its last bytes, which are searched for: what is written over a buffer often reaches only its start.</param>
internal sealed record Secret(string Name, Masked End)
{
    public const int LongestEnd = 12;

    public static Secret Of(string name, ReadOnlySpan<byte> bytes) => new(name, Masked.Of(bytes[^Math.Min(LongestEnd, bytes.Length)..]));

    /// <summary>A text, which may be there in bytes and in characters.</summary>
    public static Secret[] OfText(string name, string text) =>
        [Of($"{name}, in bytes", Encoding.ASCII.GetBytes(text)), Of($"{name}, in characters", Encoding.Unicode.GetBytes(text))];
}

/// <summary>Copies of a secret in memory.</summary>
/// <param name="Secret">The secret's name.</param>
/// <param name="Place">What they are in: an array of a type and a length, the stack, or neither.</param>
/// <param name="Count">How many there are.</param>
internal sealed record Copies(string Secret, string Place, int Count);

/// <summary>
/// Bytes under a mask. The process that is searched holds every secret like this, except while a case
/// uses it, so the search finds the copies that AgeSharp made and not that process's own.
/// </summary>
internal sealed record Masked(byte[] Bytes)
{
    public const byte Mask = 0xA5;

    public static Masked Of(ReadOnlySpan<byte> bytes)
    {
        var masked = bytes.ToArray();
        foreach (ref var b in masked.AsSpan())
            b ^= Mask;
        return new Masked(masked);
    }

    public static Masked OfText(string text)
    {
        var masked = new byte[text.Length];
        for (var i = 0; i < masked.Length; i++)
            masked[i] = (byte)(text[i] ^ Mask);
        return new Masked(masked);
    }

    /// <summary>The bytes as they are. A case clears them if they are secret.</summary>
    public byte[] Reveal() => Array.ConvertAll(Bytes, b => (byte)(b ^ Mask));

    /// <summary>The characters of an ASCII text. AgeSharp clears those that it is given.</summary>
    public char[] RevealCharacters() => Array.ConvertAll(Bytes, b => (char)(b ^ Mask));

    /// <summary>An ASCII text, which is in no array on the way. A string cannot be cleared, and the search passes over them.</summary>
    public string RevealText() => string.Create(Bytes.Length, Bytes, static (text, bytes) =>
    {
        for (var i = 0; i < text.Length; i++)
            text[i] = (char)(bytes[i] ^ Mask);
    });
}
