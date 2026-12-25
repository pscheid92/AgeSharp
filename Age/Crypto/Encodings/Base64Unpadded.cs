namespace AgeSharp.Crypto.Encodings;

internal static class Base64Unpadded
{
    private const int StackAllocThreshold = 256;

    /// <summary>
    /// Encodes into a caller-supplied buffer and returns the length written, for secret bodies
    /// where the <see cref="string"/> overload would leave an unclearable copy behind.
    /// </summary>
    public static int Encode(ReadOnlySpan<byte> data, Span<char> destination)
    {
        if (data.IsEmpty)
            return 0;

        if (!Convert.TryToBase64Chars(data, destination, out var written))
            throw new InvalidOperationException("base64 encode failed");

        while (written > 0 && destination[written - 1] == '=')
            written--;

        return written;
    }

    /// <summary>Maximum characters <see cref="Encode(ReadOnlySpan{byte}, Span{char})"/> can write.</summary>
    public static int MaxEncodedLength(int byteCount) => (byteCount + 2) / 3 * 4;

    public static string Encode(ReadOnlySpan<byte> data)
    {
        if (data.IsEmpty)
            return "";

        var maxLen = (data.Length + 2) / 3 * 4;

        var buf = maxLen <= StackAllocThreshold
            ? stackalloc char[maxLen]
            : new char[maxLen];

        return Convert.TryToBase64Chars(data, buf, out var written)
            ? new string(buf[..written].TrimEnd('='))
            : throw new InvalidOperationException("base64 encode failed");
    }

    public static byte[] Decode(ReadOnlySpan<char> chars)
    {
        if (chars.IsEmpty)
            return [];

        if (chars.Contains('='))
            throw new FormatException("base64 input must not contain padding");

        var decoded = DecodeWithPadding(chars);
        VerifyCanonical(decoded, chars);

        return decoded;
    }

    // What is decoded may be a secret (a plugin's file key), so it goes into one array of the
    // exact size, which the caller owns, and the working copies of its text are cleared.
    private static byte[] DecodeWithPadding(ReadOnlySpan<char> chars)
    {
        var paddedLen = (chars.Length + 3) / 4 * 4;

        var padded = paddedLen <= StackAllocThreshold
            ? stackalloc char[paddedLen]
            : new char[paddedLen];

        try
        {
            padded[chars.Length..].Fill('=');
            chars.CopyTo(padded);

            // Unpadded, every 4 characters are 3 bytes, and 2 or 3 left over are 1 or 2.
            var result = new byte[chars.Length / 4 * 3 + chars.Length % 4 * 3 / 4];

            return Convert.TryFromBase64Chars(padded, result, out var bytesWritten) && bytesWritten == result.Length
                ? result
                : throw new FormatException("invalid base64 input");
        }
        finally
        {
            padded.Clear();
        }
    }

    private static void VerifyCanonical(ReadOnlySpan<byte> decoded, ReadOnlySpan<char> originalChars)
    {
        var maxLen = (decoded.Length + 2) / 3 * 4;

        var reencoded = maxLen <= StackAllocThreshold
            ? stackalloc char[maxLen]
            : new char[maxLen];

        if (!Convert.TryToBase64Chars(decoded, reencoded, out var written))
            throw new FormatException("canonicality check failed");

        var isCanonical = reencoded[..written].TrimEnd('=').SequenceEqual(originalChars);
        reencoded.Clear();

        if (!isCanonical)
            throw new FormatException("non-canonical base64 encoding");
    }
}