using System.Security.Cryptography;
using System.Text;
using AgeSharp.Crypto;
using AgeSharp.Crypto.Encodings;
using AgeSharp.Internal;

namespace AgeSharp.Format.Headers;

internal sealed class Header
{
    private const string VersionLine = "age-encryption.org/v1";

    public List<Stanza> Stanzas { get; } = new();
    public byte[] Mac { get; private set; } = [];

    /// <summary>
    /// Raw header bytes through "--- " (inclusive, before MAC value) for MAC computation.
    /// </summary>
    private byte[] HeaderBytesForMac { get; set; } = [];

    public static Header Parse(HeaderReader reader)
    {
        var header = new Header();

        var versionLine = reader.ReadLine() ?? throw new AgeFormatException("empty input: no age header (a stream written to just before must be rewound to be read)");

        if (versionLine != VersionLine)
            throw new AgeFormatException(
                // Armor reaches here only where it is not expected, as a detached header, which is
                // binary by definition. Reporting its BEGIN marker as an "unsupported version"
                // would send people looking for a version problem that does not exist.
                versionLine.TrimStart().StartsWith("-----BEGIN AGE ENCRYPTED FILE-----", StringComparison.Ordinal)
                    ? "input is ASCII-armored where a binary age header was expected; a detached header is never armored"
                    // A version line of another age version names the version; anything else is
                    // not an age file at all, as go-age says ("unexpected intro").
                    : versionLine.StartsWith("age-encryption.org/", StringComparison.Ordinal)
                        ? $"unsupported version: {UntrustedText.Quote(versionLine)}"
                        : $"not an age file: its first line is {UntrustedText.Quote(versionLine)}, not \"{VersionLine}\"");

        while (true)
        {
            var line = reader.ReadLine() ?? throw new AgeFormatException("unexpected end of header");

            if (line.StartsWith("-> ", StringComparison.Ordinal))
            {
                if (header.Stanzas.Count == reader.Options.MaxRecipientStanzas)
                    throw new AgeFormatException($"header contains more than {reader.Options.MaxRecipientStanzas} recipient stanzas");

                header.Stanzas.Add(Stanza.Parse(line, reader));
            }
            else if (line.StartsWith("---", StringComparison.Ordinal))
            {
                ParseMacLine(header, line, reader);
                break;
            }
            else
            {
                throw new AgeFormatException($"unexpected line in header: {UntrustedText.Quote(line)}");
            }
        }

        return header.Stanzas.Count > 0
            ? header
            : throw new AgeFormatException("header contains no stanzas");
    }

    private static void ParseMacLine(Header header, string line, HeaderReader reader)
    {
        if (!line.StartsWith("--- ", StringComparison.Ordinal))
            throw new AgeFormatException($"expected MAC line starting with '--- ', got: {UntrustedText.Quote(line)}");

        var macB64 = line[4..];

        try
        {
            header.Mac = Base64Unpadded.Decode(macB64);
        }
        catch (FormatException ex)
        {
            throw new AgeFormatException($"invalid MAC encoding: {ex.Message}", ex);
        }

        if (header.Mac.Length != 32)
            throw new AgeFormatException($"MAC must be 32 bytes, got {header.Mac.Length}");

        // The Go reference computes MAC over everything through "---" (no trailing space).
        // The raw bytes include "--- <mac_b64>\n", so strip the suffix.
        var allRaw = reader.RawBytes;
        var macSuffix = Encoding.ASCII.GetBytes(" " + macB64 + "\n");
        header.HeaderBytesForMac = allRaw[..^macSuffix.Length].ToArray();
    }

    public void VerifyMac(ReadOnlySpan<byte> fileKey)
    {
        var computedMac = ComputeMac(fileKey, HeaderBytesForMac);
        if (!CryptographicOperations.FixedTimeEquals(computedMac, Mac))
            throw new AgeAuthenticationException("header MAC verification failed");
    }

    public static byte[] ComputeMac(ReadOnlySpan<byte> fileKey, ReadOnlySpan<byte> headerBytes)
    {
        // HKDF-SHA-256(ikm=fileKey, salt="", info="header") → hmac_key (32 bytes)
        var hmacKeyBytes = CryptoHelper.HkdfDerive(fileKey, ReadOnlySpan<byte>.Empty, "header", 32);

        try
        {
            return CryptoHelper.HmacSha256(hmacKeyBytes, headerBytes);
        }
        finally
        {
            // A file-key-derived secret, produced on every encrypt and every decrypt.
            CryptographicOperations.ZeroMemory(hmacKeyBytes);
        }
    }

    public void WriteTo(Stream stream, ReadOnlySpan<byte> fileKey)
    {
        var headerStream = new MemoryStream();
        var writer = new StreamWriter(headerStream, leaveOpen: true) { NewLine = "\n" };

        writer.Write(VersionLine);
        writer.Write('\n');
        writer.Flush();

        foreach (var stanza in Stanzas)
            stanza.WriteTo(headerStream);

        writer.Write("---");
        writer.Flush();

        var headerBytesForMac = headerStream.ToArray();
        var mac = ComputeMac(fileKey, headerBytesForMac);

        writer.Write(' ');
        writer.Write(Base64Unpadded.Encode(mac));
        writer.Write('\n');
        writer.Flush();

        headerStream.Position = 0;
        headerStream.CopyTo(stream);
    }
}