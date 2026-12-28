using System.Security.Cryptography;
using System.Text;
using AgeSharp.Crypto;
using AgeSharp.Crypto.Encodings;
using AgeSharp.Internal;

namespace AgeSharp.Format.Headers;

internal sealed class Header
{
    public List<Stanza> Stanzas { get; } = new();
    public byte[] Mac { get; private set; } = [];

    /// <summary>
    /// Raw header bytes through "--- " (inclusive, before MAC value) for MAC computation.
    /// </summary>
    private byte[] HeaderBytesForMac { get; set; } = [];

    public static Header Parse(HeaderReader reader)
    {
        var header = new Header();

        var versionLine = reader.ReadLine() ?? throw new AgeFormatException(reader.IsPastTheStart
            ? "empty input: no age header (the stream is at its end: one written to just before must be rewound to be read)"
            : "empty input: no age header");

        if (versionLine != VersionLine.V1)
            throw VersionLine.Refused(versionLine);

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
                throw new AgeFormatException($"unexpected line in header: {KeyText.QuoteLine(line)}");
            }
        }

        return header.Stanzas.Count > 0
            ? header
            : throw new AgeFormatException("header contains no stanzas");
    }

    private static void ParseMacLine(Header header, string line, HeaderReader reader)
    {
        if (!line.StartsWith("--- ", StringComparison.Ordinal))
            throw new AgeFormatException($"expected MAC line starting with '--- ', got: {KeyText.QuoteLine(line)}");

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

        writer.Write(VersionLine.V1);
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