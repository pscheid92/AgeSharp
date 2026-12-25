using System.Text;
using AgeSharp;
using AgeSharp.Crypto;
using AgeSharp.Crypto.Aead;
using AgeSharp.Crypto.Encodings;
using AgeSharp.Format.Armor;
using AgeSharp.Format.Headers;
using AgeSharp.Internal;
using AgeSharp.Streaming;
using Xunit;

namespace Age.Tests.Crypto;

public class Base64UnpaddedTests
{
    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    [InlineData(48)]
    public void Encode_Decode_RoundTrip(int length)
    {
        var data = new byte[length];
        new Random(42).NextBytes(data);
        var encoded = Base64Unpadded.Encode(data);
        var decoded = Base64Unpadded.Decode(encoded);
        Assert.Equal(data, decoded);
    }

    [Fact]
    public void Empty_Input_Returns_Empty()
    {
        Assert.Equal("", Base64Unpadded.Encode(ReadOnlySpan<byte>.Empty));
        Assert.Empty(Base64Unpadded.Decode(ReadOnlySpan<char>.Empty));
    }

    [Fact]
    public void Padding_Characters_Rejected()
    {
        var ex = Assert.Throws<FormatException>(() => Base64Unpadded.Decode("AAAA=="));
        Assert.Contains("padding", ex.Message);
    }

    [Fact]
    public void NonCanonical_Encoding_Rejected()
    {
        // "AB" decodes to 1 byte (0x00), but canonical encoding of 0x00 is "AA"
        var ex = Assert.Throws<FormatException>(() => Base64Unpadded.Decode("AB"));
        Assert.Contains("non-canonical", ex.Message);
    }

    [Theory]
    [InlineData("@@@@")]
    [InlineData("AAAAA")] // no number of bytes has 5 characters
    [InlineData("AAAA    ")] // .NET's decoder passes over whitespace
    public void Invalid_Characters_Rejected(string text)
    {
        var ex = Assert.Throws<FormatException>(() => Base64Unpadded.Decode(text));
        Assert.Equal("invalid base64 input", ex.Message);
    }

    // More than 256 characters go on the heap. A stanza's argument may be as long as a header, and
    // that much on the stack would end the process.
    [Theory]
    [InlineData(200)]
    [InlineData(1_000_000)]
    public void Encode_Large_Data_Uses_Heap_Buffer(int length)
    {
        var data = new byte[length];
        new Random(42).NextBytes(data);
        var encoded = Base64Unpadded.Encode(data);
        var decoded = Base64Unpadded.Decode(encoded);
        Assert.Equal(data, decoded);
    }
}

public class Bech32Tests
{
    [Fact]
    public void Encode_Decode_RoundTrip()
    {
        var data = new byte[32];
        new Random(42).NextBytes(data);
        var encoded = Bech32.Encode("age", data);
        var (hrp, decoded) = Bech32.Decode(encoded);
        Assert.Equal("age", hrp);
        Assert.Equal(data, decoded);
    }

    [Fact]
    public void Known_Recipient_RoundTrip()
    {
        using var identity = X25519Identity.Generate();
        var recipientStr = identity.Recipient.ToString();

        Assert.StartsWith("age1", recipientStr);
        var parsed = X25519Recipient.Parse(recipientStr);
        Assert.Equal(recipientStr, parsed.ToString());
    }

    [Fact]
    public void Mixed_Case_Rejected()
    {
        using var identity = X25519Identity.Generate();
        var recipientStr = identity.Recipient.ToString();
        // Force mixed case
        var mixed = recipientStr[..4] + recipientStr[4..].ToUpperInvariant();
        Assert.Throws<FormatException>(() => Bech32.Decode(mixed));
    }

    [Fact]
    public void Invalid_Checksum_Rejected()
    {
        using var identity = X25519Identity.Generate();
        var recipientStr = identity.Recipient.ToString();
        // Flip last character
        var chars = recipientStr.ToCharArray();
        chars[^1] = chars[^1] == 'q' ? 'p' : 'q';
        Assert.Throws<FormatException>(() => Bech32.Decode(new string(chars)));
    }

    [Fact]
    public void Invalid_Character_Rejected()
    {
        Assert.Throws<FormatException>(() => Bech32.Decode("age1b"));
    }

    // BIP-173's vectors, as go-age's own Bech32 test has them (internal/bech32/bech32_test.go),
    // with its two exceptions to the spec: strings over 90 characters are accepted, since age's
    // post-quantum keys are longer. A published oracle for the checksum, not one computed here.
    public static TheoryData<string> Bip173Valid =>
    [
        "A12UEL5L",
        "a12uel5l",
        "an83characterlonghumanreadablepartthatcontainsthenumber1andtheexcludedcharactersbio1tt5tgs",
        "abcdef1qpzry9x8gf2tvdw0s3jn54khce6mua7lmqqqxw",
        "11qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqc8247j",
        "split1checkupstagehandshakeupstreamerranterredcaperred2y9e3w",
        "long10pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7qfcsvr0",
        "an84characterslonghumanreadablepartthatcontainsthenumber1andtheexcludedcharactersbio1569pvx",
    ];

    public static TheoryData<string, string> Bip173Invalid => new()
    {
        { "split1checkupstagehandshakeupstreamerranterredcaperred2y9e2w", "invalid bech32 checksum" },
        { "s lit1checkupstagehandshakeupstreamerranterredcaperredp8hs2p", "character U+0020 is not printable ASCII" },
        { "split1cheo2y9e2w", "invalid bech32 character: o" },
        { "split1a2y9w", "separator not found or invalid position" },
        { "1checkupstagehandshakeupstreamerranterredcaperred2y9e3w", "separator not found or invalid position" },
        { "spl\u007Ft1checkupstagehandshakeupstreamerranterredcaperred2y9e3w", "character U+007F is not printable ASCII" },
        { "pzry9x0s0muk", "separator not found or invalid position" },
        { "1pzry9x0s0muk", "separator not found or invalid position" },
        { "x1b4n0q5v", "invalid bech32 character: b" },
        { "li1dgmt3", "separator not found or invalid position" },
        { "de1lg7wt\u00FF", "character U+00FF is not printable ASCII" },
        { "A1G7SGD8", "invalid bech32 checksum" },
        { "10a06t8", "separator not found or invalid position" },
        { "1qzzfhee", "separator not found or invalid position" },
    };

    [Theory]
    [MemberData(nameof(Bip173Valid))]
    public void Bip173ValidString_Decodes_AndEncodesBack(string valid)
    {
        var (hrp, data) = Bech32.Decode(valid);

        // Decoding lowercases; go-age's Encode gives the case back, this one leaves it lower.
        Assert.Equal(valid, Bech32.Encode(hrp, data), ignoreCase: true);
    }

    // go-age's check on every valid vector: one bit flipped after the separator is caught.
    [Theory]
    [MemberData(nameof(Bip173Valid))]
    public void Bip173ValidString_WithOneBitFlipped_IsRejected(string valid)
    {
        var position = valid.LastIndexOf('1') + 1;
        var flipped = valid[..position] + (char)(valid[position] ^ 1) + valid[(position + 1)..];

        Assert.Throws<FormatException>(() => Bech32.Decode(flipped));
    }

    [Theory]
    [MemberData(nameof(Bip173Invalid))]
    public void Bip173InvalidString_IsRejected(string invalid, string why)
    {
        var ex = Assert.Throws<FormatException>(() => Bech32.Decode(invalid));

        Assert.EndsWith(why, ex.Message, StringComparison.Ordinal);
    }

    // BIP-173: a prefix is made of characters 33 to 126, and a string of one case. Every letter
    // of the alphabet is given the other case in turn, in a prefix that holds them all.
    [Fact]
    public void ThePrefix_IsPrintable_AndOfOneCase()
    {
        const string prefix = "!abcdefghijklmnopqrstuvwxyz~";
        var lower = Bech32.Encode(prefix, [1, 2, 3]);
        var upper = lower.ToUpperInvariant();

        Assert.Equal(prefix, Bech32.Decode(lower).Hrp);
        Assert.Equal(prefix, Bech32.Decode(upper).Hrp);

        for (var i = 1; i < prefix.Length - 1; i++)
        {
            foreach (var mixed in new[] { lower[..i] + upper[i] + lower[(i + 1)..], upper[..i] + lower[i] + upper[(i + 1)..] })
            {
                var ex = Assert.Throws<FormatException>(() => Bech32.Decode(mixed));
                Assert.Equal("invalid bech32 string: mixed case", ex.Message);
            }
        }
    }

    // go-age's TestDecodeShortDataPart: short data parts, some with U+212A KELVIN SIGN.
    [Theory]
    [InlineData("AA3100AC\u212A")]
    [InlineData("BK1\u212A0JFM")]
    [InlineData("AQM1KZCML")]
    public void AShortDataPart_IsRejected(string invalid)
    {
        Assert.Throws<FormatException>(() => Bech32.Decode(invalid));
    }

    // The two padding rules of BIP-173's bit conversion, which go-age applies too. Without them
    // a key has more than one spelling: the same bytes, a different string, a valid checksum.

    // 32 bytes are 256 bits, in 52 groups of five: the last group carries one bit of the key and
    // four bits of padding, which must be zero.
    [Theory]
    [InlineData(0b00001)]
    [InlineData(0b01000)]
    [InlineData(0b01111)]
    public void PaddingBitsThatAreNotZero_AreRejected(int padding)
    {
        using var identity = X25519Identity.Generate();
        var groups = Groups(identity.Recipient.ToString());
        groups[^1] |= (byte)padding;
        var respelled = Bip173.Encode("age", groups);

        var ex = Assert.Throws<FormatException>(() => Bech32.Decode(respelled));
        Assert.Contains("non-zero padding", ex.Message, StringComparison.Ordinal);
        Assert.Throws<FormatException>(() => X25519Recipient.Parse(respelled));
    }

    // Five bytes are 40 bits, exactly eight groups. A ninth group, all zero, would be a whole
    // group of nothing but padding.
    [Fact]
    public void AWholeGroupOfPadding_IsRejected()
    {
        byte[] data = [1, 2, 3, 4, 5];
        var groups = Groups(Bech32.Encode("age1test", data));
        var respelled = Bip173.Encode("age1test", [.. groups, 0]);

        var ex = Assert.Throws<FormatException>(() => Bech32.Decode(respelled));
        Assert.Contains("excess padding", ex.Message, StringComparison.Ordinal);
    }

    // It may be a secret key, of another type or in the wrong place.
    [Fact]
    public void DataThatItsReaderRefuses_IsCleared()
    {
        byte[] refused = [];

        Assert.Throws<FormatException>(() => Bech32.Decode<string>(Bech32.Encode("age", [1, 2, 3]), (_, data) =>
        {
            refused = data;
            throw new FormatException("not one of mine");
        }));

        Assert.Equal(new byte[3], refused);
    }

    // The encoder these tests respell keys with is the test's own, so it is held to BIP-173's
    // published vector and to the library's encoder before anything is concluded from it.
    [Fact]
    public void TheTestsOwnEncoder_MatchesBip173AndTheLibrary()
    {
        Assert.Equal("abcdef1qpzry9x8gf2tvdw0s3jn54khce6mua7lmqqqxw", Bip173.Encode("abcdef", [.. Enumerable.Range(0, 32).Select(i => (byte)i)]));
        Assert.Equal("a12uel5l", Bip173.Encode("a", []));

        using var identity = X25519Identity.Generate();
        var recipient = identity.Recipient.ToString();
        Assert.Equal(recipient, Bip173.Encode("age", Groups(recipient)));
    }

    // The 5-bit groups of a Bech32 string's data part, without its six checksum characters.
    private static byte[] Groups(string bech32)
    {
        var data = bech32[(bech32.LastIndexOf('1') + 1)..^6];
        return [.. data.Select(c => (byte)Bip173.Charset.IndexOf(c))];
    }

    /// <summary>
    /// Bech32 from 5-bit groups, written from BIP-173 for these tests: the library's encoder
    /// takes bytes and pads them itself, so it cannot spell a key any way but the canonical one.
    /// </summary>
    private static class Bip173
    {
        public const string Charset = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";

        private static readonly uint[] Generator = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];

        public static string Encode(string hrp, byte[] groups)
        {
            byte[] values = [.. hrp.Select(c => (byte)(c >> 5)), 0, .. hrp.Select(c => (byte)(c & 31)), .. groups, 0, 0, 0, 0, 0, 0];
            var polymod = Polymod(values) ^ 1;
            var checksum = Enumerable.Range(0, 6).Select(i => (byte)((polymod >> (5 * (5 - i))) & 31));

            return hrp + "1" + string.Concat(groups.Concat(checksum).Select(g => Charset[g]));
        }

        private static uint Polymod(byte[] values)
        {
            uint chk = 1;

            foreach (var value in values)
            {
                var top = chk >> 25;
                chk = ((chk & 0x1ffffff) << 5) ^ value;

                for (var i = 0; i < 5; i++)
                {
                    if (((top >> i) & 1) != 0)
                        chk ^= Generator[i];
                }
            }

            return chk;
        }
    }
}

public class HeaderReaderTests
{
    [Fact]
    public void Reads_LF_Terminated_Lines()
    {
        var stream = new MemoryStream("hello\nworld\n"u8.ToArray());
        var reader = new HeaderReader(stream);
        Assert.Equal("hello", reader.ReadLine());
        Assert.Equal("world", reader.ReadLine());
    }

    [Fact]
    public void Returns_Null_At_EOF_On_Empty_Stream()
    {
        var stream = new MemoryStream([]);
        var reader = new HeaderReader(stream);
        Assert.Null(reader.ReadLine());
    }

    [Fact]
    public void Throws_On_CR()
    {
        var stream = new MemoryStream("hello\r\n"u8.ToArray());
        var reader = new HeaderReader(stream);
        Assert.Throws<AgeFormatException>(() => reader.ReadLine());
    }

    [Fact]
    public void Throws_On_NonAscii()
    {
        var stream = new MemoryStream([0x80, 0x0A]);
        var reader = new HeaderReader(stream);
        Assert.Throws<AgeFormatException>(() => reader.ReadLine());
    }

    [Fact]
    public void RawBytes_Tracks_All_Bytes_Read()
    {
        var content = "abc\ndef\n"u8.ToArray();
        var stream = new MemoryStream(content);
        var reader = new HeaderReader(stream);
        reader.ReadLine();
        reader.ReadLine();
        Assert.Equal(content, reader.RawBytes.ToArray());
    }

    [Fact]
    public void ReadPayloadBytes_Reads_Exact_Count()
    {
        var data = new byte[] { 1, 2, 3, 4, 5 };
        var stream = new MemoryStream(data);
        var reader = new HeaderReader(stream);
        var buf = new byte[3];
        int read = reader.ReadPayloadBytes(buf);
        Assert.Equal(3, read);
        Assert.Equal(new byte[] { 1, 2, 3 }, buf);
    }

    [Fact]
    public void Throws_On_EOF_Without_Trailing_Newline()
    {
        // Partial line with no \n triggers "unexpected end of stream"
        var stream = new MemoryStream("hello"u8.ToArray());
        var reader = new HeaderReader(stream);
        Assert.Throws<AgeFormatException>(() => reader.ReadLine());
    }
}

public class StanzaTests
{
    [Fact]
    public void Parse_AtTheEndOfTheHeader_IsAFormatError()
    {
        var ex = Assert.Throws<AgeFormatException>(() => Stanza.Parse(new HeaderReader(new MemoryStream())));

        Assert.Contains("unexpected end of header", ex.Message);
    }

    [Fact]
    public void Parse_Valid_Stanza_With_Args_And_Body()
    {
        var text = "-> X25519 abc123\ndGVzdA\n\n";
        var stream = new MemoryStream(Encoding.ASCII.GetBytes(text));
        var reader = new HeaderReader(stream);
        var stanza = Stanza.Parse(reader);
        Assert.Equal("X25519", stanza.Type);
        Assert.Single(stanza.Args);
        Assert.Equal("abc123", stanza.Args[0]);
        Assert.Equal("test"u8.ToArray(), stanza.Body.ToArray());
    }

    [Fact]
    public void Parse_Stanza_With_Empty_Body()
    {
        var text = "-> scrypt salt 18\n\n";
        var stream = new MemoryStream(Encoding.ASCII.GetBytes(text));
        var reader = new HeaderReader(stream);
        var stanza = Stanza.Parse(reader);
        Assert.Equal("scrypt", stanza.Type);
        Assert.Equal(["salt", "18"], stanza.Args);
        Assert.True(stanza.Body.IsEmpty);
    }

    [Fact]
    public void Parse_Stanza_With_MultiLine_Body()
    {
        // 48 bytes encodes to 64 base64 chars (exactly one full line), requiring a short/empty final line
        var body = new byte[48];
        new Random(42).NextBytes(body);
        var encoded = Base64Unpadded.Encode(body);
        Assert.Equal(64, encoded.Length);
        var text = $"-> test\n{encoded}\n\n";
        var stream = new MemoryStream(Encoding.ASCII.GetBytes(text));
        var reader = new HeaderReader(stream);
        var stanza = Stanza.Parse(reader);
        Assert.Equal(body, stanza.Body.ToArray());
    }

    [Fact]
    public void Reject_Missing_Arrow_Prefix()
    {
        var text = "X25519 abc\ndata\n\n";
        var stream = new MemoryStream(Encoding.ASCII.GetBytes(text));
        var reader = new HeaderReader(stream);
        Assert.Throws<AgeFormatException>(() => Stanza.Parse(reader));
    }

    [Fact]
    public void Reject_Body_Line_Exceeding_64_Characters()
    {
        var longLine = new string('A', 65);
        var text = $"-> test\n{longLine}\n\n";
        var stream = new MemoryStream(Encoding.ASCII.GetBytes(text));
        var reader = new HeaderReader(stream);
        Assert.Throws<AgeFormatException>(() => Stanza.Parse(reader));
    }

    [Fact]
    public void WriteTo_Parse_RoundTrip()
    {
        var body = new byte[50];
        new Random(42).NextBytes(body);
        var original = new Stanza("X25519", ["argA", "argB"], body);

        using var ms = new MemoryStream();
        original.WriteTo(ms);
        ms.Position = 0;
        var reader = new HeaderReader(ms);
        var parsed = Stanza.Parse(reader);

        Assert.Equal(original.Type, parsed.Type);
        Assert.Equal(original.Args, parsed.Args);
        Assert.Equal(original.Body.ToArray(), parsed.Body.ToArray());
    }

    [Fact]
    public void WriteTo_Empty_Body_RoundTrips()
    {
        var original = new Stanza("test", [], []);
        using var ms = new MemoryStream();
        original.WriteTo(ms);
        ms.Position = 0;
        var reader = new HeaderReader(ms);
        var parsed = Stanza.Parse(reader);
        Assert.True(parsed.Body.IsEmpty);
    }

    [Fact]
    public void WriteTo_ExactMultipleOf64_Body_RoundTrips()
    {
        // 48 bytes → exactly 64 base64 chars → needs trailing empty line
        var body = new byte[48];
        new Random(42).NextBytes(body);
        var original = new Stanza("test", [], body);
        using var ms = new MemoryStream();
        original.WriteTo(ms);
        ms.Position = 0;
        var reader = new HeaderReader(ms);
        var parsed = Stanza.Parse(reader);
        Assert.Equal(body, parsed.Body.ToArray());
    }

    [Fact]
    public void Reject_Empty_Stanza_Type()
    {
        // "-> \n" means the rest after "-> " is empty → split gives [""]
        var text = "-> \n\n";
        var stream = new MemoryStream(Encoding.ASCII.GetBytes(text));
        var reader = new HeaderReader(stream);
        Assert.Throws<AgeFormatException>(() => Stanza.Parse(reader));
    }

    [Fact]
    public void Reject_EOF_During_Body_Read()
    {
        var text = "-> test\n";  // no body lines at all, EOF
        var stream = new MemoryStream(Encoding.ASCII.GetBytes(text));
        var reader = new HeaderReader(stream);
        Assert.Throws<AgeFormatException>(() => Stanza.Parse(reader));
    }

    [Fact]
    public void Reject_Invalid_Character_In_Type()
    {
        var text = "-> te\x01st\n\n";
        var stream = new MemoryStream(Encoding.ASCII.GetBytes(text));
        var reader = new HeaderReader(stream);
        Assert.Throws<AgeFormatException>(() => Stanza.Parse(reader));
    }
}

public class HeaderTests
{
    [Fact]
    public void Parse_Valid_Header_With_MAC()
    {
        // Build a valid header by writing one, then parsing it back
        var fileKey = new byte[16];
        new Random(42).NextBytes(fileKey);

        var header = new Header();
        header.Stanzas.Add(new Stanza("X25519", ["ephemeralkey"], new byte[32]));

        using var ms = new MemoryStream();
        header.WriteTo(ms, fileKey);

        ms.Position = 0;
        var reader = new HeaderReader(ms);
        var parsed = Header.Parse(reader);

        Assert.Single(parsed.Stanzas);
        Assert.Equal(32, parsed.Mac.Length);
        parsed.VerifyMac(fileKey);
    }

    [Fact]
    public void Reject_Wrong_Version_Line()
    {
        var text = "age-encryption.org/v2\n-> test\n\n--- AAAA\n";
        var stream = new MemoryStream(Encoding.ASCII.GetBytes(text));
        var reader = new HeaderReader(stream);
        Assert.Throws<AgeFormatException>(() => Header.Parse(reader));
    }

    [Fact]
    public void Reject_Header_With_No_Stanzas()
    {
        // MAC line immediately after version
        var macBytes = new byte[32];
        var macB64 = Base64Unpadded.Encode(macBytes);
        var text = $"age-encryption.org/v1\n--- {macB64}\n";
        var stream = new MemoryStream(Encoding.ASCII.GetBytes(text));
        var reader = new HeaderReader(stream);
        Assert.Throws<AgeFormatException>(() => Header.Parse(reader));
    }

    [Fact]
    public void ComputeMac_Deterministic()
    {
        var fileKey = new byte[] { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 };
        var headerBytes = "age-encryption.org/v1\n-> test\n\n---"u8.ToArray();

        var mac1 = Header.ComputeMac(fileKey, headerBytes);
        var mac2 = Header.ComputeMac(fileKey, headerBytes);

        Assert.Equal(mac1, mac2);
        Assert.Equal(32, mac1.Length);
    }

    [Fact]
    public void WriteTo_Parse_RoundTrip_With_MAC_Verification()
    {
        var fileKey = new byte[16];
        new Random(123).NextBytes(fileKey);

        var header = new Header();
        header.Stanzas.Add(new Stanza("X25519", ["arg1"], new byte[32]));
        header.Stanzas.Add(new Stanza("X25519", ["arg2"], new byte[32]));

        using var ms = new MemoryStream();
        header.WriteTo(ms, fileKey);

        ms.Position = 0;
        var reader = new HeaderReader(ms);
        var parsed = Header.Parse(reader);

        Assert.Equal(2, parsed.Stanzas.Count);
        parsed.VerifyMac(fileKey); // Should not throw
    }

    [Fact]
    public void Reject_Invalid_MAC_Encoding()
    {
        var text = "age-encryption.org/v1\n-> test\n\n--- @@@invalid\n";
        var stream = new MemoryStream(Encoding.ASCII.GetBytes(text));
        var reader = new HeaderReader(stream);
        Assert.Throws<AgeFormatException>(() => Header.Parse(reader));
    }

    [Fact]
    public void Reject_MAC_Wrong_Length()
    {
        // 16 bytes instead of 32
        var shortMac = Base64Unpadded.Encode(new byte[16]);
        var text = $"age-encryption.org/v1\n-> test\n\n--- {shortMac}\n";
        var stream = new MemoryStream(Encoding.ASCII.GetBytes(text));
        var reader = new HeaderReader(stream);
        Assert.Throws<AgeFormatException>(() => Header.Parse(reader));
    }

    [Fact]
    public void Reject_Footer_Without_Space()
    {
        // "---\n" with no space before MAC
        var text = "age-encryption.org/v1\n-> test\n\n---\n";
        var stream = new MemoryStream(Encoding.ASCII.GetBytes(text));
        var reader = new HeaderReader(stream);
        Assert.Throws<AgeFormatException>(() => Header.Parse(reader));
    }

    [Fact]
    public void Reject_Unexpected_Line_In_Header()
    {
        var macB64 = Base64Unpadded.Encode(new byte[32]);
        var text = $"age-encryption.org/v1\n-> test\n\nbogus line\n--- {macB64}\n";
        var stream = new MemoryStream(Encoding.ASCII.GetBytes(text));
        var reader = new HeaderReader(stream);
        Assert.Throws<AgeFormatException>(() => Header.Parse(reader));
    }

    [Fact]
    public void VerifyMac_Rejects_Wrong_Key()
    {
        var fileKey = new byte[16];
        new Random(42).NextBytes(fileKey);

        var header = new Header();
        header.Stanzas.Add(new Stanza("X25519", ["arg"], new byte[32]));

        using var ms = new MemoryStream();
        header.WriteTo(ms, fileKey);

        ms.Position = 0;
        var reader = new HeaderReader(ms);
        var parsed = Header.Parse(reader);

        var wrongKey = new byte[16];
        new Random(99).NextBytes(wrongKey);
        Assert.Throws<AgeAuthenticationException>(() => parsed.VerifyMac(wrongKey));
    }
}

public class AsciiArmorTests
{
    private static byte[] ReadAllBytes(Stream stream)
    {
        using var ms = new MemoryStream();
        stream.CopyTo(ms);
        return ms.ToArray();
    }

    [Fact]
    public void Armor_Dearmor_RoundTrip()
    {
        var data = new byte[100];
        new Random(42).NextBytes(data);

        using var input = new MemoryStream(data);
        using var armored = new MemoryStream();
        Armor.Encode(input, armored);

        armored.Position = 0;
        using var dearmored = AsciiArmor.Dearmor(armored);
        Assert.Equal(data, ReadAllBytes(dearmored));
    }

    [Fact]
    public void IsArmored_Detects_Armored_Input()
    {
        var data = new byte[10];
        using var input = new MemoryStream(data);
        using var armored = new MemoryStream();
        Armor.Encode(input, armored);

        armored.Position = 0;
        Assert.True(AsciiArmor.IsArmored(armored, AgeDecryptOptions.Default));
    }

    [Fact]
    public void IsArmored_Returns_False_For_Binary_Input()
    {
        byte[] data = [0x00, 0x01, 0x02, 0x03];
        using var stream = new MemoryStream(data);
        Assert.False(AsciiArmor.IsArmored(stream, AgeDecryptOptions.Default));
    }

    [Fact]
    public void Reject_Missing_Begin_Marker()
    {
        var text = "not a marker\n-----END AGE ENCRYPTED FILE-----\n";
        using var stream = new MemoryStream(Encoding.ASCII.GetBytes(text));
        Assert.Throws<AgeFormatException>(() => AsciiArmor.Dearmor(stream));
    }

    [Fact]
    public void Reject_Missing_End_Marker()
    {
        var text = "-----BEGIN AGE ENCRYPTED FILE-----\nAAAA\n";
        using var stream = new MemoryStream(Encoding.ASCII.GetBytes(text));
        Assert.Throws<AgeFormatException>(() => { using var s = AsciiArmor.Dearmor(stream); ReadAllBytes(s); });
    }

    [Fact]
    public void Reject_Trailing_NonWhitespace_Data()
    {
        var data = new byte[10];
        using var input = new MemoryStream(data);
        using var armored = new MemoryStream();
        Armor.Encode(input, armored);

        // Append trailing non-whitespace
        armored.Write("extra"u8);
        armored.Position = 0;
        Assert.Throws<AgeFormatException>(() => { using var s = AsciiArmor.Dearmor(armored); ReadAllBytes(s); });
    }

    [Fact]
    public void Reject_Empty_Body_Lines()
    {
        var text = "-----BEGIN AGE ENCRYPTED FILE-----\n\n-----END AGE ENCRYPTED FILE-----\n";
        using var stream = new MemoryStream(Encoding.ASCII.GetBytes(text));
        Assert.Throws<AgeFormatException>(() => { using var s = AsciiArmor.Dearmor(stream); ReadAllBytes(s); });
    }

    [Fact]
    public void Reject_Oversized_Armor_Line()
    {
        // A single body line far longer than any legal armor line must be rejected
        // without buffering the whole (potentially unbounded) line into memory.
        var text = "-----BEGIN AGE ENCRYPTED FILE-----\n" + new string('A', AgeLimits.MaxArmorLineBytes + 1000) + "\n";
        using var stream = new MemoryStream(Encoding.ASCII.GetBytes(text));
        var ex = Assert.Throws<AgeFormatException>(() => { using var s = AsciiArmor.Dearmor(stream); ReadAllBytes(s); });
        Assert.Contains("exceeds", ex.Message);
    }

    [Fact]
    public void Reject_Oversized_Line_Before_Begin_Marker()
    {
        // The bound must also protect the marker search before the armor body.
        var text = new string('x', AgeLimits.MaxArmorLineBytes + 1000);
        using var stream = new MemoryStream(Encoding.ASCII.GetBytes(text));
        Assert.Throws<AgeFormatException>(() => AsciiArmor.Dearmor(stream));
    }

    [Fact]
    public void Reject_Oversized_Header_Line()
    {
        // A header line with no newline must be bounded before authentication. As in go-age, the
        // bound is the header's own 2 MiB, not a separate per-line limit.
        var text = "age-encryption.org/v1\n" + new string('a', AgeLimits.MaxHeaderBytes + 1000);
        using var stream = new MemoryStream(Encoding.ASCII.GetBytes(text));
        var ex = Assert.Throws<AgeFormatException>(() => AgeHeader.Read(stream));
        Assert.Contains("exceeds", ex.Message);
    }

    [Fact]
    public void Reject_Oversized_Header_Total()
    {
        // Many individually-short lines — none tripping the per-line cap — must
        // still be bounded in total, so a header padded with a huge number of
        // small (structurally valid) stanzas can't exhaust memory before the MAC
        // is checked. Drive HeaderReader directly with an endless run of short
        // lines: the total-bytes cap must stop it well before it reads forever.
        using var stream = new RepeatingLineStream(lineLength: 64);
        var reader = new HeaderReader(stream);
        var ex = Assert.Throws<AgeFormatException>(() =>
        {
            while (reader.ReadLine() is not null) { }
        });
        Assert.Contains("exceeds", ex.Message);
    }

    // Emits a version line, then an unbounded sequence of identical short lines ("xxx…\n"), each
    // below the per-line cap, so only the total-header cap can terminate a read loop.
    private sealed class RepeatingLineStream(int lineLength) : Stream
    {
        private static readonly byte[] VersionLine = "age-encryption.org/v1\n"u8.ToArray();
        private readonly byte[] _line = BuildLine(lineLength);
        private long _pos;

        private static byte[] BuildLine(int length)
        {
            var line = new byte[length];
            Array.Fill(line, (byte)'x');
            line[length - 1] = (byte)'\n';
            return line;
        }

        public override int Read(byte[] buffer, int offset, int count)
        {
            for (var i = 0; i < count; i++, _pos++)
                buffer[offset + i] = _pos < VersionLine.Length ? VersionLine[_pos] : _line[(_pos - VersionLine.Length) % _line.Length];
            return count;
        }

        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => _pos; set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }

    [Fact]
    public void Dearmor_Skips_Leading_Whitespace()
    {
        var data = new byte[10];
        new Random(42).NextBytes(data);
        using var input = new MemoryStream(data);
        using var armored = new MemoryStream();
        Armor.Encode(input, armored);

        // Prepend whitespace
        var armoredBytes = armored.ToArray();
        // On lines of their own: whitespace in front of the begin marker is refused, as in go-age.
        var withWs = new byte[4 + armoredBytes.Length];
        withWs[0] = (byte)' ';
        withWs[1] = (byte)'\n';
        withWs[2] = (byte)'\t';
        withWs[3] = (byte)'\n';
        armoredBytes.CopyTo(withWs, 4);

        using var wsStream = new MemoryStream(withWs);
        using var dearmored = AsciiArmor.Dearmor(wsStream);
        Assert.Equal(data, ReadAllBytes(dearmored));
    }

    [Fact]
    public void IsArmored_With_Leading_Whitespace()
    {
        var data = new byte[10];
        using var input = new MemoryStream(data);
        using var armored = new MemoryStream();
        Armor.Encode(input, armored);

        var armoredBytes = armored.ToArray();
        var withWs = new byte[2 + armoredBytes.Length];
        withWs[0] = (byte)' ';
        withWs[1] = (byte)'\n';
        armoredBytes.CopyTo(withWs, 2);

        using var wsStream = new MemoryStream(withWs);
        Assert.True(AsciiArmor.IsArmored(wsStream, AgeDecryptOptions.Default));
    }

    [Fact]
    public void Reject_Whitespace_In_Body_Line()
    {
        var text = "-----BEGIN AGE ENCRYPTED FILE-----\n AAAA\n-----END AGE ENCRYPTED FILE-----\n";
        using var stream = new MemoryStream(Encoding.ASCII.GetBytes(text));
        Assert.Throws<AgeFormatException>(() => { using var s = AsciiArmor.Dearmor(stream); ReadAllBytes(s); });
    }

    [Fact]
    public void Reject_Body_Line_Over_64_Characters()
    {
        var longLine = new string('A', 68); // > 64
        var text = $"-----BEGIN AGE ENCRYPTED FILE-----\n{longLine}\n-----END AGE ENCRYPTED FILE-----\n";
        using var stream = new MemoryStream(Encoding.ASCII.GetBytes(text));
        Assert.Throws<AgeFormatException>(() => { using var s = AsciiArmor.Dearmor(stream); ReadAllBytes(s); });
    }

    [Fact]
    public void Reject_Short_Line_Not_Last()
    {
        // Short line followed by another body line
        var text = "-----BEGIN AGE ENCRYPTED FILE-----\nAA==\nAAAA\n-----END AGE ENCRYPTED FILE-----\n";
        using var stream = new MemoryStream(Encoding.ASCII.GetBytes(text));
        Assert.Throws<AgeFormatException>(() => { using var s = AsciiArmor.Dearmor(stream); ReadAllBytes(s); });
    }

    [Fact]
    public void Reject_Invalid_Base64_Character_In_Body()
    {
        var text = "-----BEGIN AGE ENCRYPTED FILE-----\n@@@@\n-----END AGE ENCRYPTED FILE-----\n";
        using var stream = new MemoryStream(Encoding.ASCII.GetBytes(text));
        Assert.Throws<AgeFormatException>(() => { using var s = AsciiArmor.Dearmor(stream); ReadAllBytes(s); });
    }

    [Fact]
    public void Reject_NonCanonical_Base64_In_Body()
    {
        // "AAAB" decodes to [0,0,1], but we encode with trailing bits set differently
        // Use "AAA=" which decodes to [0,0] — canonical for [0,0] is "AAA="
        // Instead: "Aa==" decodes to a byte, but canonical is something else
        // Simplest: use a padded string that re-encodes differently
        // "AQ==" is canonical for [1]. "AR==" decodes to [1] as well? No.
        // Let's try: "AB==" → decodes to [0], canonical for [0] is "AA=="
        var text = "-----BEGIN AGE ENCRYPTED FILE-----\nAB==\n-----END AGE ENCRYPTED FILE-----\n";
        using var stream = new MemoryStream(Encoding.ASCII.GetBytes(text));
        Assert.Throws<AgeFormatException>(() => { using var s = AsciiArmor.Dearmor(stream); ReadAllBytes(s); });
    }

    [Fact]
    public void Dearmor_Handles_CRLF()
    {
        var data = new byte[10];
        new Random(42).NextBytes(data);
        using var input = new MemoryStream(data);
        using var armored = new MemoryStream();
        Armor.Encode(input, armored);

        // Replace \n with \r\n
        var armoredStr = Encoding.ASCII.GetString(armored.ToArray());
        var crlfStr = armoredStr.Replace("\n", "\r\n");
        using var crlfStream = new MemoryStream(Encoding.ASCII.GetBytes(crlfStr));
        using var dearmored = AsciiArmor.Dearmor(crlfStream);
        Assert.Equal(data, ReadAllBytes(dearmored));
    }

    [Fact]
    public void Allows_Trailing_Whitespace_After_End()
    {
        var data = new byte[10];
        new Random(42).NextBytes(data);
        using var input = new MemoryStream(data);
        using var armored = new MemoryStream();
        Armor.Encode(input, armored);

        armored.Write("\n  \n"u8);
        armored.Position = 0;
        using var dearmored = AsciiArmor.Dearmor(armored);
        Assert.Equal(data, ReadAllBytes(dearmored));
    }

    // --- C1: a full-width final line may carry base64 padding ---

    [Fact]
    public void Armor_Dearmor_RoundTrip_Every_Length_Through_A_Full_Mod48_Cycle()
    {
        // A final chunk of 46 bytes encodes to 64 characters ending "==", and one of 47 bytes to
        // 64 characters ending "=". The decoder used to require every 64-character line to decode
        // to a full 48 bytes, so it rejected its own output at those two residues — 2 of every 48
        // payload lengths, ~4% of arbitrary armored files.
        for (var length = 0; length <= 200; length++)
        {
            var data = new byte[length];
            new Random(length).NextBytes(data);

            using var input = new MemoryStream(data);
            using var armored = new MemoryStream();
            Armor.Encode(input, armored);

            armored.Position = 0;
            using var dearmored = AsciiArmor.Dearmor(armored);
            Assert.Equal(data, ReadAllBytes(dearmored));
        }
    }

    [Fact]
    public void Accepts_Full_Width_Final_Line_With_Padding()
    {
        // 46 bytes -> "…==", 47 bytes -> "…=", both exactly 64 characters wide.
        foreach (var length in new[] { 46, 47 })
        {
            var data = new byte[length];
            new Random(length).NextBytes(data);

            var body = Convert.ToBase64String(data);
            Assert.Equal(64, body.Length);

            var text = $"-----BEGIN AGE ENCRYPTED FILE-----\n{body}\n-----END AGE ENCRYPTED FILE-----\n";
            using var stream = new MemoryStream(Encoding.ASCII.GetBytes(text));
            using var dearmored = AsciiArmor.Dearmor(stream);
            Assert.Equal(data, ReadAllBytes(dearmored));
        }
    }

    [Fact]
    public void Reject_NonCanonical_Padding_On_A_Full_Width_Line()
    {
        // Accepting padded full-width lines must not weaken canonicality: the bits the padding
        // covers still have to be zero. "…B==" sets bits that "…A==" leaves clear.
        var body = new string('A', 61) + "B==";
        Assert.Equal(64, body.Length);
        var text = $"-----BEGIN AGE ENCRYPTED FILE-----\n{body}\n-----END AGE ENCRYPTED FILE-----\n";
        using var stream = new MemoryStream(Encoding.ASCII.GetBytes(text));
        var ex = Assert.Throws<AgeFormatException>(() => { using var s = AsciiArmor.Dearmor(stream); ReadAllBytes(s); });
        Assert.Contains("non-canonical", ex.Message);
    }

    [Fact]
    public void Reject_Full_Width_Padded_Line_Followed_By_Another_Body_Line()
    {
        // A padded line ends the body whatever its width, so anything after it is an error.
        var padded = Convert.ToBase64String(new byte[46]);
        var text = $"-----BEGIN AGE ENCRYPTED FILE-----\n{padded}\n{new string('A', 64)}\n-----END AGE ENCRYPTED FILE-----\n";
        using var stream = new MemoryStream(Encoding.ASCII.GetBytes(text));
        var ex = Assert.Throws<AgeFormatException>(() => { using var s = AsciiArmor.Dearmor(stream); ReadAllBytes(s); });
        Assert.Contains("not the last line", ex.Message);
    }
}

public class StreamEncryptionTests
{
    // The payload is built here from a raw payload key and decrypted through DecryptStream, as
    // the library reads it. Refused: a STREAM that ends in an empty chunk after others, one cut at
    // a chunk boundary (its last chunk is then not marked final), and a chunk shorter than its tag.
    [Fact]
    public void Decrypt_RefusesABrokenSequence()
    {
        var payloadKey = MakePayloadKey();
        byte[] fullNotFinal = WholePayload.EncryptChunk(payloadKey, 0, false, new byte[64 * 1024]);
        byte[] emptyFinal = WholePayload.EncryptChunk(payloadKey, 1, true, []);

        // Authentic, and forbidden.
        Assert.Contains("final STREAM chunk is empty", Refused(payloadKey, [.. fullNotFinal, .. emptyFinal]));
        Assert.Contains("authentication failed", Refused(payloadKey, fullNotFinal));
        Assert.Contains("too small", Refused(payloadKey, new byte[5]));
    }

    private static string Refused(byte[] payloadKey, byte[] ciphertext) =>
        Assert.Throws<AgeAuthenticationException>(() => Decrypt(new MemoryStream(ciphertext), new MemoryStream())).Message;

    private static readonly byte[] FileKeyBytes = Seeded(42, 16);
    private static readonly byte[] Nonce = Seeded(43, 16);

    private static byte[] Seeded(int seed, int length)
    {
        var bytes = new byte[length];
        new Random(seed).NextBytes(bytes);
        return bytes;
    }

    // The raw key, for building payloads; decryption derives its own from the file key.
    private static byte[] MakePayloadKey() =>
        CryptoHelper.HkdfDerive(FileKeyBytes, Nonce, "payload", 32);

    // Each payload stream owns the key it is handed and disposes it with itself, or, if a function
    // writes to it, when that returns. Only the native cipher shows it: the portable one has
    // nothing to release, so its Dispose does nothing.
    [Theory]
    [InlineData("EncryptStream")]
    [InlineData("EncryptWriterStream")]
    [InlineData("DecryptStream")]
    [InlineData("SeekableDecryptStream")]
    public void APayloadStream_DisposesItsKey(string kind)
    {
        using var fileKey = FileKey.From(FileKeyBytes);
        var payloadKey = PayloadKey.Derive(fileKey, Nonce);
        var payload = new MemoryStream();
        WholePayload.Encrypt(MakePayloadKey(), new MemoryStream("hello"u8.ToArray()), payload);
        payload.Position = 0;

        Stream stream = kind switch
        {
            "EncryptStream" => new EncryptStream([], Nonce, payloadKey, new MemoryStream()),
            "EncryptWriterStream" => new EncryptWriterStream([], Nonce, payloadKey, new MemoryStream(), armor: null),
            "DecryptStream" => new DecryptStream(payloadKey, payload, ownsStream: false),
            _ => SeekableDecryptStream.Open(payloadKey, payload),
        };

        if (stream is PushStream pushed)
            pushed.Receive(_ => { });
        else
            stream.Dispose();

        if (payloadKey.Cipher is BclAeadCipher)
            Assert.Throws<ObjectDisposedException>(() =>
                payloadKey.Cipher.Encrypt(new byte[12], [], [], new byte[StreamEncryption.TagSize]));
    }

    private static void Decrypt(Stream input, Stream output)
    {
        using var fileKey = FileKey.From(FileKeyBytes);
        using var plaintext = new DecryptStream(PayloadKey.Derive(fileKey, Nonce), input, ownsStream: false);
        plaintext.CopyTo(output);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(100)]
    [InlineData(64 * 1024)]
    [InlineData(64 * 1024 + 1)]
    public void Encrypt_Decrypt_RoundTrip(int size)
    {
        var payloadKey = MakePayloadKey();
        var plaintext = new byte[size];
        new Random(44).NextBytes(plaintext);

        using var encInput = new MemoryStream(plaintext);
        using var encOutput = new MemoryStream();
        WholePayload.Encrypt(payloadKey, encInput, encOutput);

        encOutput.Position = 0;
        using var decOutput = new MemoryStream();
        Decrypt(encOutput, decOutput);

        Assert.Equal(plaintext, decOutput.ToArray());
    }

    [Fact]
    public void Decrypt_Rejects_Empty_Payload()
    {
        var payloadKey = MakePayloadKey();
        using var input = new MemoryStream([]);
        using var output = new MemoryStream();
        Assert.Throws<AgeAuthenticationException>(() => Decrypt(input, output));
    }

    [Fact]
    public void Decrypt_Rejects_Truncated_Chunk()
    {
        var payloadKey = MakePayloadKey();
        // Less than 16 bytes (tag size)
        var data = new byte[10];
        using var input = new MemoryStream(data);
        using var output = new MemoryStream();
        Assert.Throws<AgeAuthenticationException>(() => Decrypt(input, output));
    }

    [Fact]
    public void Decrypt_Rejects_Corrupted_Ciphertext()
    {
        var payloadKey = MakePayloadKey();
        var plaintext = "test data"u8.ToArray();

        using var encInput = new MemoryStream(plaintext);
        using var encOutput = new MemoryStream();
        WholePayload.Encrypt(payloadKey, encInput, encOutput);

        var ciphertext = encOutput.ToArray();
        ciphertext[0] ^= 0xFF; // Flip a bit

        using var decInput = new MemoryStream(ciphertext);
        using var decOutput = new MemoryStream();
        Assert.Throws<AgeAuthenticationException>(() => Decrypt(decInput, decOutput));
    }

    [Fact]
    public void Decrypt_Rejects_Data_After_Final_Chunk()
    {
        var payloadKey = MakePayloadKey();
        // Use >64K plaintext so we get at least 2 chunks (non-final + final)
        var plaintext = new byte[64 * 1024 + 100];
        new Random(44).NextBytes(plaintext);

        using var encInput = new MemoryStream(plaintext);
        using var encOutput = new MemoryStream();
        WholePayload.Encrypt(payloadKey, encInput, encOutput);

        // Append extra data after the valid final chunk
        var ciphertext = encOutput.ToArray();
        var extended = new byte[ciphertext.Length + 64 * 1024 + 20];
        ciphertext.CopyTo(extended, 0);
        new Random(42).NextBytes(extended.AsSpan(ciphertext.Length));

        using var decInput = new MemoryStream(extended);
        using var decOutput = new MemoryStream();
        Assert.Throws<AgeAuthenticationException>(() => Decrypt(decInput, decOutput));
    }

    [Fact]
    public void Decrypt_Rejects_NonFinal_Chunk_Wrong_Size()
    {
        var payloadKey = MakePayloadKey();
        // Encrypt >64K so we get a non-final chunk
        var plaintext = new byte[64 * 1024 + 100];
        new Random(42).NextBytes(plaintext);

        using var encInput = new MemoryStream(plaintext);
        using var encOutput = new MemoryStream();
        WholePayload.Encrypt(payloadKey, encInput, encOutput);

        // Truncate in the middle of the first chunk — makes remaining > EncryptedChunkSize false
        // but chunkLen != EncryptedChunkSize. We need remaining > EncryptedChunkSize to be false
        // with chunkLen < EncryptedChunkSize and isFinal true, but that's valid.
        // Instead: just provide exactly EncryptedChunkSize + 1 bytes. The first chunk will be
        // EncryptedChunkSize (non-final), the second will be 1 byte (< TagSize).
        var badData = new byte[64 * 1024 + 16 + 1]; // EncryptedChunkSize + 1
        new Random(42).NextBytes(badData);

        using var decInput = new MemoryStream(badData);
        using var decOutput = new MemoryStream();
        Assert.Throws<AgeAuthenticationException>(() => Decrypt(decInput, decOutput));
    }
}

public class PassphraseStanzaTests
{
    [Theory]
    [InlineData("1", true, 1)]
    [InlineData("9", true, 9)]
    [InlineData("18", true, 18)]
    [InlineData("19", true, 19)]
    [InlineData("20", true, 20)]
    public void ValidateWorkFactor_Valid_Values(string input, bool expectedValid, int expectedValue)
    {
        var result = Passphrase.ValidateWorkFactor(input, out int workFactor);
        Assert.Equal(expectedValid, result);
        Assert.Equal(expectedValue, workFactor);
    }

    [Theory]
    [InlineData("0")]
    [InlineData("01")]
    [InlineData("")]
    [InlineData("-1")]
    [InlineData("abc")]
    [InlineData("18 ")]
    public void ValidateWorkFactor_Invalid_Values(string input)
    {
        Assert.False(Passphrase.ValidateWorkFactor(input, out _));
    }

    [Fact]
    // The cap is 22, matching Go's ScryptIdentity default, so that files the reference CLI
    // produces are readable. This asserted 21 was rejected, which is exactly the interop
    // failure (I3): genuine age-produced files at work factor 21 and 22 were refused.
    public void Unwrap_Rejects_WorkFactor_Over_22()
    {
        var recipient = new Passphrase("password");
        var salt = new byte[16];
        var saltB64 = Base64Unpadded.Encode(salt);
        var stanza = new Stanza("scrypt", [saltB64, "23"], new byte[32]);
        Assert.Throws<AgeFormatException>(() => recipient.UnwrapOrNull(stanza));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    [InlineData(23)]
    [InlineData(31)]
    [InlineData(64)]
    public void Constructor_Rejects_OutOfRange_WorkFactor(int workFactor)
    {
        // Out-of-range work factors must fail fast (the high end would otherwise
        // overflow `1 << workFactor` or produce a file this library can't read).
        Assert.Throws<ArgumentOutOfRangeException>(() => new Passphrase("password", workFactor));
    }

    [Theory]
    [InlineData(1)]
    [InlineData(18)]
    [InlineData(20)]
    [InlineData(22)]
    public void Constructor_Accepts_InRange_WorkFactor(int workFactor)
    {
        _ = new Passphrase("password", workFactor);
    }

    [Fact]
    public void Unwrap_Rejects_Wrong_Salt_Size()
    {
        var recipient = new Passphrase("password");
        var wrongSalt = new byte[10];
        var saltB64 = Base64Unpadded.Encode(wrongSalt);
        var stanza = new Stanza("scrypt", [saltB64, "10"], new byte[32]);
        Assert.Throws<AgeFormatException>(() => recipient.UnwrapOrNull(stanza));
    }

    [Fact]
    public void Unwrap_Rejects_Wrong_Body_Size()
    {
        var recipient = new Passphrase("password");
        var salt = new byte[16];
        var saltB64 = Base64Unpadded.Encode(salt);
        var stanza = new Stanza("scrypt", [saltB64, "10"], new byte[16]);
        Assert.Throws<AgeFormatException>(() => recipient.UnwrapOrNull(stanza));
    }

    [Fact]
    public void Unwrap_Rejects_Wrong_Arg_Count()
    {
        var recipient = new Passphrase("password");
        var stanza = new Stanza("scrypt", ["onlyone"], new byte[32]);
        Assert.Throws<AgeFormatException>(() => recipient.UnwrapOrNull(stanza));
    }

    [Fact]
    public void Unwrap_Rejects_Invalid_Salt_Encoding()
    {
        var recipient = new Passphrase("password");
        var stanza = new Stanza("scrypt", ["@@invalid@@", "10"], new byte[32]);
        Assert.Throws<AgeFormatException>(() => recipient.UnwrapOrNull(stanza));
    }

    [Fact]
    public void Unwrap_Rejects_Invalid_WorkFactor_String()
    {
        var recipient = new Passphrase("password");
        var salt = new byte[16];
        var saltB64 = Base64Unpadded.Encode(salt);
        var stanza = new Stanza("scrypt", [saltB64, "abc"], new byte[32]);
        Assert.Throws<AgeFormatException>(() => recipient.UnwrapOrNull(stanza));
    }

    [Fact]
    public void Unwrap_With_Wrong_Passphrase()
    {
        // Encrypt with one passphrase, try to decrypt with another
        var correct = new Passphrase("correct", workFactor: 10);
        var fileKey = new byte[16];
        new Random(42).NextBytes(fileKey);
        var stanza = correct.WrapSingle(fileKey);

        var wrong = new Passphrase("wrong", workFactor: 10);
        // Wrong passphrase causes AEAD failure — either throws AgeException or returns null
        try
        {
            var result = wrong.UnwrapOrNull(stanza);
            // If it didn't throw, result should be null (AEAD auth failure)
            Assert.Null(result);
        }
        catch (AgeException)
        {
            // Also acceptable — the code catches CryptographicException and rethrows as AgeException
        }
    }

    [Fact]
    public void Unwrap_Returns_Null_For_NonMatching_Type()
    {
        var recipient = new Passphrase("password");
        var stanza = new Stanza("X25519", ["arg"], new byte[32]);
        Assert.Null(recipient.UnwrapOrNull(stanza));
    }
}

public class X25519RecipientIdentityTests
{
    [Fact]
    public void Recipient_Parse_ToString_RoundTrip()
    {
        using var identity = X25519Identity.Generate();
        var recipientStr = identity.Recipient.ToString();
        var parsed = X25519Recipient.Parse(recipientStr);
        Assert.Equal(recipientStr, parsed.ToString());
    }

    [Fact]
    public void Identity_Parse_ToSecretString_RoundTrip()
    {
        using var identity = X25519Identity.Generate();
        var identityStr = identity.ToSecretString();
        using var parsed = X25519Identity.Parse(identityStr);
        Assert.Equal(identityStr, parsed.ToSecretString());
    }

    [Fact]
    public void Identity_ToString_IsRedacted()
    {
        using var identity = X25519Identity.Generate();
        Assert.StartsWith("X25519Identity(age1", identity.ToString());
        Assert.DoesNotContain(identity.ToSecretString(), identity.ToString());
    }

    [Fact]
    public void Recipient_Reject_NonLowercase()
    {
        using var identity = X25519Identity.Generate();
        var recipientStr = identity.Recipient.ToString().ToUpperInvariant();
        Assert.Throws<FormatException>(() => X25519Recipient.Parse(recipientStr));
    }

    [Fact]
    public void Identity_Reject_NonUppercase()
    {
        using var identity = X25519Identity.Generate();
        var identityStr = identity.ToSecretString().ToLowerInvariant();
        Assert.Throws<FormatException>(() => X25519Identity.Parse(identityStr));
    }

    [Fact]
    public void Recipient_Reject_Wrong_HRP()
    {
        var data = new byte[32];
        var encoded = Bech32.Encode("wrong", data);
        Assert.Throws<FormatException>(() => X25519Recipient.Parse(encoded));
    }

    [Fact]
    public void Identity_Reject_Wrong_HRP()
    {
        var data = new byte[32];
        var encoded = Bech32.Encode("WRONG-KEY-", data).ToUpperInvariant();
        Assert.Throws<FormatException>(() => X25519Identity.Parse(encoded));
    }

    [Fact]
    public void Unwrap_Returns_Null_For_NonMatching_StanzaType()
    {
        using var identity = X25519Identity.Generate();
        var stanza = new Stanza("scrypt", ["arg"], new byte[32]);
        Assert.Null(identity.UnwrapOrNull(stanza));
    }

    [Fact]
    public void Recipient_Reject_Wrong_Key_Length()
    {
        // 16 bytes instead of 32
        var encoded = Bech32.Encode("age", new byte[16]);
        Assert.Throws<FormatException>(() => X25519Recipient.Parse(encoded));
    }

    [Fact]
    public void Identity_Reject_Wrong_Key_Length()
    {
        var encoded = Bech32.Encode("AGE-SECRET-KEY-", new byte[16]).ToUpperInvariant();
        Assert.Throws<FormatException>(() => X25519Identity.Parse(encoded));
    }

    [Fact]
    public void Unwrap_Rejects_Wrong_Arg_Count()
    {
        using var identity = X25519Identity.Generate();
        var stanza = new Stanza("X25519", ["a", "b"], new byte[32]);
        Assert.Throws<AgeFormatException>(() => identity.UnwrapOrNull(stanza));
    }

    [Fact]
    public void Unwrap_Rejects_Invalid_EphKey_Encoding()
    {
        using var identity = X25519Identity.Generate();
        var stanza = new Stanza("X25519", ["@@invalid"], new byte[32]);
        Assert.Throws<AgeFormatException>(() => identity.UnwrapOrNull(stanza));
    }

    [Fact]
    public void Unwrap_Rejects_Wrong_EphKey_Length()
    {
        using var identity = X25519Identity.Generate();
        var shortKey = Base64Unpadded.Encode(new byte[16]);
        var stanza = new Stanza("X25519", [shortKey], new byte[32]);
        Assert.Throws<AgeFormatException>(() => identity.UnwrapOrNull(stanza));
    }

    [Fact]
    public void Unwrap_Rejects_Wrong_Body_Length()
    {
        using var identity = X25519Identity.Generate();
        var ephKey = Base64Unpadded.Encode(new byte[32]);
        var stanza = new Stanza("X25519", [ephKey], new byte[16]);
        Assert.Throws<AgeFormatException>(() => identity.UnwrapOrNull(stanza));
    }

    [Fact]
    public void Unwrap_Returns_Null_For_Wrong_Recipient()
    {
        // Encrypt to one identity, try to unwrap with another
        using var id1 = X25519Identity.Generate();
        using var id2 = X25519Identity.Generate();

        var fileKey = new byte[16];
        new Random(42).NextBytes(fileKey);
        var stanza = id1.Recipient.WrapSingle(fileKey);

        // id2 should fail AEAD and return null
        Assert.Null(id2.UnwrapOrNull(stanza));
    }
}

public class AgeEncryptTests
{
    [Fact]
    public void Encrypt_Rejects_No_Recipients()
    {
        using var input = new MemoryStream("test"u8.ToArray());
        using var output = new MemoryStream();
        Assert.Throws<ArgumentException>(() => new Recipients().Encrypt(input, output));
    }

    [Fact]
    public void Armored_Encrypt_Decrypt_RoundTrip()
    {
        using var identity = X25519Identity.Generate();
        var plaintext = "armored test"u8.ToArray();

        using var encInput = new MemoryStream(plaintext);
        using var encOutput = new MemoryStream();
        new Recipients(identity.Recipient).Encrypt(encInput, encOutput, new AgeEncryptOptions { Armor = true });

        // Verify it's actually armored
        encOutput.Position = 0;
        Assert.True(AsciiArmor.IsArmored(encOutput, AgeDecryptOptions.Default));

        // Decrypt
        encOutput.Position = 0;
        using var decOutput = new MemoryStream();
        new Identities(identity).Decrypt(encOutput, decOutput);
        Assert.Equal(plaintext, decOutput.ToArray());
    }

    [Fact]
    public void Decrypt_Rejects_No_Matching_Identity()
    {
        using var id1 = X25519Identity.Generate();
        using var id2 = X25519Identity.Generate();

        var plaintext = "test"u8.ToArray();
        using var encInput = new MemoryStream(plaintext);
        using var encOutput = new MemoryStream();
        new Recipients(id1.Recipient).Encrypt(encInput, encOutput);

        encOutput.Position = 0;
        using var decOutput = new MemoryStream();
        Assert.Throws<NoIdentityMatchException>(() => new Identities(id2).Decrypt(encOutput, decOutput));
    }

    [Fact]
    public void Decrypt_Rejects_Scrypt_With_Multiple_Stanzas()
    {
        // Build a header manually with scrypt + X25519 stanzas
        using var id = X25519Identity.Generate();
        var fileKey = new byte[16];
        new Random(42).NextBytes(fileKey);

        var scryptRecipient = new Passphrase("pass", workFactor: 10);
        var scryptStanza = scryptRecipient.WrapSingle(fileKey);
        var x25519Stanza = id.Recipient.WrapSingle(fileKey);

        var header = new Header();
        header.Stanzas.Add(scryptStanza);
        header.Stanzas.Add(x25519Stanza);

        using var ms = new MemoryStream();
        header.WriteTo(ms, fileKey);

        // Write payload nonce + encrypted payload
        var payloadNonce = new byte[16];
        ms.Write(payloadNonce);
        var payloadKey = CryptoHelper.HkdfDerive(fileKey, payloadNonce, "payload", 32);
        WholePayload.Encrypt(payloadKey, new MemoryStream([]), ms);

        ms.Position = 0;
        using var output = new MemoryStream();
        Assert.Throws<AgeFormatException>(() => new Identities(scryptRecipient).Decrypt(ms, output));
    }

    [Fact]
    public void Decrypt_Wraps_FormatException_From_Header()
    {
        // A FormatException during header parse should be wrapped in AgeFormatException
        // Produce a header with invalid base64 in a stanza body, which triggers FormatException
        // via Base64Unpadded.Decode inside Stanza.Parse
        var text = "age-encryption.org/v1\n-> test\n@@@@\n\n--- AAAA\n";
        using var stream = new MemoryStream(Encoding.ASCII.GetBytes(text));
        using var output = new MemoryStream();
        using var id = X25519Identity.Generate();
        var ex = Assert.Throws<AgeFormatException>(() => new Identities(id).Decrypt(stream, output));
        Assert.Contains("header parse error", ex.Message);
    }

    [Fact]
    public void Decrypt_Rethrows_AgeHeaderException_From_Parse()
    {
        // Wrong version triggers AgeFormatException directly from Header.Parse
        var text = "age-encryption.org/v2\n-> test\n\n--- AAAA\n";
        using var stream = new MemoryStream(Encoding.ASCII.GetBytes(text));
        using var output = new MemoryStream();
        using var id = X25519Identity.Generate();
        Assert.Throws<AgeFormatException>(() => new Identities(id).Decrypt(stream, output));
    }

    [Fact]
    public void Decrypt_Rethrows_AgeException_From_Unwrap()
    {
        // Build a valid header where X25519 stanza has wrong arg count,
        // causing Unwrap to throw AgeFormatException
        var fileKey = new byte[16];
        new Random(42).NextBytes(fileKey);

        // Stanza with type X25519 but 2 args (expects 1) → Unwrap throws
        var badStanza = new Stanza("X25519", ["arg1", "arg2"], new byte[32]);
        var header = new Header();
        header.Stanzas.Add(badStanza);

        using var ms = new MemoryStream();
        header.WriteTo(ms, fileKey);
        // Append a payload nonce + minimal encrypted payload
        ms.Write(new byte[16]); // nonce
        var payloadKey = CryptoHelper.HkdfDerive(fileKey, new byte[16], "payload", 32);
        WholePayload.Encrypt(payloadKey, new MemoryStream([]), ms);

        ms.Position = 0;
        using var output = new MemoryStream();
        using var id = X25519Identity.Generate();
        Assert.Throws<AgeFormatException>(() => new Identities(id).Decrypt(ms, output));
    }

    [Fact]
    public void Decrypt_Rejects_Truncated_Nonce()
    {
        // Valid header but stream ends before 16-byte payload nonce
        var fileKey = new byte[16];
        new Random(42).NextBytes(fileKey);

        using var id = X25519Identity.Generate();
        var stanza = id.Recipient.WrapSingle(fileKey);
        var header = new Header();
        header.Stanzas.Add(stanza);

        using var ms = new MemoryStream();
        header.WriteTo(ms, fileKey);
        // Write only 5 bytes of nonce (truncated)
        ms.Write(new byte[5]);

        ms.Position = 0;
        using var output = new MemoryStream();
        Assert.Throws<AgeAuthenticationException>(() => new Identities(id).Decrypt(ms, output));
    }
}

public class DecryptStreamTests
{
    [Fact]
    public void DecryptReader_Rejects_Truncated_Payload_NoFinalChunk()
    {
        using var identity = X25519Identity.Generate();
        // Encrypt >64KB so we get at least 2 chunks
        var plaintext = new byte[100_000];
        new Random(42).NextBytes(plaintext);

        using var encInput = new MemoryStream(plaintext);
        using var encOutput = new MemoryStream();
        new Recipients(identity.Recipient).Encrypt(encInput, encOutput);
        var ciphertextBytes = encOutput.ToArray();

        // Parse header to find payload offset
        encOutput.Position = 0;
        var header = AgeHeader.Read(encOutput);
        var payloadOffset = (int)header.PayloadOffset!.Value;

        // Payload: 16-byte nonce + encrypted chunks
        // Keep header + nonce + first encrypted chunk only (remove final chunk)
        var nonceEnd = payloadOffset + 16;
        var encryptedChunkSize = 64 * 1024 + 16;
        var truncateAt = nonceEnd + encryptedChunkSize;

        var truncated = ciphertextBytes[..truncateAt];

        // Read front to back, as on a pipe: a seekable reader refuses the file when opening it.
        using var truncatedStream = new NonSeekableStream(new MemoryStream(truncated));
        using var reader = new Identities(identity).DecryptReader(truncatedStream);
        Assert.Throws<AgeAuthenticationException>(() => new Identities(identity).DecryptReader(new MemoryStream(truncated)));

        var buf = new byte[plaintext.Length];
        // Truncating removes the final chunk, so DecryptStream will detect
        // either an authentication failure or a missing final chunk
        Assert.Throws<AgeAuthenticationException>(() =>
        {
            var totalRead = 0;
            while (totalRead < buf.Length)
            {
                var read = reader.Read(buf, totalRead, buf.Length - totalRead);
                if (read == 0) break;
                totalRead += read;
            }
        });
    }

    [Fact]
    public void DecryptReader_Rejects_Chunk_TooSmallForTag()
    {
        using var identity = X25519Identity.Generate();
        var plaintext = "small payload"u8.ToArray();

        using var encInput = new MemoryStream(plaintext);
        using var encOutput = new MemoryStream();
        new Recipients(identity.Recipient).Encrypt(encInput, encOutput);
        var ciphertextBytes = encOutput.ToArray();

        // Parse header to find payload offset
        encOutput.Position = 0;
        var header = AgeHeader.Read(encOutput);
        var payloadOffset = (int)header.PayloadOffset!.Value;

        // Keep header + nonce + only a few bytes of payload (< TagSize = 16)
        var truncateAt = payloadOffset + 16 + 5; // nonce + 5 bytes
        var truncated = ciphertextBytes[..truncateAt];

        // Read front to back, as on a pipe: a seekable reader refuses the file when opening it.
        using var truncatedStream = new NonSeekableStream(new MemoryStream(truncated));
        using var reader = new Identities(identity).DecryptReader(truncatedStream);
        Assert.Throws<AgeAuthenticationException>(() => new Identities(identity).DecryptReader(new MemoryStream(truncated)));

        var buf = new byte[100];
        Assert.Throws<AgeAuthenticationException>(() => reader.Read(buf, 0, buf.Length));
    }
}

public class KeyGenerationTests
{
    [Fact]
    public void Generate_Returns_Valid_Identity()
    {
        using var identity = X25519Identity.Generate();
        var str = identity.ToSecretString();
        Assert.StartsWith("AGE-SECRET-KEY-1", str);
    }
}
