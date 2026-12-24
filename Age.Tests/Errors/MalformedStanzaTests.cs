using AgeSharp;
using AgeSharp.Crypto.Encodings;
using AgeSharp.Crypto.Kem;
using Xunit;

namespace Age.Tests.Errors;

/// <summary>
/// A stanza that is not what its type requires is refused with an error that says what is wrong
/// with it, by the key it is meant for. It is not passed over like a stanza for someone else.
/// </summary>
public class MalformedStanzaTests
{
    private const string LowOrder = "X25519 shared secret is all-zero (low-order or identity point)";

    private static readonly Dictionary<string, (string Type, string[] Args, int Body, string Error)> Stanzas = new()
    {
        ["scrypt: one argument"] = ("scrypt", [Zeroes(16)], 32, "scrypt stanza must have 2 arguments, got 1"),
        ["scrypt: three arguments"] = ("scrypt", [Zeroes(16), "10", "10"], 32, "scrypt stanza must have 2 arguments, got 3"),
        ["scrypt: a salt that is not base64"] = ("scrypt", ["!!!!", "10"], 32, "invalid scrypt salt encoding: invalid base64 input"),
        ["scrypt: a salt of 15 bytes"] = ("scrypt", [Zeroes(15), "10"], 32, "scrypt salt must be 16 bytes, got 15"),
        ["scrypt: a work factor with a leading zero"] = ("scrypt", [Zeroes(16), "010"], 32, "invalid scrypt work factor: \"010\""),
        ["scrypt: a work factor no integer holds"] = ("scrypt", [Zeroes(16), "9999999999"], 32, "invalid scrypt work factor: \"9999999999\""),
        ["scrypt: a work factor over the maximum"] = ("scrypt", [Zeroes(16), "23"], 32, "scrypt work factor 23 exceeds maximum 22"),
        ["scrypt: a body of 31 bytes"] = ("scrypt", [Zeroes(16), "10"], 31, "scrypt stanza body must be 32 bytes, got 31"),

        ["X25519: no argument"] = ("X25519", [], 32, "X25519 stanza must have exactly 1 argument, got 0"),
        ["X25519: two arguments"] = ("X25519", [Zeroes(32), Zeroes(32)], 32, "X25519 stanza must have exactly 1 argument, got 2"),
        ["X25519: a share that is not base64"] = ("X25519", ["!!!!"], 32, "invalid X25519 ephemeral key encoding: invalid base64 input"),
        ["X25519: a share of 31 bytes"] = ("X25519", [Zeroes(31)], 32, "X25519 ephemeral key must be 32 bytes, got 31"),
        ["X25519: a body of 31 bytes"] = ("X25519", [Zeroes(32)], 31, "X25519 stanza body must be 32 bytes, got 31"),
        ["X25519: a share of low order"] = ("X25519", [Zeroes(32)], 32, LowOrder),

        ["mlkem768x25519: no argument"] = ("mlkem768x25519", [], 32, "mlkem768x25519 stanza must have exactly 1 argument, got 0"),
        ["mlkem768x25519: two arguments"] = ("mlkem768x25519", [Zeroes(XWing.EncSize), Zeroes(XWing.EncSize)], 32, "mlkem768x25519 stanza must have exactly 1 argument, got 2"),
        ["mlkem768x25519: a share that is not base64"] = ("mlkem768x25519", ["!!!!"], 32, "invalid mlkem768x25519 enc encoding: invalid base64 input"),
        ["mlkem768x25519: a share a byte short"] = ("mlkem768x25519", [Zeroes(XWing.EncSize - 1)], 32, "mlkem768x25519 enc must be 1120 bytes, got 1119"),
        ["mlkem768x25519: a body of 31 bytes"] = ("mlkem768x25519", [Zeroes(XWing.EncSize)], 31, "mlkem768x25519 stanza body must be 32 bytes, got 31"),
        ["mlkem768x25519: a share whose X25519 half is of low order"] = ("mlkem768x25519", [Zeroes(XWing.EncSize)], 32, LowOrder),
    };

    public static TheoryData<string> MalformedStanzas => [.. Stanzas.Keys];

    [Theory]
    [MemberData(nameof(MalformedStanzas))]
    public void TheKeyItIsFor_RefusesIt_AndSaysWhatIsWrong(string what)
    {
        var (type, args, body, error) = Stanzas[what];

        using var key = (IDisposable)(type switch
        {
            "scrypt" => new Passphrase("pw"),
            "X25519" => X25519Identity.Generate(),
            _ => MlKem768X25519Identity.Generate(),
        });

        var ex = Assert.Throws<AgeFormatException>(() => ((IIdentity)key).TryUnwrap([new Stanza(type, args, new byte[body])], new byte[16]));

        Assert.Equal(error, ex.Message);
    }

    private static string Zeroes(int count) => Base64Unpadded.Encode(new byte[count]);
}
