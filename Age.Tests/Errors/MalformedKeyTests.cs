using AgeSharp;
using AgeSharp.Crypto.Encodings;
using AgeSharp.Crypto.Kem;
using Xunit;

namespace Age.Tests.Errors;

/// <summary>
/// A key whose Bech32 is sound, but that is not a key of its type, is refused with an error that
/// says what is wrong with it. Bech32's own errors are tested with Bech32.
/// </summary>
public class MalformedKeyTests
{
    private const string SecretKey = "AGE-SECRET-KEY-";
    private const string PostQuantumSecretKey = "AGE-SECRET-KEY-PQ-";

    private static readonly Dictionary<string, (Func<string, object> Parse, string Text, string Error)> Keys = new()
    {
        ["an identity in lowercase"] = (X25519Identity.Parse, Upper(SecretKey, 32).ToLowerInvariant(), "age secret key must be uppercase"),
        ["an identity of 31 bytes"] = (X25519Identity.Parse, Upper(SecretKey, 31), "X25519 secret key must be 32 bytes, got 31"),
        ["a recipient in uppercase"] = (X25519Recipient.Parse, Upper("age", 32), "age recipient must be lowercase"),
        ["a recipient of 33 bytes"] = (X25519Recipient.Parse, Bech32.Encode("age", new byte[33]), "X25519 public key must be 32 bytes, got 33"),

        ["a post-quantum identity in lowercase"] = (MlKem768X25519Identity.Parse, Upper(PostQuantumSecretKey, 32).ToLowerInvariant(), "age secret key must be uppercase"),
        ["a post-quantum identity of 31 bytes"] = (MlKem768X25519Identity.Parse, Upper(PostQuantumSecretKey, 31), "ML-KEM-768-X25519 seed must be 32 bytes, got 31"),
        ["a post-quantum recipient in uppercase"] = (MlKem768X25519Recipient.Parse, Upper("age1pq", XWing.PublicKeySize), "age recipient must be lowercase"),
        ["a post-quantum recipient a byte short"] = (MlKem768X25519Recipient.Parse, Bech32.Encode("age1pq", new byte[XWing.PublicKeySize - 1]), "ML-KEM-768-X25519 public key must be 1216 bytes, got 1215"),
    };

    public static TheoryData<string> MalformedKeys => [.. Keys.Keys];

    [Theory]
    [MemberData(nameof(MalformedKeys))]
    public void ItIsRefused_AndTheErrorSaysWhatIsWrong(string what)
    {
        var (parse, text, error) = Keys[what];

        var ex = Assert.Throws<FormatException>(() => parse(text));

        Assert.Equal(error, ex.Message);
    }

    private static string Upper(string hrp, int length) => Bech32.Encode(hrp, new byte[length]).ToUpperInvariant();
}
