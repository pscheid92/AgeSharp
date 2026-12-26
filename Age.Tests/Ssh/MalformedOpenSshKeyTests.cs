using System.Numerics;
using AgeSharp;
using AgeSharp.Ssh.Keys;
using Xunit;

namespace Age.Tests.Ssh;

/// <summary>
/// Files in OpenSSH's format with a part that is wrong. ssh-keygen refuses almost all of them. go-age goes
/// by the rules of x/crypto's ssh package, which reads some, and AgeSharp goes by the same.
/// </summary>
/// <remarks>
/// go-age's library is asked about each of them too, when the oracle is on PATH, so what the lists say
/// about it is true.
/// </remarks>
public class MalformedOpenSshKeyTests
{
    private const string PartsOfDifferentKeys = "invalid ssh-rsa private key: its parts do not belong together";
    private const string WrongPadding = "invalid OpenSSH private key: its padding is not 1, 2, 3 and so on";

    // Where the numbers of an RSA key stand.
    private const int N = 0, E = 1, D = 2, Coefficient = 3, P = 4, Q = 5;

    private static readonly OpenSshKeyParts Ed25519 = OpenSshKeyParts.Read(PemBlock.Read(Fixture("ed25519_plain")).Content);
    private static readonly OpenSshKeyParts Rsa = OpenSshKeyParts.Read(PemBlock.Read(Fixture("rsa_plain")).Content);

    private static readonly byte[] BcryptOptions = [0, 0, 0, 4, 1, 2, 3, 4, 0, 0, 0, 16];

    private static readonly Dictionary<string, OpenSshKeyParts> Read = new()
    {
        // OpenSSH pads to a multiple of eight bytes, and asks for that.
        ["no padding"] = Ed25519 with { Padding = [] },
        ["padding of 5 bytes"] = Ed25519 with { Padding = OpenSshKeyParts.Counting(5) },
        ["padding of 255 bytes"] = Ed25519 with { Padding = OpenSshKeyParts.Counting(255) },
        ["rsa, no padding"] = Rsa with { Padding = [] },

        // Only the private key counts.
        ["no public key"] = Ed25519 with { PublicKey = [] },
        ["the public key of another key"] = Ed25519 with { PublicKey = Rsa.PublicKey },
        ["no public key next to the private one"] = Ed25519 with { Key = [[], Ed25519.Key[1]] },

        // The coefficient, q⁻¹ mod p, follows from the primes and is not looked at.
        ["a negative coefficient"] = With(Coefficient, value => -value),
        ["a coefficient of 0"] = With(Coefficient, _ => 0),

        // Go takes these numbers without their sign.
        ["a negative private exponent"] = With(D, value => -value),
        ["a negative first prime"] = With(P, value => -value),
        ["a negative second prime"] = With(Q, value => -value),
    };

    private static readonly Dictionary<string, (OpenSshKeyParts File, string WhyItCannotBeDecrypted)> Protected = new()
    {
        ["a KDF, but no cipher"] = (Ed25519 with { Kdf = "bcrypt", KdfOptions = BcryptOptions }, "unsupported SSH private key cipher: none"),
        ["rsa, a KDF, but no cipher"] = (Rsa with { Kdf = "bcrypt", KdfOptions = BcryptOptions }, "unsupported SSH private key cipher: none"),
        ["a KDF without a name, and no cipher"] = (Ed25519 with { Kdf = "" }, "unsupported SSH private key KDF: "),
        ["a cipher, but no KDF"] = (Ed25519 with { Cipher = "aes256-ctr" }, "unsupported SSH private key KDF: none"),
    };

    private static readonly Dictionary<string, (OpenSshKeyParts File, string Error)> Refused = new()
    {
        ["no KDF, but options for one"] = (Ed25519 with { KdfOptions = BcryptOptions }, "invalid OpenSSH private key: options for a KDF, but no KDF"),
        ["a KDF, and a public key that is none"] = (Ed25519 with { Kdf = "bcrypt", PublicKey = [1] }, "invalid SSH public key: truncated"),

        ["no key"] = (Ed25519 with { KeyCount = 0 }, "an OpenSSH private key file must hold exactly one key, got 0"),
        ["two keys"] = (Ed25519 with { KeyCount = 2 }, "an OpenSSH private key file must hold exactly one key, got 2"),
        ["check values that differ"] = (Ed25519 with { CheckValues = (7, 8) }, "invalid OpenSSH private key: its two check values differ"),
        ["an ssh-ed25519 private key of 32 bytes"] = (Ed25519 with { Key = [Ed25519.Key[0], Ed25519.Key[1][..32]] }, "invalid OpenSSH private key: an ssh-ed25519 private key of 32 bytes, not 64"),
        ["an ssh-ed25519 private key of 65 bytes"] = (Ed25519 with { Key = [Ed25519.Key[0], [.. Ed25519.Key[1], 0]] }, "invalid OpenSSH private key: an ssh-ed25519 private key of 65 bytes, not 64"),
        ["a key type with a byte after it"] = (Ed25519 with { KeyType = "ssh-ed25519\0" }, "unsupported SSH key type: only ssh-ed25519 and ssh-rsa keys work with age"),
        ["no comment"] = (Ed25519 with { Comment = null }, "invalid OpenSSH private key: truncated"),

        ["padding of 256 bytes"] = (Ed25519 with { Padding = OpenSshKeyParts.Counting(256) }, WrongPadding),
        ["padding that starts at 0"] = (Ed25519 with { Padding = [0, 1, 2] }, WrongPadding),
        ["padding whose last byte is wrong"] = (Ed25519 with { Padding = [1, 2, 4] }, WrongPadding),
        ["rsa, padding that starts at 0"] = (Rsa with { Padding = [0, 1, 2] }, WrongPadding),
        ["rsa, a number too many"] = (Rsa with { Key = [.. Rsa.Key, [1]] }, WrongPadding),

        ["a negative public exponent"] = (With(E, value => -value), "invalid ssh-rsa key: incorrect public exponent"),
        ["a private exponent above the modulus"] = (With(D, d => d + (Rsa.Numbers[P] - 1) * (Rsa.Numbers[Q] - 1)), PartsOfDifferentKeys),
        // With these primes, e·n ≡ 1 modulo p−1 and q−1, so nothing but the size of d is wrong.
        ["a private exponent equal to the modulus"] = (Rsa with { Numbers = [1151 * 1933, 47, 1151 * 1933, 811, 1151, 1933] }, PartsOfDifferentKeys),
        [ANegativeModulus] = (With(N, value => -value), PartsOfDifferentKeys),
    };

    // The one that go-age reads: for a key whose public key has a negative modulus too, and which AgeSharp
    // refuses as well. No file for the real key is addressed to it.
    private const string ANegativeModulus = "a negative modulus";

    public static TheoryData<string> FilesThatAreRead => [.. Read.Keys];
    public static TheoryData<string> FilesTakenForProtected => [.. Protected.Keys];
    public static TheoryData<string> FilesThatAreRefused => [.. Refused.Keys];

    [Theory]
    [MemberData(nameof(FilesThatAreRead))]
    public void IsRead(string what)
    {
        var file = Read[what];

        Assert.Equal(PublicKeyOf(file), SshIdentity.Parse(Pem(file)).Recipient.ToString());
    }

    // go-age asks for the passphrase and then says that the file has none. Here nobody is asked, and
    // the private key, which lies in the file as it is, is not used either.
    [Theory]
    [MemberData(nameof(FilesTakenForProtected))]
    public void IsTakenForProtected_AndNotDecrypted(string what)
    {
        var (file, why) = Protected[what];
        var withoutPassphrase = Assert.Throws<FormatException>(() => SshIdentity.Parse(Pem(file)));
        using var identity = Assert.IsType<EncryptedSshIdentity>(SshIdentity.Parse(Pem(file), NeverAsked));
        var ciphertext = new Recipients(identity.Recipient).Encrypt("x"u8.ToArray());

        var ex = Assert.Throws<AgeException>(() => new Identities(identity).Decrypt(ciphertext));

        Assert.StartsWith("the SSH key is passphrase-protected", withoutPassphrase.Message, StringComparison.Ordinal);
        Assert.Equal(PublicKeyOf(file), identity.Recipient.ToString());
        Assert.Equal($"failed to decrypt the SSH key: {why}", ex.Message);
    }

    [Theory]
    [MemberData(nameof(FilesThatAreRefused))]
    public void IsRefused(string what)
    {
        var (file, error) = Refused[what];

        var ex = Assert.Throws<FormatException>(() => SshIdentity.Parse(Pem(file), NeverAsked));

        Assert.Equal(error, ex.Message);
        Assert.Throws<FormatException>(() => SshIdentity.Parse(Pem(file)));
    }

    [SkippableFact]
    public void Interop_GoAgeJudgesThemTheSame()
    {
        Skip.IfNot(GoAgeOracle.Available, $"{GoAgeOracle.Name} not found on PATH (go install -C tools/go-age-oracle .)");

        (string What, OpenSshKeyParts File, string Judgement)[] files =
        [
            .. Read.Select(file => (file.Key, file.Value, $"reads {PublicKeyOf(file.Value)}")),
            .. Protected.Select(file => (file.Key, file.Value.File, $"takes for protected {PublicKeyOf(file.Value.File)}")),
            .. Refused.Where(file => file.Key != ANegativeModulus).Select(file => (file.Key, file.Value.File, "refuses")),
        ];

        var verdicts = GoAgeOracle.Ask([.. files.Select(file => new GoAgeOracle.Question("ssh-identity", Pem(file.File)))]);

        Assert.Equal(
            files.Select(file => $"{file.What}: {file.Judgement}"),
            files.Zip(verdicts, (file, verdict) => $"{file.What}: {(verdict.Fact("public-key") is not { } key ? "refuses" : verdict.Ok ? $"reads {key}" : $"takes for protected {key}")}"));
    }

    private static char[]? NeverAsked() => throw new InvalidOperationException("the passphrase was asked for");

    private static OpenSshKeyParts With(int number, Func<BigInteger, BigInteger> change)
    {
        var numbers = Rsa.Numbers;
        numbers[number] = change(numbers[number]);
        return Rsa with { Numbers = numbers };
    }

    private static string Pem(OpenSshKeyParts file) => SshKeys.OpenSshPem(file.ToContent());

    // Without its comment.
    private static string PublicKeyOf(OpenSshKeyParts file) =>
        string.Join(' ', Fixture(file.KeyType == "ssh-rsa" ? "rsa_plain.pub" : "ed25519_plain.pub").Split(' ')[..2]);

    private static string Fixture(string name) =>
        File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "TestData", "EncryptedSsh", name));
}
