using System.Security.Cryptography;
using System.Text;
using AgeSharp;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Utilities;

namespace Age.MemoryCheck;

/// <summary>
/// The keys that the cases use, as the texts that they get and as the bytes behind those. The SSH keys
/// are the tests' own, and the others are new in each run.
/// </summary>
internal sealed class PrivateKeys
{
    public const string SshPassphrase = "hunter2";

    public PrivateKeys()
    {
        X25519Text = X25519Identity.Generate().ToSecretString();
        X25519 = FromBech32(X25519Text);

        PostQuantumText = MlKem768X25519Identity.Generate().ToSecretString();
        var expanded = new byte[96];
        var shake = new ShakeDigest(256);
        shake.BlockUpdate(FromBech32(PostQuantumText));
        shake.OutputFinal(expanded);
        (MlKemSeed, PostQuantumX25519) = (expanded[..64], expanded[64..]);

        SshEd25519Seed = ((Ed25519PrivateKeyParameters)ReadOpenSsh("ed25519_plain")).GetEncoded();
        SshEd25519PublicKey = Convert.FromBase64String(SshKeyFile("ed25519_plain.pub").Split(' ')[1]);
        SshX25519 = SHA512.HashData(SshEd25519Seed)[..32];
        SshRsa = (RsaPrivateCrtKeyParameters)ReadOpenSsh("rsa_plain");
    }

    public string X25519Text { get; }
    public byte[] X25519 { get; }

    public string PostQuantumText { get; }
    public byte[] MlKemSeed { get; }
    public byte[] PostQuantumX25519 { get; }

    public string Passphrase { get; } = RandomNumberGenerator.GetHexString(24, lowercase: true);

    public byte[] SshEd25519Seed { get; }
    public byte[] SshEd25519PublicKey { get; }
    public byte[] SshX25519 { get; }
    public RsaPrivateCrtKeyParameters SshRsa { get; }

    // These are for hardware tokens, and AgeSharp can only encrypt to them.
    public ECDiffieHellman Tag { get; } = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
    public byte[] TagMlKemSeed { get; } = RandomNumberGenerator.GetBytes(64);

    public IEnumerable<Secret> Secrets =>
    [
        .. OfText(X25519Text), .. OfText(PostQuantumText), Secret.Of("ML-KEM seed", MlKemSeed), Secret.Of("X25519 half of the key", WithoutLastByte(PostQuantumX25519)),
        .. Secret.OfText("passphrase", Passphrase),
        Secret.Of("seed", SshEd25519Seed), Secret.Of("X25519 form of the seed", WithoutLastByte(SshX25519)),
        Secret.Of("d", SshRsa.Exponent.ToByteArrayUnsigned()), Secret.Of("p", SshRsa.P.ToByteArrayUnsigned()),
        .. Secret.OfText("SSH passphrase", SshPassphrase),
    ];

    // X25519 changes two bits of a key's last byte, and a copy may be from before or after that.
    private static byte[] WithoutLastByte(byte[] key) => key[..31];

    /// <summary>The secrets of an AGE-SECRET-KEY-…, in each form that it has while it is read or written.</summary>
    public static IEnumerable<Secret> OfText(string key)
    {
        var text = key[..^6]; // without the checksum, in which a typing error may be
        return
        [
            Secret.Of("key", WithoutLastByte(FromBech32(key))), Secret.Of("key in groups of five bits", FiveBits(key)),
            .. Secret.OfText("key's text", text), .. Secret.OfText("key's text in lower case", text.ToLowerInvariant()),
        ];
    }

    public static string SshKeyFile(string name) => File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "SshKeys", name));

    private static AsymmetricKeyParameter ReadOpenSsh(string name)
    {
        var pem = SshKeyFile(name);
        return OpenSshPrivateKeyUtilities.ParsePrivateKeyBlob(Convert.FromBase64String(pem[PemEncoding.Find(pem).Base64Data]));
    }

    private static byte[] FiveBits(string key) =>
        [.. key[(key.LastIndexOf('1') + 1)..^6].Select(character => (byte)"QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L".IndexOf(character))];

    private static byte[] FromBech32(string key)
    {
        var bits = string.Concat(FiveBits(key).Select(five => five.ToString("b5")));
        return [.. bits.Chunk(8).Where(eight => eight.Length == 8).Select(eight => Convert.ToByte(new string(eight), 2))];
    }
}
