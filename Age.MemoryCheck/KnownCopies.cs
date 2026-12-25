namespace Age.MemoryCheck;

/// <summary>
/// Copies that stay although AgeSharp clears all it can: BouncyCastle, SSH.NET or .NET made them for
/// themselves. The cases named "… alone" use BouncyCastle without AgeSharp, and it leaves the same.
/// </summary>
/// <remarks>
/// Counted with BouncyCastle 2.7.0, SSH.NET 2026.0.1 and .NET 10.0.0. An update of these may change
/// the numbers.
/// </remarks>
internal static class KnownCopies
{
    // What BouncyCastle leaves each time that AgeSharp uses one of its functions.
    public static Copies[] Hkdf(string input, int size, string output) => [new(input, $"byte[{size}]", 2), new(output, "byte[32]", 1)];
    public static Copies[] HkdfExpand(string input, string output) => [new(input, "byte[32]", 3), new(output, "byte[32]", 1)];
    public static readonly Copies[] Scrypt = [new("passphrase, in bytes", "byte[24]", 4), new("wrapping key (scrypt)", "byte[32]", 3)];
    public static Copies[] X25519Agreement(string key) => [new(key, "uint[8]", 1)];
    public static readonly Copies[] MlKemKey = [new("ML-KEM seed", "byte[64]", 1), new("ML-KEM seed", "byte[2400]", 1)];

    // UNDECIDED: BouncyCastle's random generator keeps the last 32 bytes it gave out, which are a new
    // X25519 key. AgeSharp could avoid this copy with .NET's random numbers.
    public static readonly Copies[] NewX25519Key = [new("key", "byte[32]", 1)];

    // What that comes to for a file: its header, its payload and the stanza that is used.
    public static readonly Copies[] HeaderMac = Hkdf("file key", 16, "header MAC key");
    public static readonly Copies[] File = [.. HeaderMac, .. Hkdf("file key", 16, "payload key")];
    public static readonly Copies[] X25519Stanza = Hkdf("shared secret (X25519)", 32, "wrapping key (X25519)");
    public static readonly Copies[] SshEd25519Stanza = Hkdf("shared secret (ssh-ed25519)", 32, "wrapping key (ssh-ed25519)");
    public static readonly Copies[] MlKem768X25519Stanza = Hpke("mlkem768x25519");
    public static readonly Copies[] MlKem768P256TagStanza = Hpke("mlkem768p256tagv2");
    public static readonly Copies[] P256TagStanza = [.. HkdfExpand("KEM's extracted key (p256tagv2)", "KEM's shared secret (p256tagv2)"), .. Hpke("p256tagv2")];

    // The same for who decrypts, whose key stays as well. The first shared secret of an ssh-ed25519
    // stanza is the public key of a second agreement.
    public static readonly Copies[] X25519Identity = [.. X25519Agreement("key"), .. X25519Stanza];
    public static readonly Copies[] MlKem768X25519Identity = [.. MlKemKey, .. X25519Agreement("X25519 half of the key"), .. MlKem768X25519Stanza];
    public static readonly Copies[] SshEd25519Identity =
        [.. X25519Agreement("X25519 form of the seed"), new("shared secret before the tweak (ssh-ed25519)", "byte[32]", 1), .. SshEd25519Stanza];

    // What stays of a key file, by the file's name. BouncyCastle reads the first two, and SSH.NET the
    // others: those that are protected, and those with padding that BouncyCastle does not take.
    public static Copies[] SshKeyFile(string name) => name switch
    {
        "ed25519_plain" => In("seed", 135, 32),
        "rsa_plain" => [.. In("d", 953), .. In("p", 953)],
        "ed25519_plain_padding_full_block" => [.. In("seed", 242, 144, 144, 64, 32, 32), .. ReadToEnd(383)],
        "rsa_plain_leading_zeros" => [.. In("d", 1286, 960, 959, 256), .. In("p", 1286, 960, 959, 128), .. ReadToEnd(1024)],
        "ed25519_aes256ctr" => [.. In("seed", 144, 64, 32), .. In("SSH passphrase, in bytes", 7)],
        "rsa_aes256ctr" => [.. In("d", 960, 256), .. In("p", 960, 128), .. In("SSH passphrase, in bytes", 7)],
        "rsa_legacy_pem" => [.. In("d", 1191, 256), .. In("p", 1191, 128), .. In("SSH passphrase, in bytes", 15, 7)],
        _ => [],
    };

    // What a plugin and its client say to each other goes through the two buffers of a StreamReader.
    public static Copies[] FromClient(string secret) => [new($"{secret}'s base64, in bytes", "byte[1024]", 1), new($"{secret}'s base64, in characters", "char[1024]", 1)];
    public static Copies[] FromPlugin(string secret) => [new($"{secret}'s base64, in bytes", "byte[4096]", 1), new($"{secret}'s base64, in characters", "char[4096]", 1)];

    // The two keys that HPKE derives, each with the second half of HKDF.
    private static Copies[] Hpke(string stanza) =>
        [.. HkdfExpand($"HPKE's extracted key ({stanza})", $"wrapping key ({stanza})"), .. HkdfExpand($"HPKE's extracted key ({stanza})", $"wrapping nonce ({stanza})")];

    // SSH.NET reads the text of a key file with a StreamReader into a StringBuilder.
    private static Copies[] ReadToEnd(int size) =>
        [new("key file's text, in bytes", "byte[1024]", 1), new("key file's text, in characters", "char[1025]", 1), new("key file's text, in characters", $"char[{size}]", 1)];

    private static Copies[] In(string secret, params int[] sizes) => [.. sizes.Select(size => new Copies(secret, $"byte[{size}]", 1))];
}
