namespace AgeSharp.Internal;

internal static class AgeProtocol
{
    public const string X25519StanzaType = "X25519";
    public const string X25519HkdfLabel = "age-encryption.org/v1/X25519";

    public const string SshEd25519StanzaType = "ssh-ed25519";
    public const string SshEd25519HkdfLabel = "age-encryption.org/v1/ssh-ed25519";

    public const string SshRsaStanzaType = "ssh-rsa";
    public const string SshRsaOaepLabel = "age-encryption.org/v1/ssh-rsa";

    public const string MlKemStanzaType = "mlkem768x25519";
    public static readonly byte[] MlKemHpkeInfo = "age-encryption.org/mlkem768x25519"u8.ToArray();

    // The tagged recipients write the v2 stanzas only. The legacy p256tag and mlkem768p256tag
    // stanzas, whose tag hashed four bytes of the recipient, are not to be produced: so says the
    // spec text of C2SP/C2SP#402, still an open pull request when this was written, and so does
    // go-age v1.4.0. Reading either is the hardware plugin's job, not this library's.
    public const string P256TagStanzaType = "p256tagv2";
    public static readonly byte[] P256TagHpkeInfo = "age-encryption.org/p256tagv2"u8.ToArray();

    public const string MlKem768P256TagStanzaType = "mlkem768p256tagv2";
    public static readonly byte[] MlKem768P256TagHpkeInfo = "age-encryption.org/mlkem768p256tagv2"u8.ToArray();
}
