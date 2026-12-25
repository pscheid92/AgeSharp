using System.Security.Cryptography;
using System.Text;
using AgeSharp;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Security;

namespace Age.MemoryCheck;

/// <summary>The keys, files and texts that the cases get, by name: masked, and revealed only when a case uses one.</summary>
internal sealed record Given(Dictionary<string, Masked> All)
{
    /// <summary>In an array that the case clears, if it is secret.</summary>
    public byte[] Bytes(string name) => All[name].Reveal();

    /// <summary>In an array that AgeSharp clears.</summary>
    public char[] Characters(string name) => All[name].RevealCharacters();

    /// <summary>In a string, as AgeSharp takes keys. Nobody can clear it, and the search passes over it.</summary>
    public string Text(string name) => All[name].RevealText();
}

/// <summary>Makes what the cases get, and knows what is secret about it.</summary>
internal sealed class Inputs
{
    private const string Pin = "4711-0815-2342";

    // The tests' key files that the cases read. Nothing in the text of a protected one is secret.
    private static readonly string[] UnprotectedSshKeys = ["ed25519_plain", "ed25519_plain_padding_full_block", "rsa_plain", "rsa_plain_leading_zeros"];
    private static readonly string[] ProtectedSshKeys = ["ed25519_aes256ctr", "rsa_aes256ctr", "rsa_legacy_pem"];
    private static readonly string[] SshPublicKeys = ["ed25519_plain.pub", "rsa_plain.pub"];

    private readonly FileSecrets _files;

    public Inputs()
    {
        var keys = new PrivateKeys();
        _files = new FileSecrets(keys);

        var x25519 = X25519Identity.Parse(keys.X25519Text).Recipient;
        var postQuantum = MlKem768X25519Identity.Parse(keys.PostQuantumText).Recipient;
        var ssh = SshPublicKeys.Select(name => Recipients.ParseOne(PrivateKeys.SshKeyFile(name)));

        var plaintext = RandomNumberGenerator.GetBytes(Cases.PlaintextSize);
        var file = new Recipients([x25519, .. ssh]).Encrypt(plaintext);
        var postQuantumFile = new Recipients(postQuantum).Encrypt(plaintext);
        var passphraseFile = new Recipients(new Passphrase(keys.Passphrase, workFactor: 10)).Encrypt(plaintext);
        var identityFile = new Recipients(new Passphrase(keys.Passphrase, workFactor: 10)).Encrypt(Encoding.ASCII.GetBytes(keys.X25519Text));

        using var rsa = RSA.Create(DotNetUtilities.ToRSAParameters(keys.SshRsa));
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var unprotected = UnprotectedSshKeys.ToDictionary(name => name, PrivateKeys.SshKeyFile);
        unprotected["rsa_pkcs1"] = rsa.ExportRSAPrivateKeyPem();
        unprotected["rsa_pkcs8"] = rsa.ExportPkcs8PrivateKeyPem();
        unprotected["ecdsa_pkcs8"] = ecdsa.ExportPkcs8PrivateKeyPem();

        // The recipient of a tag key looks like that of a plugin with the name "tag" or "tagpq".
        var point = FileSecrets.Point(keys.Tag);
        byte[] compressed = [(byte)(2 + (point[64] & 1)), .. point[1..33]];
        var mlKem = MLKemPrivateKeyParameters.FromSeed(MLKemParameters.ml_kem_768, keys.TagMlKemSeed).GetPublicKeyEncoded();

        var plugin = new AgePlugin(Plugin.Name);
        var pluginIdentity = plugin.EncodeIdentity(Encoding.ASCII.GetBytes(keys.X25519Text));
        var pluginRecipient = plugin.EncodeRecipient(Encoding.ASCII.GetBytes(x25519.ToString()));
        var fileKey = _files.FileKeyOf(file);
        var x25519Stanza = AgeHeader.Read(new MemoryStream(file)).Stanzas[0];
        var scryptStanza = AgeHeader.Read(new MemoryStream(passphraseFile)).Stanzas[0];

        Given = new Given(new Dictionary<string, Masked>
        {
            ["X25519 key"] = Masked.OfText(keys.X25519Text),
            ["post-quantum key"] = Masked.OfText(keys.PostQuantumText),
            ["plugin identity"] = Masked.OfText(pluginIdentity),
            ["passphrase"] = Masked.OfText(keys.Passphrase),
            ["SSH passphrase"] = Masked.OfText(PrivateKeys.SshPassphrase),
            ["PIN"] = Masked.OfText(Pin),

            ["X25519 recipient"] = Masked.OfText(x25519.ToString()),
            ["post-quantum recipient"] = Masked.OfText(postQuantum.ToString()),
            ["tag recipient"] = Masked.OfText(new AgePlugin("tag").EncodeRecipient(compressed)),
            ["post-quantum tag recipient"] = Masked.OfText(new AgePlugin("tagpq").EncodeRecipient([.. mlKem, .. point])),
            ["plugin recipient"] = Masked.OfText(pluginRecipient),

            ["plaintext"] = Masked.Of(plaintext),
            ["file"] = Masked.Of(file),
            ["post-quantum file"] = Masked.Of(postQuantumFile),
            ["passphrase file"] = Masked.Of(passphraseFile),
            ["identity file"] = Masked.Of(identityFile),

            // What a client writes to the plugin, its answers to what the plugin will ask among it.
            ["identity-v1"] = Session(($"add-identity {pluginIdentity}", []), ($"recipient-stanza 0 X25519 {x25519Stanza.Args[0]}", x25519Stanza.Body.ToArray()), ("done", []),
                ("ok", Encoding.ASCII.GetBytes(Pin)), ("ok", [])),
            ["recipient-v1"] = Session(($"add-recipient {pluginRecipient}", []), ("wrap-file-key", fileKey), ("extension-labels", []), ("done", []), ("ok", []), ("ok", [])),

            // For BouncyCastle alone.
            ["raw X25519 key"] = Masked.Of(keys.X25519),
            ["ML-KEM seed"] = Masked.Of(keys.MlKemSeed),
            ["file key"] = Masked.Of(fileKey),
            ["scrypt salt"] = Masked.Of(FileSecrets.ScryptSalt(scryptStanza)),
        });

        foreach (var (name, text) in unprotected)
            Given.All[name] = Masked.OfText(text);
        foreach (var name in ProtectedSshKeys.Concat(SshPublicKeys))
            Given.All[name] = Masked.OfText(PrivateKeys.SshKeyFile(name));

        Secrets =
        [
            .. keys.Secrets,
            .. Secret.OfText("PIN", Pin), .. Secret.OfText("PIN's base64", Base64(Encoding.ASCII.GetBytes(Pin))),
            Secret.Of("d of the ECDSA key", ecdsa.ExportParameters(true).D),
            Secret.Of("HKDF's output", HKDF.Expand(HashAlgorithmName.SHA256, keys.X25519, 32, [])),

            // A piece of each key file's text, and of three of the plaintext's chunks.
            .. unprotected.Values.Select(text => PieceOf(text, [keys.SshEd25519Seed, keys.SshRsa.P.ToByteArrayUnsigned(), ecdsa.ExportParameters(true).D!]))
                .Distinct().SelectMany(piece => Secret.OfText("key file's text", piece)),
            .. new[] { 1_000, 100_000, 199_900 }.Select(at => Secret.Of("plaintext", plaintext.AsSpan(at, 48))),

            .. _files.Of(file), .. _files.Of(postQuantumFile), .. _files.Of(passphraseFile), .. _files.Of(identityFile),
        ];
    }

    public Given Given { get; }

    public IReadOnlyList<Secret> Secrets { get; }

    /// <summary>The secrets of what a case made: a file, or the text of a key.</summary>
    public IEnumerable<Secret> SecretsOf(Masked made)
    {
        var bytes = made.Reveal();
        return bytes.AsSpan().StartsWith("AGE-SECRET-KEY-"u8) ? PrivateKeys.OfText(Encoding.ASCII.GetString(bytes)) : _files.Of(bytes);
    }

    // Twelve characters that stand for a part of a secret number, and that no end of a line cuts: files
    // have lines of 64 or 70 columns, and AgeSharp gives SSH.NET lines of 76.
    private static string PieceOf(string keyFile, byte[][] numbers)
    {
        var base64 = string.Concat(keyFile.Split('\n').Where(line => !line.StartsWith('-')));
        var start = numbers.Max(number => Convert.FromBase64String(base64).AsSpan().IndexOf(number)) * 4 / 3 + 1;
        var at = Enumerable.Range(start, 30).First(at => new[] { 64, 70, 76 }.All(columns => at % columns <= columns - 12));
        return base64.Substring(at, 12);
    }

    // A stanza's body is in lines of 64 columns, the last one shorter: here none has more than that one.
    private static Masked Session(params (string Stanza, byte[] Body)[] stanzas) =>
        Masked.OfText(string.Concat(stanzas.Select(stanza => $"-> {stanza.Stanza}\n{Base64(stanza.Body)}\n")));

    private static string Base64(byte[] bytes) => Convert.ToBase64String(bytes).TrimEnd('=');
}
