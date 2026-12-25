using System.Buffers;
using System.IO.Pipelines;
using System.Security.Cryptography;
using AgeSharp;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;

namespace Age.MemoryCheck;

/// <summary>Something to do with AgeSharp, after which no secret is to be left but the known copies.</summary>
/// <param name="Name">What is done.</param>
/// <param name="Do">
/// Does it, and clears its own arrays. Returns what it made if that has secrets of its own: an age
/// file, or the text of a key.
/// </param>
/// <param name="Known">The copies that stay.</param>
/// <param name="Session">Where the case is a plugin: which of the inputs its client writes to it.</param>
internal sealed record Case(string Name, Func<Given, Masked?> Do, Copies[] Known, string? Session = null);

internal static class Cases
{
    /// <summary>Three chunks and a part of one.</summary>
    public const int PlaintextSize = 200_000;

    // For two chunks and a part of the next.
    private const int RoomOnFullDisk = 150_000;

    public static readonly Case[] All =
    [
        // Every kind of key.
        Decrypting("with an X25519 key", "file", X25519, ToArray, KnownCopies.X25519Identity),
        Decrypting("with a post-quantum key", "post-quantum file", given => MlKem768X25519Identity.Parse(given.Text("post-quantum key")), ToArray,
            KnownCopies.MlKem768X25519Identity),
        Decrypting("with a passphrase", "passphrase file", given => new Passphrase(given.Text("passphrase")), ToArray, KnownCopies.Scrypt),
        Decrypting("with an encrypted identity file", "file", given => new EncryptedIdentityFile(given.Bytes("identity file"), () => given.Characters("passphrase")), ToArray,
            KnownCopies.File, KnownCopies.Scrypt, KnownCopies.X25519Identity),
        Decrypting("with a plugin", "file", given => PluginIdentity.Parse(given.Text("plugin identity"), new Answers(given)), ToArray, KnownCopies.FromPlugin("file key")),
        DecryptingWithSshEd25519("ed25519_plain"),
        DecryptingWithSshEd25519("ed25519_plain_padding_full_block"),
        DecryptingWithSshEd25519("ed25519_aes256ctr"),
        DecryptingWithSshRsa("rsa_plain"),
        DecryptingWithSshRsa("rsa_plain_leading_zeros"),
        DecryptingWithSshRsa("rsa_aes256ctr"),
        DecryptingWithSshRsa("rsa_legacy_pem"),
        DecryptingWithSshRsa("rsa_pkcs1"),
        DecryptingWithSshRsa("rsa_pkcs8"),

        // Every way to decrypt.
        DecryptingWithX25519("from a stream", (identities, file) => identities.Decrypt(new MemoryStream(file), Stream.Null)),
        DecryptingWithX25519("asynchronously", (identities, file) => identities.DecryptAsync(new MemoryStream(file), Stream.Null).GetAwaiter().GetResult()),
        DecryptingWithX25519("with a function that writes", (identities, file) => identities.Decrypt(stream => stream.Write(file), Stream.Null)),
        DecryptingWithX25519("through a reader", (identities, file) => Read(identities.DecryptReader(new MemoryStream(file)), PlaintextSize + 1)),
        DecryptingWithX25519("through a reader, not to the end", (identities, file) => Read(identities.DecryptReader(new MemoryStream(file)), 70_000)),
        DecryptingWithX25519("through a reader of a pipe", (identities, file) => Read(identities.DecryptReader(Pipe(file)), PlaintextSize + 1)),
        DecryptingWithX25519("through a reader of a pipe, not to the end", (identities, file) => Read(identities.DecryptReader(Pipe(file)), 70_000)),
        DecryptingWithX25519("to a full disk", (identities, file) =>
        {
            var disk = new byte[RoomOnFullDisk];
            Refused<NotSupportedException>(() => identities.Decrypt(new MemoryStream(file), new MemoryStream(disk)));
            CryptographicOperations.ZeroMemory(disk);
        }),
        DecryptingWithX25519("a file with a damaged end", (identities, file) =>
        {
            file[^5] ^= 1;
            Refused<AgeAuthenticationException>(() => identities.Decrypt(file));
        }),
        DecryptingWithX25519("by its file key", (identities, file) =>
        {
            using var fileKey = identities.UnwrapFileKey(AgeHeader.Read(new MemoryStream(file)));
            using var copy = FileKey.From(fileKey.Bytes);
            using var identity = new FileKeyIdentity(copy);
            ToArray(new Identities(identity), file);
        }, KnownCopies.HeaderMac),
        new("decrypting with a set of identities that was parsed", given =>
        {
            using var identities = Identities.Parse($"# a comment\n{given.Text("X25519 key")}\n");
            ToArray(identities, given.Bytes("file"));
            return null;
        }, [.. KnownCopies.File, .. KnownCopies.X25519Identity]),

        // Every kind of recipient.
        Encrypting("to an X25519 key", X25519Recipient, ToStream, KnownCopies.X25519Stanza),
        Encrypting("to a post-quantum key", given => MlKem768X25519Recipient.Parse(given.Text("post-quantum recipient")), ToStream, KnownCopies.MlKem768X25519Stanza),
        Encrypting("to a passphrase", given => new Passphrase(given.Text("passphrase"), workFactor: 10), ToStream, KnownCopies.Scrypt),
        Encrypting("to a tag key", given => P256TagRecipient.Parse(given.Text("tag recipient")), ToStream, KnownCopies.P256TagStanza),
        Encrypting("to a post-quantum tag key", given => MlKem768P256TagRecipient.Parse(given.Text("post-quantum tag recipient")), ToStream, KnownCopies.MlKem768P256TagStanza),
        Encrypting("to an ssh-ed25519 key", given => SshEd25519Recipient.Parse(given.Text("ed25519_plain.pub")), ToStream, KnownCopies.SshEd25519Stanza),
        Encrypting("to an ssh-rsa key", given => SshRsaRecipient.Parse(given.Text("rsa_plain.pub")), ToStream),
        Encrypting("to a plugin", given => PluginRecipient.Parse(given.Text("plugin recipient"), new Answers(given)), ToStream),

        // Every way to encrypt.
        EncryptingToX25519("to an array", (recipients, plaintext, file) => file.Write(recipients.Encrypt(plaintext))),
        EncryptingToX25519("asynchronously", (recipients, plaintext, file) => recipients.EncryptAsync(new MemoryStream(plaintext), file).GetAwaiter().GetResult()),
        EncryptingToX25519("with a function that writes", (recipients, plaintext, file) => recipients.Encrypt(stream => stream.Write(plaintext), file)),
        EncryptingToX25519("through a reader", (recipients, plaintext, file) =>
        {
            using var reader = recipients.EncryptReader(new MemoryStream(plaintext));
            reader.CopyTo(file);
        }),
        EncryptingToX25519("to a full disk", (recipients, plaintext, file) =>
        {
            var disk = new byte[RoomOnFullDisk];
            Refused<NotSupportedException>(() => recipients.Encrypt(new MemoryStream(plaintext), new MemoryStream(disk)));
            file.Write(disk);
        }),

        // Keys on their own.
        new("generating an X25519 key", _ =>
        {
            using var key = X25519Identity.Generate();
            return Masked.OfText(key.ToSecretString());
        }, KnownCopies.NewX25519Key),
        new("generating a post-quantum key", _ =>
        {
            using var key = MlKem768X25519Identity.Generate();
            return Masked.OfText(key.ToSecretString());
        }, []),
        new("the recipient of a post-quantum key", given =>
        {
            using var key = MlKem768X25519Identity.Parse(given.Text("post-quantum key"));
            _ = key.Recipient;
            return null;
        }, KnownCopies.MlKemKey),
        Refusing("an X25519 key with a typing error", given => X25519Identity.Parse(WithTypingError(given.Text("X25519 key")))),
        Refusing("an X25519 key as another key", given => MlKem768X25519Identity.Parse(given.Text("X25519 key"))),
        Refusing("an X25519 key as a plugin's key", given => PluginIdentity.Parse(given.Text("X25519 key"))),
        Refusing("an X25519 key as a recipient", given => Recipients.ParseOne(given.Text("X25519 key"))),
        Refusing("an X25519 key as a plugin's recipient", given => PluginRecipient.Parse(given.Text("X25519 key"))),
        Refusing("an ssh-ed25519 key as an ssh-rsa key", given => SshRsaIdentity.Parse(given.Text("ed25519_plain")), KnownCopies.SshKeyFile("ed25519_plain")),
        Refusing("an ssh-rsa key as an ssh-ed25519 key", given => SshEd25519Identity.Parse(given.Text("rsa_plain")), KnownCopies.SshKeyFile("rsa_plain")),
        Refusing("an ECDSA key", given => SshIdentity.Parse(given.Text("ecdsa_pkcs8"))),

        // As a plugin, on the other side of the pipe.
        AsPlugin("opening a file", "identity-v1", KnownCopies.X25519Identity, KnownCopies.FromClient("PIN")),
        AsPlugin("wrapping a file key", "recipient-v1", KnownCopies.FromClient("file key")),

        // BouncyCastle, without AgeSharp.
        Alone("HKDF", "file key", (key, _) => Hkdf(new HkdfParameters(key, [], "header"u8.ToArray())), KnownCopies.HeaderMac),
        Alone("the second half of HKDF", "raw X25519 key", (key, _) => Hkdf(HkdfParameters.SkipExtractParameters(key, [])), KnownCopies.HkdfExpand("key", "HKDF's output")),
        Alone("scrypt", "passphrase", (passphrase, given) => SCrypt.Generate(passphrase, given.Bytes("scrypt salt"), 1 << 10, 8, 1, 32), KnownCopies.Scrypt),
        Alone("an X25519 agreement", "raw X25519 key", (key, _) => Agree(key), KnownCopies.X25519Agreement("key")),
        Alone("an ML-KEM key", "ML-KEM seed", (seed, _) => MLKemPrivateKeyParameters.FromSeed(MLKemParameters.ml_kem_768, seed).GetPublicKeyEncoded(), KnownCopies.MlKemKey),
    ];

    private static Case Decrypting(string how, string file, Func<Given, IIdentity> parse, Action<Identities, byte[]> decrypt, params Copies[][] known) =>
        new($"decrypting {how}", given =>
        {
            using var identity = parse(given);
            decrypt(new Identities(identity), given.Bytes(file));
            return null;
        }, [.. KnownCopies.File, .. known.SelectMany(copies => copies)]);

    private static Case DecryptingWithX25519(string how, Action<Identities, byte[]> decrypt, params Copies[] more) =>
        Decrypting(how, "file", X25519, decrypt, KnownCopies.X25519Identity, more);

    private static Case DecryptingWithSshEd25519(string key) =>
        Decrypting($"with {key}", "file", given => SshKey(given, key), ToArray, KnownCopies.SshKeyFile(key), KnownCopies.SshEd25519Identity);

    private static Case DecryptingWithSshRsa(string key) =>
        Decrypting($"with {key}", "file", given => SshKey(given, key), ToArray, KnownCopies.SshKeyFile(key));

    private static Case Encrypting(string how, Func<Given, IRecipient> parse, Action<Recipients, byte[], MemoryStream> encrypt, params Copies[][] known) =>
        new($"encrypting {how}", given =>
        {
            var recipient = parse(given);
            using var disposed = recipient as IDisposable;
            var plaintext = given.Bytes("plaintext");
            var file = new MemoryStream();

            encrypt(new Recipients(recipient), plaintext, file);
            CryptographicOperations.ZeroMemory(plaintext);
            return Masked.Of(file.ToArray());
        }, [.. KnownCopies.File, .. known.SelectMany(copies => copies)]);

    private static Case EncryptingToX25519(string how, Action<Recipients, byte[], MemoryStream> encrypt) =>
        Encrypting(how, X25519Recipient, encrypt, KnownCopies.X25519Stanza);

    private static Case Refusing(string what, Func<Given, object> parse, params Copies[] known) =>
        new($"refusing {what}", given =>
        {
            Refused<FormatException>(() => parse(given));
            return null;
        }, known);

    private static Case AsPlugin(string what, string stateMachine, params Copies[][] known) =>
        new($"as a plugin, {what}", _ =>
        {
            if (Plugin.Run(stateMachine) is not 0 and var code)
                throw new InvalidOperationException($"the session ended with {code}");
            return null;
        }, [.. known.SelectMany(copies => copies)], Session: stateMachine);

    private static Case Alone(string what, string secret, Func<byte[], Given, byte[]> use, Copies[] known) =>
        new($"{what} alone", given =>
        {
            var bytes = given.Bytes(secret);
            CryptographicOperations.ZeroMemory(use(bytes, given));
            CryptographicOperations.ZeroMemory(bytes);
            return null;
        }, known);

    private static X25519Identity X25519(Given given) => X25519Identity.Parse(given.Text("X25519 key"));

    private static X25519Recipient X25519Recipient(Given given) => AgeSharp.X25519Recipient.Parse(given.Text("X25519 recipient"));

    private static IIdentity SshKey(Given given, string name) => name switch
    {
        "rsa_legacy_pem" => SshIdentity.Parse(given.Text(name), given.Text("rsa_plain.pub"), () => given.Characters("SSH passphrase")),
        _ => SshIdentity.Parse(given.Text(name), () => given.Characters("SSH passphrase")),
    };

    private static void ToArray(Identities identities, byte[] file) => CryptographicOperations.ZeroMemory(identities.Decrypt(file));

    private static void ToStream(Recipients recipients, byte[] plaintext, MemoryStream file) => recipients.Encrypt(new MemoryStream(plaintext), file);

    // Reads as much of a plaintext as there is up to a number of bytes, and forgets it.
    private static void Read(Stream plaintext, int most)
    {
        using (plaintext)
        {
            var buffer = new byte[most];
            plaintext.ReadAtLeast(buffer, most, throwOnEndOfStream: false);
            CryptographicOperations.ZeroMemory(buffer);
        }
    }

    private static Stream Pipe(byte[] bytes) => PipeReader.Create(new ReadOnlySequence<byte>(bytes)).AsStream();

    private static void Refused<TException>(Action attempt) where TException : Exception
    {
        try
        {
            attempt();
        }
        catch (TException)
        {
            return;
        }

        throw new InvalidOperationException("this must fail, and did not");
    }

    private static string WithTypingError(string key) => key[..^1] + (key[^1] == 'Q' ? 'P' : 'Q');

    // With the key's own public key, as any will do.
    private static byte[] Agree(byte[] key)
    {
        var (publicKey, shared) = (new byte[32], new byte[32]);
        Org.BouncyCastle.Math.EC.Rfc7748.X25519.GeneratePublicKey(key, 0, publicKey, 0);
        Org.BouncyCastle.Math.EC.Rfc7748.X25519.CalculateAgreement(key, 0, publicKey, 0, shared, 0);
        return shared;
    }

    private static byte[] Hkdf(HkdfParameters parameters)
    {
        var output = new byte[32];
        var hkdf = new HkdfBytesGenerator(new Sha256Digest());
        hkdf.Init(parameters);
        hkdf.GenerateBytes(output, 0, output.Length);
        return output;
    }

    // What a user answers to a plugin.
    private sealed class Answers(Given given) : IPluginCallbacks
    {
        public char[] RequestSecret(string plugin, string prompt) => given.Characters("PIN");
        public string? RequestValue(string plugin, string prompt) => null;
        public bool Confirm(string plugin, string message, string yes, string? no) => false;
        public void DisplayMessage(string plugin, string message) { }
    }
}
