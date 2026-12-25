using System.Security.Cryptography;
using System.Text;
using AgeSharp;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Encodings;
using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Kems;
using Org.BouncyCastle.Crypto.Parameters;

namespace Age.MemoryCheck;

/// <summary>
/// Works out every secret behind an age file from the private keys: the file key, what is derived from
/// it, and each stanza's shared secrets and the key that wraps the file key. It goes by the spec and
/// uses none of AgeSharp's cryptography. That it is right shows in the stanzas: these keys open them.
/// </summary>
internal sealed class FileSecrets(PrivateKeys keys)
{
    private sealed record OpenedStanza(byte[] FileKey, params Secret[] Secrets);

    public byte[] FileKeyOf(byte[] file) => Open(AgeHeader.Read(new MemoryStream(file)).Stanzas[0]).FileKey;

    public IEnumerable<Secret> Of(byte[] file)
    {
        var header = AgeHeader.Read(new MemoryStream(file));
        var fileKey = FileKeyOf(file);
        var nonce = file.AsSpan((int)header.PayloadOffset!.Value, 16).ToArray();

        return
        [
            Secret.Of("file key", fileKey), .. Secret.OfText("file key's base64", Convert.ToBase64String(fileKey).TrimEnd('=')),
            Secret.Of("header MAC key", Hkdf(fileKey, [], "header")), Secret.Of("payload key", Hkdf(fileKey, nonce, "payload")),
            .. header.Stanzas.SelectMany(stanza => Open(stanza).Secrets.Select(secret => secret with { Name = $"{secret.Name} ({stanza.Type})" })),
        ];
    }

    private OpenedStanza Open(Stanza stanza) => stanza.Type switch
    {
        "X25519" => OpenX25519(stanza),
        "scrypt" => OpenScrypt(stanza),
        "ssh-ed25519" => OpenSshEd25519(stanza),
        "ssh-rsa" => OpenSshRsa(stanza),
        "mlkem768x25519" => OpenMlKem768X25519(stanza),
        "p256tagv2" => OpenP256Tag(stanza),
        "mlkem768p256tagv2" => OpenMlKem768P256Tag(stanza),
        _ => throw new ArgumentException($"unknown stanza {stanza.Type}"),
    };

    private OpenedStanza OpenX25519(Stanza stanza)
    {
        var share = Base64(stanza.Args[0]);
        var shared = X25519(keys.X25519, share);
        var wrapping = Hkdf(shared, [.. share, .. PublicKey(keys.X25519)], "age-encryption.org/v1/X25519");

        return new(Decrypt(stanza, wrapping, new byte[12]), Secret.Of("shared secret", shared), Secret.Of("wrapping key", wrapping));
    }

    private OpenedStanza OpenScrypt(Stanza stanza)
    {
        var wrapping = SCrypt.Generate(Encoding.ASCII.GetBytes(keys.Passphrase), ScryptSalt(stanza), 1 << int.Parse(stanza.Args[1]), 8, 1, 32);

        return new(Decrypt(stanza, wrapping, new byte[12]), Secret.Of("wrapping key", wrapping));
    }

    public static byte[] ScryptSalt(Stanza stanza) => [.. "age-encryption.org/v1/scrypt"u8, .. Base64(stanza.Args[0])];

    private OpenedStanza OpenSshEd25519(Stanza stanza)
    {
        var share = Base64(stanza.Args[1]);
        var untweaked = X25519(keys.SshX25519, share);
        var shared = X25519(Hkdf([], keys.SshEd25519PublicKey, "age-encryption.org/v1/ssh-ed25519"), untweaked);
        var wrapping = Hkdf(shared, [.. share, .. PublicKey(keys.SshX25519)], "age-encryption.org/v1/ssh-ed25519");

        return new(Decrypt(stanza, wrapping, new byte[12]),
            Secret.Of("shared secret before the tweak", untweaked), Secret.Of("shared secret", shared), Secret.Of("wrapping key", wrapping));
    }

    private OpenedStanza OpenSshRsa(Stanza stanza)
    {
        var oaep = new OaepEncoding(new RsaBlindedEngine(), new Sha256Digest(), new Sha256Digest(), "age-encryption.org/v1/ssh-rsa"u8.ToArray());
        oaep.Init(false, keys.SshRsa);

        return new(oaep.ProcessBlock(stanza.Body.ToArray(), 0, stanza.Body.Length));
    }

    private OpenedStanza OpenMlKem768X25519(Stanza stanza)
    {
        var sent = Base64(stanza.Args[0]);
        var postQuantum = Decapsulate(keys.MlKemSeed, sent[..1088]);
        var classical = X25519(keys.PostQuantumX25519, sent[1088..]);
        var shared = Combine(postQuantum, classical, sent[1088..], PublicKey(keys.PostQuantumX25519), @"\.//^\");

        return OpenHpke(stanza, 0x647a, shared, "age-encryption.org/mlkem768x25519",
            Secret.Of("ML-KEM's shared secret", postQuantum), Secret.Of("X25519's shared secret", classical));
    }

    private OpenedStanza OpenP256Tag(Stanza stanza)
    {
        var sent = Base64(stanza.Args[1]);
        var classical = P256(keys.Tag, sent);
        byte[] suite = [.. "KEM"u8, 0, 0x10];
        var extracted = LabeledExtract(suite, [], "eae_prk", classical);
        var shared = LabeledExpand(suite, extracted, "shared_secret", [.. sent, .. Point(keys.Tag)], 32);

        return OpenHpke(stanza, 0x10, shared, "age-encryption.org/p256tagv2",
            Secret.Of("P-256's shared secret", classical), Secret.Of("KEM's extracted key", extracted));
    }

    private OpenedStanza OpenMlKem768P256Tag(Stanza stanza)
    {
        var sent = Base64(stanza.Args[1]);
        var postQuantum = Decapsulate(keys.TagMlKemSeed, sent[..1088]);
        var classical = P256(keys.Tag, sent[1088..]);
        var shared = Combine(postQuantum, classical, sent[1088..], Point(keys.Tag), "MLKEM768-P256");

        return OpenHpke(stanza, 0x50, shared, "age-encryption.org/mlkem768p256tagv2",
            Secret.Of("ML-KEM's shared secret", postQuantum), Secret.Of("P-256's shared secret", classical));
    }

    // RFC 9180's key schedule in base mode, with HKDF-SHA256 and ChaCha20-Poly1305.
    private static OpenedStanza OpenHpke(Stanza stanza, ushort kem, byte[] shared, string info, params Secret[] ofKem)
    {
        byte[] suite = [.. "HPKE"u8, (byte)(kem >> 8), (byte)kem, 0, 1, 0, 3];
        byte[] context = [0, .. LabeledExtract(suite, [], "psk_id_hash", []), .. LabeledExtract(suite, [], "info_hash", Encoding.ASCII.GetBytes(info))];
        var extracted = LabeledExtract(suite, shared, "secret", []);
        var wrapping = LabeledExpand(suite, extracted, "key", context, 32);
        var nonce = LabeledExpand(suite, extracted, "base_nonce", context, 12);

        return new(Decrypt(stanza, wrapping, nonce),
            [.. ofKem, Secret.Of("KEM's shared secret", shared), Secret.Of("HPKE's extracted key", extracted), Secret.Of("wrapping key", wrapping), Secret.Of("wrapping nonce", nonce)]);
    }

    private static byte[] LabeledExtract(byte[] suite, byte[] salt, string label, byte[] input) =>
        HKDF.Extract(HashAlgorithmName.SHA256, [.. "HPKE-v1"u8, .. suite, .. Encoding.ASCII.GetBytes(label), .. input], salt);

    private static byte[] LabeledExpand(byte[] suite, byte[] key, string label, byte[] info, int length) =>
        HKDF.Expand(HashAlgorithmName.SHA256, key, length, [0, (byte)length, .. "HPKE-v1"u8, .. suite, .. Encoding.ASCII.GetBytes(label), .. info]);

    private static byte[] Hkdf(byte[] input, byte[] salt, string info) =>
        HKDF.DeriveKey(HashAlgorithmName.SHA256, input, 32, salt, Encoding.ASCII.GetBytes(info));

    private static byte[] X25519(byte[] privateKey, byte[] publicKey)
    {
        var shared = new byte[32];
        new X25519PrivateKeyParameters(privateKey).GenerateSecret(new X25519PublicKeyParameters(publicKey), shared);
        return shared;
    }

    private static byte[] PublicKey(byte[] x25519) => new X25519PrivateKeyParameters(x25519).GeneratePublicKey().GetEncoded();

    private static byte[] P256(ECDiffieHellman privateKey, byte[] point)
    {
        using var sender = ECDiffieHellman.Create(new ECParameters { Curve = ECCurve.NamedCurves.nistP256, Q = new ECPoint { X = point[1..33], Y = point[33..] } });
        return privateKey.DeriveRawSecretAgreement(sender.PublicKey);
    }

    public static byte[] Point(ECDiffieHellman key)
    {
        var point = key.ExportParameters(includePrivateParameters: false).Q;
        return [4, .. point.X!, .. point.Y!];
    }

    private static byte[] Decapsulate(byte[] seed, byte[] sent)
    {
        var shared = new byte[32];
        var kem = new MLKemDecapsulator(MLKemParameters.ml_kem_768);
        kem.Init(MLKemPrivateKeyParameters.FromSeed(MLKemParameters.ml_kem_768, seed));
        kem.Decapsulate(sent, 0, sent.Length, shared, 0, shared.Length);
        return shared;
    }

    private static byte[] Combine(byte[] postQuantum, byte[] classical, byte[] sent, byte[] publicKey, string label)
    {
        var shared = new byte[32];
        var hash = new Sha3Digest(256);
        hash.BlockUpdate([.. postQuantum, .. classical, .. sent, .. publicKey, .. Encoding.ASCII.GetBytes(label)]);
        hash.DoFinal(shared);
        return shared;
    }

    private static byte[] Decrypt(Stanza stanza, byte[] wrapping, byte[] nonce)
    {
        using var cipher = new ChaCha20Poly1305(wrapping);
        var fileKey = new byte[16];
        cipher.Decrypt(nonce, stanza.Body.Span[..^16], stanza.Body.Span[^16..], fileKey);
        return fileKey;
    }

    private static byte[] Base64(string unpadded) => Convert.FromBase64String(unpadded.PadRight((unpadded.Length + 3) / 4 * 4, '='));
}
