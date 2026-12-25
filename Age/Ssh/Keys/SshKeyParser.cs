using System.Buffers.Binary;
using System.Diagnostics.CodeAnalysis;
using System.Formats.Asn1;
using System.Security.Cryptography;
using AgeSharp.Crypto.Encodings;
using AgeSharp.Internal;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Utilities;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Utilities;

namespace AgeSharp.Ssh.Keys;

internal static class SshKeyParser
{
    // age spec: SSH stanza tags use the first 4 bytes of SHA-256(publicKeyWireBytes)
    private const int FingerprintLength = 4;
    /// <summary>
    /// Parses an SSH public key from authorized_keys text, as x/crypto's
    /// <c>ssh.ParseAuthorizedKey</c> reads it for go-age: blank lines and <c>#</c> comment lines
    /// are passed over, a line may start with an options field, and the first line that holds a
    /// key is read; lines after it are ignored. Returns (keyType, wireBytes, publicKeyParameter);
    /// wireBytes is the raw SSH wire format bytes (the base64-decoded key field).
    /// </summary>
    /// <exception cref="FormatException">
    /// No line holds a key: the error of the last line tried, unless the text holds a secret key,
    /// which the error then does not repeat (see <see cref="KeyText.RefusedSshPublicKey"/>).
    /// </exception>
    public static (string keyType, byte[] wireBytes, AsymmetricKeyParameter publicKey) ParsePublicKey(string authorizedKeys)
    {
        FormatException? lastError = null;

        foreach (var raw in authorizedKeys.Split('\n'))
        {
            var carriageReturn = raw.IndexOf('\r');
            var line = (carriageReturn < 0 ? raw : raw[..carriageReturn]).Trim();
            if (line.Length == 0 || line[0] == '#')
                continue;

            // The line as it is, then without a leading options field: the first that reads.
            foreach (var candidate in new[] { line, WithoutOptions(line) })
            {
                if (candidate is null || candidate.IndexOfAny(FieldSeparators) < 0)
                    continue;

                try
                {
                    return ParseKeyLine(candidate);
                }
                catch (KeyLineRefusedException ex)
                {
                    // The key go-age would read, refused: no later line is tried. Callers see a
                    // plain FormatException, as from any other line.
                    throw KeyText.RefusedSshPublicKey(authorizedKeys, new FormatException(ex.Message));
                }
                catch (FormatException ex) when (ReferenceEquals(candidate, line))
                {
                    // The line as written says best what is wrong with it.
                    lastError = ex;
                }
                catch (FormatException)
                {
                    // Read without options it is no key either; the error above stands.
                }
            }
        }

        throw KeyText.RefusedSshPublicKey(authorizedKeys,
            lastError ?? new FormatException("invalid authorized_keys line: expected a key type and a key"));
    }

    private static readonly char[] FieldSeparators = [' ', '\t'];

    // The line after its options field (as ssh.ParseAuthorizedKey finds it: up to the first
    // space or tab outside double quotes), or null when there is nothing after it.
    private static string? WithoutOptions(string line)
    {
        var inQuote = false;
        var i = 0;

        for (; i < line.Length; i++)
        {
            var c = line[i];
            if (!inQuote && c is ' ' or '\t')
                break;
            if (c == '"' && (i == 0 || line[i - 1] != '\\'))
                inQuote = !inQuote;
        }

        while (i < line.Length && line[i] is ' ' or '\t')
            i++;

        return i == line.Length ? null : line[i..];
    }

    /// <summary>
    /// The line holds a well-formed key of a type age does not read. go-age reads such a line as
    /// the key and then refuses it, so the search ends there rather than at a later line.
    /// </summary>
    private sealed class KeyLineRefusedException(string message) : FormatException(message);

    // One "type key [comment]" line: the key type, then the base64 key, then anything.
    private static (string keyType, byte[] wireBytes, AsymmetricKeyParameter publicKey) ParseKeyLine(string line)
    {
        var typeEnd = line.IndexOfAny(FieldSeparators);
        var keyType = line[..typeEnd];
        var rest = line[typeEnd..].TrimStart(FieldSeparators);
        var keyEnd = rest.IndexOfAny(FieldSeparators);
        var keyField = keyEnd < 0 ? rest : rest[..keyEnd];

        byte[] wireBytes;
        try
        {
            wireBytes = Convert.FromBase64String(keyField);
        }
        catch (FormatException ex)
        {
            throw new FormatException("invalid base64 in authorized_keys line", ex);
        }

        // A key of a type age does not read: go-age reads the line as the key, if x/crypto can,
        // and then refuses it, so the search ends. A malformed key passes to the next line.
        if (keyType != "ssh-ed25519" && keyType != "ssh-rsa")
        {
            var message = $"unsupported SSH key type: {UntrustedText.Quote(keyType)}";
            throw IsWellFormedKeyOfType(wireBytes, keyType) ? new KeyLineRefusedException(message) : new FormatException(message);
        }

        return ParseKeyData(keyType, wireBytes);
    }

    // Whether the key data is a DSA key x/crypto reads or an ECDSA key BouncyCastle reads, of the
    // type the line names. x/crypto reads some more (security keys), which then count as malformed.
    private static bool IsWellFormedKeyOfType(byte[] wireBytes, string keyType)
    {
        if (KeyTypeOfWireBytesOrNull(wireBytes) != keyType)
            return false;

        if (keyType == "ssh-dss")
            return IsDsaKey(wireBytes);

        try
        {
            OpenSshPublicKeyUtilities.ParsePublicKey(wireBytes);
            return true;
        }
        catch (Exception)
        {
            return false;
        }
    }

    // By x/crypto's rules (parseDSA), for the one size of DSA key SSH has. BouncyCastle reads any
    // size and raises y to the power of q: ten seconds for a line of 5 kB, and more for a longer one.
    // Go counts a number's bits without its sign, and does not ask that q is positive.
    private static bool IsDsaKey(ReadOnlySpan<byte> wireBytes) =>
        TryReadString(ref wireBytes, out _)
        && TryReadNumber(ref wireBytes, out var p) && p.BitLength == 1024
        && TryReadNumber(ref wireBytes, out var q) && q.Abs().BitLength == 160
        && TryReadNumber(ref wireBytes, out var g) && g.SignValue > 0 && g.CompareTo(p) < 0
        && TryReadNumber(ref wireBytes, out var y) && y.SignValue > 0 && y.CompareTo(p) < 0
        && wireBytes.IsEmpty;

    private static (string keyType, byte[] wireBytes, AsymmetricKeyParameter publicKey) ParseKeyData(string keyType, byte[] wireBytes)
    {
        // The line names its type twice, in the first field and inside the key data. Callers
        // dispatch on the first and cast what BouncyCastle makes of the second, so they must
        // agree. Compared first, so that BouncyCastle is given no type age does not read.
        if (KeyTypeOfWireBytesOrNull(wireBytes) is { } dataType && dataType != keyType)
            throw new FormatException($"authorized_keys line says {keyType}, but its key data is {(dataType is "ssh-ed25519" or "ssh-rsa" ? dataType : "another key type")}");

        AsymmetricKeyParameter publicKey;

        try
        {
            publicKey = FromBouncyCastle(() => OpenSshPublicKeyUtilities.ParsePublicKey(wireBytes), $"invalid {keyType} public key");
        }
        catch (FormatException) when (RsaNumbersInWire(wireBytes) is { } numbers)
        {
            // BouncyCastle refuses some exponents (an even one) before AgeSharp's checks see
            // them; they say why in Go's words, and anything else keeps BouncyCastle's error.
            CheckRsaPublicNumbers(numbers.N, numbers.E);
            throw;
        }

        if (publicKey is RsaKeyParameters rsa)
            CheckRsaPublicNumbers(rsa.Modulus, rsa.Exponent);

        return (keyType, wireBytes, publicKey);
    }

    private const string OpenSshLabel = "OPENSSH PRIVATE KEY";
    private const string Pkcs8Label = "PRIVATE KEY";
    private const string Pkcs1Label = "RSA PRIVATE KEY";

    /// <summary>
    /// Parses an SSH private key from PEM text.
    /// Returns (keyType, publicWireBytes, privateKeyParameter).
    /// Supports OpenSSH format (-----BEGIN OPENSSH PRIVATE KEY-----) and PKCS#8/PKCS#1.
    /// </summary>
    public static (string keyType, byte[] publicWireBytes, AsymmetricKeyParameter privateKey) ParsePrivateKey(string pemText)
    {
        using var pem = PemBlock.Read(pemText);

        try
        {
            return pem.Label switch
            {
                OpenSshLabel or Pkcs8Label or Pkcs1Label when pem.HasLegacyEncryption => throw LegacyPassphraseProtected(),
                OpenSshLabel when ProtectedOpenSshKey.IsProtected(pem.Content) => throw PassphraseProtected(),
                OpenSshLabel => ParseOpenSshBlob(pem.Content),
                Pkcs8Label => ReadPkcs8(pem.Content),
                Pkcs1Label => ReadPkcs1(pem.Content),
                "ENCRYPTED PRIVATE KEY" => throw EncryptedPkcs8(),
                var label when label.EndsWith("PRIVATE KEY", StringComparison.Ordinal) => throw UnsupportedKeyType(),
                _ => throw new FormatException("PEM does not contain a private key"),
            };
        }
        catch (AsnContentException ex)
        {
            throw new FormatException($"invalid PEM private key: not a {(pem.Label == Pkcs8Label ? "PKCS#8" : "PKCS#1")} key in DER", ex);
        }
    }

    // The algorithms of the PKCS#8 keys that go-age reads.
    private const string RsaEncryption = "1.2.840.113549.1.1.1";
    private const string Ed25519 = "1.3.101.112";

    // PKCS#8, as x509's ParsePKCS8PrivateKey reads it for go-age: a version, which may be any, the
    // algorithm with its parameters, and the key. What follows the key is not looked at.
    private static (string keyType, byte[] publicWireBytes, AsymmetricKeyParameter privateKey) ReadPkcs8(ReadOnlyMemory<byte> pkcs8)
    {
        var info = new AsnReader(pkcs8, AsnEncodingRules.DER).ReadSequence();
        ReadVersion(info);

        var identifier = info.ReadSequence();
        var algorithm = identifier.ReadObjectIdentifier();
        var parameters = identifier.HasData ? identifier.ReadEncodedValue() : default;
        var key = ReadOctets(info);

        switch (algorithm)
        {
            case RsaEncryption:
                return ReadPkcs1(key);

            case Ed25519 when !parameters.IsEmpty:
                throw new FormatException("invalid PEM private key: an Ed25519 key in PKCS#8 has no parameters");

            case Ed25519:
                var seed = ReadOctets(new AsnReader(key, AsnEncodingRules.DER));
                return seed.Length == Ed25519PrivateKeyParameters.KeySize
                    ? Describe(new Ed25519PrivateKeyParameters(seed.Span))
                    : throw new FormatException($"invalid PEM private key: an Ed25519 key of {seed.Length} bytes, not {Ed25519PrivateKeyParameters.KeySize}");

            default:
                throw UnsupportedKeyType();
        }
    }

    // PKCS#1: a version and eight numbers, with nothing after them. x509's ParsePKCS1PrivateKey, which
    // reads it for go-age, is laxer about these: it can do without the last three numbers, and also
    // reads keys of more than two primes, which are version 1.
    private static (string keyType, byte[] publicWireBytes, AsymmetricKeyParameter privateKey) ReadPkcs1(ReadOnlyMemory<byte> pkcs1)
    {
        var file = new AsnReader(pkcs1, AsnEncodingRules.DER);
        var key = file.ReadSequence();
        file.ThrowIfNotEmpty();

        if (ReadVersion(key) != 0)
            throw new FormatException("invalid PEM private key: not an RSA key of two primes");

        var (n, e, d, p, q) = (ReadNumber(key), ReadNumber(key), ReadNumber(key), ReadNumber(key), ReadNumber(key));
        var crt = (ReadNumber(key), ReadNumber(key), ReadNumber(key));
        key.ThrowIfNotEmpty();

        return FromRsaNumbers(n, e, d, p, q, openSshFormat: false, crt);
    }

    private static long ReadVersion(AsnReader reader) =>
        reader.TryReadInt64(out var version) ? version : throw new AsnContentException();

    // Two's complement in the file as in BigInteger, so a negative number stays negative and is refused.
    private static BigInteger ReadNumber(AsnReader reader)
    {
        var bytes = reader.ReadIntegerBytes().ToArray();
        var number = new BigInteger(bytes);
        CryptographicOperations.ZeroMemory(bytes);
        return number;
    }

    // Without a copy, as in DER an octet string is in one piece: AsnReader throws if it is not.
    private static ReadOnlyMemory<byte> ReadOctets(AsnReader reader)
    {
        _ = reader.TryReadPrimitiveOctetString(out var octets);
        return octets;
    }

    /// <summary>
    /// The passphrase-protected OpenSSH key in <paramref name="pemText"/>, or null when the text
    /// is anything else — which <see cref="ParsePrivateKey"/> then reads or refuses.
    /// </summary>
    /// <exception cref="FormatException">The text has no PEM block, or the key in it is in OpenSSH format and malformed.</exception>
    public static ProtectedOpenSshKey? ParseProtectedKey(string pemText)
    {
        using var pem = PemBlock.Read(pemText);

        // Only OpenSSH's own format stores its public key in the clear. The legacy PEM
        // encryption does not, and is read with the public key from the caller
        // (LegacyPemSshKey); ParsePrivateKey says so.
        return pem.Label == OpenSshLabel && !pem.HasLegacyEncryption && ProtectedOpenSshKey.IsProtected(pem.Content)
            ? ProtectedOpenSshKey.Parse(pem.Content)
            : null;
    }

    /// <summary>Parses an unprotected <c>openssh-key-v1</c> blob.</summary>
    /// <remarks>
    /// BouncyCastle reads it, or else SSH.NET, which also reads what OpenSSH and go-age accept
    /// but BouncyCastle refuses: padding longer than a block, a comment ending in a byte that
    /// looks like padding, numbers with a redundant leading zero, a DSA public key next to the
    /// private one (see <see cref="FromBouncyCastle{T}"/>). When SSH.NET cannot read the blob
    /// either, BouncyCastle's error is the one reported.
    /// <para>
    /// Both read some blobs that go-age refuses, so those are refused here first: a blob that is
    /// not <c>openssh-key-v1</c> at all (BouncyCastle reads PKCS#1 DER under this label), a key of
    /// another type, and an Ed25519 private key field of other than 64 bytes. The check values, the
    /// padding bytes and the key count are left to the two readers, which check them as OpenSSH
    /// does; what either reads gets the same checks after, whose failure is reported as such.
    /// </para>
    /// </remarks>
    public static (string keyType, byte[] publicWireBytes, AsymmetricKeyParameter privateKey) ParseOpenSshBlob(byte[] blob)
    {
        CheckWhatGoAgeRefuses(blob);

        AsymmetricKeyParameter privateKey;

        try
        {
            privateKey = FromBouncyCastle(() => OpenSshPrivateKeyUtilities.ParsePrivateKeyBlob(blob), "invalid OpenSSH private key");
        }
        catch (FormatException)
        {
            if (SshNetKeys.ReadUnprotectedOpenSsh(blob) is { } readBySshNet)
                return readBySshNet;

            throw;
        }

        return Describe(privateKey);
    }

    // The type named inside a key's wire bytes, or null when they do not start with one.
    private static string? KeyTypeOfWireBytesOrNull(byte[] wireBytes)
    {
        if (wireBytes.Length < 4 || BinaryPrimitives.ReadUInt32BigEndian(wireBytes) > (uint)wireBytes.Length - 4)
            return null;

        return System.Text.Encoding.ASCII.GetString(wireBytes, 4, (int)BinaryPrimitives.ReadUInt32BigEndian(wireBytes));
    }

    /// <summary>The key type named at the start of a public key in SSH wire format.</summary>
    public static string KeyTypeOfWireBytes(ReadOnlySpan<byte> wireBytes)
    {
        if (wireBytes.Length < 4 || BinaryPrimitives.ReadUInt32BigEndian(wireBytes) > (uint)wireBytes.Length - 4)
            throw new FormatException("invalid SSH public key: truncated");

        var name = wireBytes.Slice(4, (int)BinaryPrimitives.ReadUInt32BigEndian(wireBytes));
        return name.SequenceEqual("ssh-ed25519"u8) ? "ssh-ed25519"
            : name.SequenceEqual("ssh-rsa"u8) ? "ssh-rsa"
            : throw UnsupportedKeyType();
    }

    // Go's limits for RSA keys (x/crypto ssh/keys.go, parseRSA and the private-key parser): the
    // modulus OpenSSH generates at most, and a public exponent that is small, odd and at least 3.
    // With an exponent of 1, RSA-OAEP leaves the padded file key as it is, for anyone to unpad.
    private const int MaxRsaModulusBits = 16384;
    private const int MaxRsaPrimeBits = 8192;
    private const int MaxRsaExponentBits = 24;

    // Go reads PKCS#1 and PKCS#8 keys through its x509 package, not the ssh package, and so
    // without the 24-bit limit. crypto/rsa has a limit of its own there: an exponent of at
    // most 2^31 - 1 (checkPublicKey), so that it fits an int of 32 bits.
    private const int MaxPkcsRsaExponentBits = 31;

    // The 24-bit exponent limit is the ssh package's, for public keys and OpenSSH key files, and
    // the 31-bit one crypto/rsa's, for the rest. An exponent that is odd and at least 3 applies
    // everywhere.
    private static void CheckRsaPublicNumbers(BigInteger n, BigInteger e, bool openSshFormat = true)
    {
        if (n.BitLength > MaxRsaModulusBits)
            throw new FormatException("invalid ssh-rsa key: modulus too large");

        if (e.BitLength > (openSshFormat ? MaxRsaExponentBits : MaxPkcsRsaExponentBits))
            throw new FormatException("invalid ssh-rsa key: public exponent too large");

        if (e.CompareTo(BigInteger.Three) < 0 || !e.TestBit(0))
            throw new FormatException("invalid ssh-rsa key: incorrect public exponent");
    }

    /// <summary>
    /// An RSA key from its numbers, once they have passed the checks that go-age makes.
    /// </summary>
    /// <remarks>
    /// <c>openSshFormat</c> is whether they are from an OpenSSH key file rather than a PKCS#1 or
    /// PKCS#8 one, which decides how large the public exponent may be (see
    /// <see cref="CheckRsaPublicNumbers"/>). <c>crt</c> is the CRT values the file states (d mod
    /// p−1, d mod q−1, q⁻¹ mod p), for a PKCS#1 or PKCS#8 key: there they must be right. An
    /// OpenSSH key file states one of them, which is ignored.
    /// </remarks>
    /// <exception cref="FormatException">The numbers do not make an RSA key.</exception>
    public static (string keyType, byte[] publicWireBytes, AsymmetricKeyParameter privateKey) FromRsaNumbers(
        BigInteger n, BigInteger e, BigInteger d, BigInteger p, BigInteger q, bool openSshFormat,
        (BigInteger DP, BigInteger DQ, BigInteger QInv)? crt = null) =>
        DescribeRsa(FromBouncyCastle(() => Sound(n, e, d, p, q, openSshFormat, crt), "invalid ssh-rsa private key"));

    /// <summary>The key type and public key of an Ed25519 key, or of an RSA key from an OpenSSH key file.</summary>
    /// <param name="privateKey">The private key, as one of BouncyCastle's types.</param>
    public static (string keyType, byte[] publicWireBytes, AsymmetricKeyParameter privateKey) Describe(AsymmetricKeyParameter privateKey)
    {
        switch (privateKey)
        {
            case Ed25519PrivateKeyParameters ed25519Private:
                var publicKey = ed25519Private.GeneratePublicKey();
                return ("ssh-ed25519", FromBouncyCastle(() => OpenSshPublicKeyUtilities.EncodePublicKey(publicKey), "invalid SSH private key"), privateKey);
            case RsaPrivateCrtKeyParameters rsaPrivate:
                return FromRsaNumbers(rsaPrivate.Modulus, rsaPrivate.PublicExponent, rsaPrivate.Exponent, rsaPrivate.P, rsaPrivate.Q, openSshFormat: true);
            default:
                throw UnsupportedKeyType();
        }
    }

    // The key type and public key of an RSA key that Sound has checked.
    private static (string keyType, byte[] publicWireBytes, AsymmetricKeyParameter privateKey) DescribeRsa(RsaPrivateCrtKeyParameters sound)
    {
        var publicKey = PublicKeyOf(sound);
        return ("ssh-rsa", FromBouncyCastle(() => OpenSshPublicKeyUtilities.EncodePublicKey(publicKey), "invalid SSH private key"), sound);
    }

    /// <summary>The public key of an RSA private key.</summary>
    public static RsaKeyParameters PublicKeyOf(RsaPrivateCrtKeyParameters privateKey) =>
        FromBouncyCastle(() => new RsaKeyParameters(false, privateKey.Modulus, privateKey.PublicExponent), "invalid ssh-rsa private key");

    /// <summary>
    /// The same RSA key once its numbers are known to belong together, with the CRT values
    /// computed from them rather than taken from the file.
    /// </summary>
    /// <remarks>
    /// A key file states the modulus, the exponents, the primes and the CRT values one by one,
    /// and nothing in the format ties them together, so a damaged or tampered file parses.
    /// BouncyCastle would decrypt with what it was given and fail, if at all, with an error of
    /// its own. As Go does (rsa.PrivateKey.Validate and Precompute) the key must satisfy
    /// n = p·q and e·d ≡ 1 modulo p−1 and q−1.
    /// <para>
    /// The CRT values of an OpenSSH key file are ignored, as Go and OpenSSH ignore them. Those of
    /// a PKCS#1 or PKCS#8 key must be right, as Go has required since 1.24 (x509's
    /// ParsePKCS1PrivateKey, through crypto/rsa's checkPrivateKey): positive, below their
    /// modulus, e·dP ≡ 1 mod p−1, e·dQ ≡ 1 mod q−1 and qInv·q ≡ 1 mod p. Each has one value
    /// that passes, the one computed here, so they are not taken from the file either way.
    /// </para>
    /// </remarks>
    private static RsaPrivateCrtKeyParameters Sound(BigInteger n, BigInteger e, BigInteger d, BigInteger p, BigInteger q, bool openSshFormat,
        (BigInteger DP, BigInteger DQ, BigInteger QInv)? crt = null)
    {
        var one = BigInteger.One;

        CheckRsaPublicNumbers(n, e, openSshFormat);

        // Go bounds the primes too, so a hostile key cannot make the CRT values costly to compute.
        if (p.BitLength > MaxRsaPrimeBits || q.BitLength > MaxRsaPrimeBits)
            throw new FormatException("invalid ssh-rsa private key: prime too large");

        if (p.CompareTo(one) <= 0 || q.CompareTo(one) <= 0 || d.SignValue <= 0 || !p.Multiply(q).Equals(n))
            throw new FormatException("invalid ssh-rsa private key: its parts do not belong together");

        var pMinusOne = p.Subtract(one);
        var qMinusOne = q.Subtract(one);
        var ed = e.Multiply(d);

        if (!ed.Mod(pMinusOne).Equals(one) || !ed.Mod(qMinusOne).Equals(one))
            throw new FormatException("invalid ssh-rsa private key: its parts do not belong together");

        if (crt is var (dp, dq, qInv) && !(IsCrtExponent(dp, pMinusOne) && IsCrtExponent(dq, qMinusOne)
                                            && qInv.SignValue > 0 && qInv.CompareTo(p) < 0 && qInv.Multiply(q).Mod(p).Equals(one)))
            throw new FormatException("invalid ssh-rsa private key: its CRT values do not belong to it");

        return new RsaPrivateCrtKeyParameters(n, e, d, p, q, d.Mod(pMinusOne), d.Mod(qMinusOne), q.ModInverse(p));

        bool IsCrtExponent(BigInteger value, BigInteger modulus) =>
            value.SignValue > 0 && value.CompareTo(modulus) < 0 && e.Multiply(value).Mod(modulus).Equals(one);
    }

    private static ReadOnlySpan<byte> OpenSshMagic => "openssh-key-v1\0"u8;
    private const int Ed25519PrivateKeyFieldSize = 64;

    // What go-age refuses in an unprotected blob but BouncyCastle or SSH.NET read (see
    // ParseOpenSshBlob). Only as far as these checks need: a blob too short for them is the
    // readers' to refuse, in their words.
    private static void CheckWhatGoAgeRefuses(ReadOnlySpan<byte> blob)
    {
        if (!blob.StartsWith(OpenSshMagic))
            throw new FormatException("invalid OpenSSH private key: not in the openssh-key-v1 format");

        var rest = blob[OpenSshMagic.Length..];

        // cipher and KDF ("none"), KDF options (empty), the key count, the public key, and then
        // the private section: two check values and the key type.
        if (!(TryReadField(ref rest, out _) && TryReadField(ref rest, out _) && TryReadField(ref rest, out _)
              && rest.Length >= 4 && Skip(ref rest, 4) && TryReadField(ref rest, out _)
              && TryReadField(ref rest, out var section) && section.Length >= 8 && Skip(ref section, 8)
              && TryReadField(ref section, out var keyType)))
            return;

        if (keyType.SequenceEqual("ssh-rsa"u8))
            return;

        if (!keyType.SequenceEqual("ssh-ed25519"u8))
            throw UnsupportedKeyType();

        // The public key, and then the private key field: the 32-byte seed and the public key again.
        // x/crypto ssh: "ssh: private key unexpected length"; ssh-keygen -y: "invalid format".
        if (TryReadField(ref section, out _) && TryReadField(ref section, out var privateKeyField)
            && privateKeyField.Length != Ed25519PrivateKeyFieldSize)
            throw new FormatException($"invalid OpenSSH private key: an ssh-ed25519 private key of {privateKeyField.Length} bytes, not {Ed25519PrivateKeyFieldSize}");

        static bool Skip(ref ReadOnlySpan<byte> span, int count)
        {
            span = span[count..];
            return true;
        }
    }

    // An SSH string, which may be empty (the KDF options of an unprotected key are).
    private static bool TryReadField(ref ReadOnlySpan<byte> rest, out ReadOnlySpan<byte> value)
    {
        value = default;

        if (rest.Length < 4 || BinaryPrimitives.ReadUInt32BigEndian(rest) > (uint)rest.Length - 4)
            return false;

        var length = (int)BinaryPrimitives.ReadUInt32BigEndian(rest);
        value = rest.Slice(4, length);
        rest = rest[(4 + length)..];
        return true;
    }

    /// <summary>
    /// The error for a key of a type age does not read. It does not repeat the type: that is the
    /// file's own text, and in a damaged file it may run on into the key.
    /// </summary>
    public static FormatException UnsupportedKeyType() =>
        new("unsupported SSH key type: only ssh-ed25519 and ssh-rsa keys work with age");

    private static FormatException PassphraseProtected() =>
        new("the SSH key is passphrase-protected; " +
            "parse it with a passphrase source (SshIdentity.Parse(pemText, passphrase))");

    // As in go-age, which reads these given the .pub file next to the key.
    private static FormatException LegacyPassphraseProtected() =>
        new("the SSH key is passphrase-protected in the legacy PEM format, which does not store its public key; " +
            "parse it with its .pub file (SshIdentity.Parse(pemText, publicKey, passphrase)), " +
            "or convert it to the OpenSSH format with ssh-keygen -p");

    // go-age does not read these either.
    private static FormatException EncryptedPkcs8() =>
        new("passphrase-protected SSH keys in encrypted PKCS#8 are not supported; " +
            "convert the key to the OpenSSH format with ssh-keygen -p");

    // The public numbers of an ssh-rsa key in SSH wire format (its type, e, then n), or null
    // when it is not one or cannot be read that far.
    private static (BigInteger N, BigInteger E)? RsaNumbersInWire(byte[] wire)
    {
        ReadOnlySpan<byte> rest = wire;

        return TryReadString(ref rest, out var type) && type.SequenceEqual("ssh-rsa"u8)
               && TryReadNumber(ref rest, out var e) && TryReadNumber(ref rest, out var n)
            ? (n, e)
            : null;
    }

    private static bool TryReadNumber(ref ReadOnlySpan<byte> rest, [NotNullWhen(true)] out BigInteger? value)
    {
        value = TryReadString(ref rest, out var bytes) ? new BigInteger(bytes.ToArray()) : null;
        return value is not null;
    }

    private static bool TryReadString(ref ReadOnlySpan<byte> rest, out ReadOnlySpan<byte> value)
    {
        value = default;

        if (rest.Length < 4)
            return false;

        var length = BinaryPrimitives.ReadUInt32BigEndian(rest);

        if (length == 0 || length > rest.Length - 4)
            return false;

        value = rest.Slice(4, (int)length);
        rest = rest[(4 + (int)length)..];
        return true;
    }

    /// <summary>
    /// Runs a BouncyCastle parse over untrusted input and reports its failures as
    /// <see cref="FormatException"/>. BouncyCastle signals malformed keys with whatever its
    /// decoder hit — argument, range, state, arithmetic and I/O exceptions among them — and
    /// none of those may escape a parser documented to throw FormatException.
    /// </summary>
    /// <remarks>
    /// BouncyCastle tests an RSA modulus for being prime whenever it builds a key, which takes ten
    /// seconds at 16384 bits. go-age has no such test, and AgeSharp needs none: the modulus of a
    /// private key must be p·q, and a public key with a prime one harms only its owner. So the
    /// test is switched off while <paramref name="parse"/> runs, on this thread alone.
    /// <para>
    /// The numbers of a DSA public key take it as long to check, and an OpenSSH file may name one
    /// next to a private key of another type; go-age passes over it. So the size BouncyCastle allows
    /// a DSA key is set to 0 as well, and it refuses every one before that check.
    /// </para>
    /// </remarks>
    private static T FromBouncyCastle<T>(Func<T> parse, string what)
    {
        try
        {
            return Properties.WithThreadProperty(Properties.RsaMaxMRTests, "0",
                () => Properties.WithThreadProperty(Properties.DsaMaxSize, "0", parse));
        }
        catch (Exception ex) when (ex is ArgumentException or InvalidOperationException or IOException
                                       or IndexOutOfRangeException or InvalidCastException
                                       or ArithmeticException)
        {
            // BouncyCastle names what it could not read (a curve, a key type), which is the file's
            // own text.
            throw new FormatException($"{what}: {UntrustedText.Escape(ex.Message, 200)}", ex);
        }
    }

    /// <summary>
    /// Computes the SSH key fingerprint tag used in age stanzas.
    /// tag = base64_unpadded(SHA-256(wireBytes)[:4])
    /// </summary>
    public static string ComputeTag(byte[] wireBytes)
    {
        var hash = SHA256.HashData(wireBytes);
        return Base64Unpadded.Encode(hash.AsSpan(0, FingerprintLength));
    }
}