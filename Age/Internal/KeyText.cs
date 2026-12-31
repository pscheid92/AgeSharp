using System.Text.RegularExpressions;
using AgeSharp.Crypto.Encodings;
using AgeSharp.Ssh.Keys;

namespace AgeSharp.Internal;

/// <summary>
/// Recognises a key given in the wrong place (an identity for a recipient, one type for
/// another, a whole file for one key) so that the error says which, and where it belongs.
/// Only the words change: what is refused is refused as before.
/// </summary>
internal static partial class KeyText
{
    private const string IdentityGivenAsARecipient =
        "this is an identity (a secret key), not a recipient; its recipient is what to encrypt to";

    /// <summary>
    /// Whether the text holds an age identity or a PEM private key, anywhere in it, in either
    /// case. Such text is never repeated in an error: it would put the key in a log.
    /// </summary>
    public static bool HoldsASecretKey(string s) =>
        HoldsAnIdentity(s) || s.Contains("-----BEGIN", StringComparison.OrdinalIgnoreCase);

    /// <summary>Whether the text holds an age identity, anywhere in it, in either case.</summary>
    public static bool HoldsAnIdentity(string s) =>
        s.Contains("AGE-SECRET-KEY-", StringComparison.OrdinalIgnoreCase)
        || s.Contains("AGE-PLUGIN-", StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// A line of a file, for an error that names it: quoted, unless it holds an identity, which
    /// the error would put in a log.
    /// </summary>
    /// <remarks>
    /// Not for what a plugin sends in place of a stanza. Its program is called <c>age-plugin-…</c>,
    /// so its usage text would count as an identity, and that text says what went wrong.
    /// </remarks>
    public static string QuoteLine(string line) =>
        HoldsAnIdentity(line)
            ? "a line that holds what looks like an identity (a secret key), so it is not shown"
            : UntrustedText.Quote(line);

    /// <summary>
    /// Whether the text is a file rather than one key: a comment line, or more than one line
    /// with something on it. One key with its line ending is still one key.
    /// </summary>
    public static bool IsAFile(string s)
    {
        var lines = s.Split('\n').Select(line => line.Trim()).Where(line => line.Length > 0).ToList();
        return lines.Count > 1 || lines.Any(line => line.StartsWith('#'));
    }

    /// <summary>What a recipient parser says when the text is not a recipient it reads, and why.</summary>
    public static string NotARecipient(string s) =>
        HoldsASecretKey(s) ? IdentityGivenAsARecipient
        : IsAFile(s) ? "this is a recipients file (comments or several lines), not one recipient; read it with Recipients.Parse"
        : "";

    /// <summary>
    /// What <see cref="Recipients"/> says of text it does not recognise. The text is never
    /// repeated: it can be a line from the middle of a private key, which nothing tells from other text.
    /// </summary>
    public static string NotARecipientLine(string line) =>
        HoldsASecretKey(line) ? IdentityGivenAsARecipient
        : SshPublicKeyFurtherOn().IsMatch(line)
            ? "this is an SSH public key with something in front of it, such as authorized_keys options; give it from \"ssh-\" on"
            : "a recipient starts with age1, ssh-ed25519 or ssh-rsa";

    // The base64 of every SSH public key starts with AAAA: the length of its type's name.
    [GeneratedRegex(@"\sssh-(ed25519|rsa)\s+AAAA", RegexOptions.CultureInvariant)]
    private static partial Regex SshPublicKeyFurtherOn();

    /// <summary>
    /// A recipient's text, short enough for an error. The start says what kind of key it is; the end
    /// tells keys of one kind apart, which the start alone does not for SSH keys
    /// ("ssh-ed25519 AAAAC3Nz" is every Ed25519 key's).
    /// </summary>
    public static string Shortened(string recipient) =>
        recipient.Length > 28 ? $"{recipient[..16]}…{recipient[^8..]}" : recipient;

    /// <summary>
    /// The recipient, for an error: its text, shortened, if its type is AgeSharp's. Another type is
    /// named only, as its text may be anything, a secret included.
    /// </summary>
    public static string Describe(IRecipient recipient)
    {
        if (recipient.GetType().Assembly != typeof(KeyText).Assembly)
            return recipient.GetType().Name;

        var text = $"{recipient}";

        // A plugin identity's recipient has no key to show, only the plugin's name: not shortened.
        return text.StartsWith(nameof(PluginRecipient), StringComparison.Ordinal) ? text : Shortened(text);
    }

    /// <summary>Refuses, in words that say so, a recipient parser's text that is an identity or a file.</summary>
    /// <exception cref="FormatException">The text is an identity, a private key, or a file.</exception>
    public static void RefuseWhatIsNotARecipient(string s)
    {
        var why = NotARecipient(s);
        if (why.Length > 0)
            throw new FormatException(why);
    }

    /// <summary>
    /// The error for authorized_keys text that holds no key it reads, in words that never repeat
    /// a secret key: an identity or a private key where the key should be is named as one, and
    /// any other text that holds a secret key is refused without quoting it.
    /// </summary>
    /// <remarks>
    /// Only the error changes: what is read is decided by the parser, as go-age decides it, and
    /// a key is read whatever its comment or the lines after it say. Where the text holds a
    /// secret key, <paramref name="error"/> is left out altogether: a log shows inner exceptions too.
    /// </remarks>
    public static FormatException RefusedSshPublicKey(string authorizedKeys, FormatException error) =>
        !HoldsASecretKey(authorizedKeys) ? error
        : HoldsASecretKey(KeyFields(authorizedKeys)) ? new FormatException(IdentityGivenAsARecipient)
        : new FormatException("invalid authorized_keys text; it is not quoted, as it holds what looks like a secret key");

    // The key type and the key: the first two fields of the first line that is neither blank nor
    // a comment, the line go-age reads the key from.
    private static string KeyFields(string s)
    {
        var line = s.Split('\n').Select(l => l.Trim()).FirstOrDefault(l => l.Length > 0 && !l.StartsWith('#')) ?? "";
        return string.Join(' ', line.Split((char[]?)null, 3, StringSplitOptions.RemoveEmptyEntries).Take(2));
    }

    /// <summary>What an identity parser says when the text is not an identity it reads, and why.</summary>
    public static string NotAnIdentity(string s) =>
        APublicKey(s) is var why && why.Length > 0 ? why
        : IsAFile(s) ? "this is an identity file (comments or several lines), not one identity; read it with Identities.Parse"
        : "";

    /// <summary>
    /// Refuses, in words that say so, a public key given to an SSH private key parser. A key
    /// file has several lines, so only the public key is looked for.
    /// </summary>
    /// <exception cref="FormatException">The text is an age recipient or an SSH public key.</exception>
    public static void RefuseAPublicKey(string pemText)
    {
        // A key file may start with other lines, which go-age passes over to its PEM block.
        if (PemBlock.HasBeginLine(pemText))
            return;

        var why = APublicKey(pemText);
        if (why.Length > 0)
            throw new FormatException(why);
    }

    private static string APublicKey(string s)
    {
        var text = s.AsSpan().TrimStart();

        if (text.StartsWith("age1", StringComparison.OrdinalIgnoreCase))
            return "this is a recipient (a public key), not an identity: an age identity starts with AGE-SECRET-KEY-";

        return text.StartsWith("ssh-", StringComparison.Ordinal)
            ? "this is an SSH public key (an authorized_keys line), not a private key"
            : "";
    }

    /// <summary>Refuses, in words that say so, an identity parser's text that is a recipient or a file.</summary>
    /// <exception cref="FormatException">The text is a recipient, an SSH public key, or a file.</exception>
    public static void RefuseWhatIsNotAnIdentity(string s)
    {
        var why = NotAnIdentity(s);
        if (why.Length > 0)
            throw new FormatException(why);
    }

    /// <summary>
    /// The error for a Bech32 key of another type than the parser reads: the type it is, and
    /// the parser that reads it.
    /// </summary>
    public static FormatException OfAnotherType(string expectedHrp, string hrp)
    {
        var type = hrp.ToLowerInvariant() switch
        {
            "age" => "an X25519 recipient: X25519Recipient.Parse",
            "age1pq" => "a post-quantum recipient: MlKem768X25519Recipient.Parse",
            "age1tag" => "a tagged P-256 recipient: P256TagRecipient.Parse",
            "age1tagpq" => "a tagged post-quantum recipient: MlKem768P256TagRecipient.Parse",
            "age-secret-key-" => "an X25519 identity: X25519Identity.Parse",
            "age-secret-key-pq-" => "a post-quantum identity: MlKem768X25519Identity.Parse",
            _ => null,
        };

        var anyType = expectedHrp.StartsWith("AGE-SECRET-KEY-", StringComparison.OrdinalIgnoreCase)
            ? "Identities.ParseOne"
            : "Recipients.ParseOne";

        return new FormatException(type is null
            ? $"expected HRP '{expectedHrp}', got '{hrp}'; {anyType} reads every type"
            : $"expected HRP '{expectedHrp}', got '{hrp}': this is {type} reads it, and {anyType} reads every type");
    }
}
