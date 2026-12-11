using AgeSharp.Crypto.Encodings;

namespace AgeSharp.Internal;

/// <summary>
/// Recognises a key given in the wrong place (an identity for a recipient, one type for
/// another, a whole file for one key) so that the error says which, and where it belongs.
/// Only the words change: what is refused is refused as before.
/// </summary>
internal static class KeyText
{
    private const string IdentityGivenAsARecipient =
        "this is an identity (a secret key), not a recipient; its recipient is what to encrypt to";

    /// <summary>
    /// Whether the text holds an age identity or a PEM private key, anywhere in it, in either
    /// case. Such text is never repeated in an error: it would put the key in a log.
    /// </summary>
    public static bool HoldsASecretKey(string s) =>
        s.Contains("AGE-SECRET-KEY-", StringComparison.OrdinalIgnoreCase)
        || s.Contains("AGE-PLUGIN-", StringComparison.OrdinalIgnoreCase)
        || s.Contains("-----BEGIN", StringComparison.Ordinal);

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

    /// <summary>Refuses, in words that say so, a recipient parser's text that is an identity or a file.</summary>
    /// <exception cref="FormatException">The text is an identity, a private key, or a file.</exception>
    public static void RefuseWhatIsNotARecipient(string s)
    {
        var why = NotARecipient(s);
        if (why.Length > 0)
            throw new FormatException(why);
    }

    /// <summary>
    /// Refuses, in words that say so and without repeating it, an identity or a private key given
    /// to an SSH recipient parser. Only the key type and the key are looked at: the comment after
    /// them is free text (<c>me@age-plugin-host</c> is a comment), and go-age reads the first key
    /// and ignores any lines after it. Comment lines before the key, as an identity file starts
    /// with, are passed over.
    /// </summary>
    /// <exception cref="FormatException">The text starts with an identity or a private key.</exception>
    public static void RefuseASecretKeyForAnSshRecipient(string authorizedKeysLine)
    {
        if (HoldsASecretKey(KeyFields(authorizedKeysLine)))
            throw new FormatException(IdentityGivenAsARecipient);
    }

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
