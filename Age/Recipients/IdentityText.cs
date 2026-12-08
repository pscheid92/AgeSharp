namespace AgeSharp;

/// <summary>
/// Tells an identity's text from a recipient's, so that a key given in the wrong place gets an
/// error that says so.
/// </summary>
internal static class IdentityText
{
    /// <summary>Whether the text starts as an age identity does, in either case, or as a PEM private key.</summary>
    public static bool LooksLikeAnIdentity(string s)
    {
        var text = s.AsSpan().TrimStart();
        return text.StartsWith("AGE-SECRET-KEY-", StringComparison.OrdinalIgnoreCase)
               || text.StartsWith("AGE-PLUGIN-", StringComparison.OrdinalIgnoreCase)
               || text.StartsWith("-----BEGIN", StringComparison.Ordinal);
    }

    /// <summary>Refuses a recipient given where an identity is expected, in words that say so.</summary>
    /// <exception cref="FormatException">The text starts as an age recipient does.</exception>
    public static void RefuseARecipient(string s)
    {
        if (s.AsSpan().TrimStart().StartsWith("age1", StringComparison.OrdinalIgnoreCase))
            throw new FormatException("this is a recipient (a public key), not an identity: an age identity starts with AGE-SECRET-KEY-");
    }
}
