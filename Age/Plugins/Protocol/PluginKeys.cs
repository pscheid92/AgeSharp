using AgeSharp.Crypto.Encodings;
using AgeSharp.Internal;

namespace AgeSharp.Plugins.Protocol;

/// <summary>
/// A plugin's key strings: a recipient is <c>age1&lt;name&gt;1…</c> in lowercase, an identity
/// <c>AGE-PLUGIN-&lt;NAME&gt;-1…</c> in uppercase, both Bech32, as go-age's <c>plugin</c>
/// package encodes and parses them. The client and the plugin read them here, by one rule.
/// </summary>
internal static class PluginKeys
{
    private const string RecipientPrefix = "age1";
    private const string IdentityPrefix = "age-plugin-";

    /// <summary>The plugin a recipient names, and the data it carries for that plugin.</summary>
    /// <exception cref="FormatException">The string is not a plugin recipient.</exception>
    public static (string Name, byte[] Data) ParseRecipient(string recipient)
    {
        try
        {
            return DecodeRecipient(recipient);
        }
        catch (FormatException)
        {
            // An identity or a file in its place is called that, and a key is not repeated. Asked
            // only of what is refused: a plugin's own name may start with "age-plugin-".
            KeyText.RefuseWhatIsNotARecipient(recipient);
            throw;
        }
    }

    // Decoding folds the case, so the prefix is looked for in lowercase and the case of the string as
    // written is checked on its own.
    private static (string Name, byte[] Data) DecodeRecipient(string recipient) =>
        Bech32.Decode(recipient, (hrp, data) =>
        {
            if (!hrp.StartsWith(RecipientPrefix, StringComparison.Ordinal) || hrp.Length == RecipientPrefix.Length)
            {
                // Not repeated: another program's secret key may be in Bech32 as well.
                throw new FormatException("invalid recipient encoding: a plugin recipient starts with age1 and the plugin's name");
            }

            if (!recipient.Equals(recipient.ToLowerInvariant(), StringComparison.Ordinal))
                throw new FormatException("a plugin recipient must be lowercase");

            // The name becomes the name of a program to run, so it is held to the characters one may have.
            return (PluginNameValidator.Validate(hrp[RecipientPrefix.Length..]), data);
        });

    /// <summary>The plugin an identity names, and the data it carries, which may be a secret.</summary>
    /// <remarks>Errors do not repeat the string: it may be key material.</remarks>
    /// <exception cref="FormatException">The string is not a plugin identity.</exception>
    public static (string Name, byte[] Data) ParseIdentity(string identity) =>
        Bech32.Decode(identity, (hrp, data) =>
        {
            if (!hrp.StartsWith(IdentityPrefix, StringComparison.Ordinal) || !hrp.EndsWith('-') || hrp.Length <= IdentityPrefix.Length + 1)
                throw new FormatException("invalid identity encoding");

            if (!identity.Equals(identity.ToUpperInvariant(), StringComparison.Ordinal))
                throw new FormatException("a plugin identity must be uppercase");

            return (PluginNameValidator.Validate(hrp[IdentityPrefix.Length..^1]), data);
        });

    /// <summary>The identity that names a plugin and carries the data, which may be a secret.</summary>
    public static string EncodeIdentity(string name, ReadOnlySpan<byte> data) =>
        Bech32.Encode($"{IdentityPrefix}{name}-", data).ToUpperInvariant();
}
