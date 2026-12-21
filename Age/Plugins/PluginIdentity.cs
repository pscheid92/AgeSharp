using System.Security.Cryptography;
using System.Text;
using AgeSharp.Internal;
using AgeSharp.Plugins.Protocol;

namespace AgeSharp;

/// <summary>
/// An identity handled by an external <c>age-plugin-*</c> binary. Unwrapping
/// spawns the plugin named in the identity's HRP (e.g. <c>AGE-PLUGIN-YUBIKEY-1…</c>
/// runs <c>age-plugin-yubikey</c>) and drives the identity-v1 protocol.
/// </summary>
/// <remarks>
/// It has no <c>Dispose</c> of its own: the identity string it holds, which may be a secret
/// (see <see cref="ToSecretString"/>), is a .NET string and cannot be cleared. It is passed as
/// it was parsed, so keep the instance no longer than you would keep that string.
/// </remarks>
public sealed class PluginIdentity : IIdentityWithRecipient
{
    private readonly string _identity;
    private readonly IPluginCallbacks? _plugins;

    internal PluginIdentity(string identity, IPluginCallbacks? plugins = null)
    {
        _identity = identity;
        _plugins = plugins;
        PluginName = ExtractPluginName(identity);
    }

    /// <summary>Parses a plugin identity, <c>AGE-PLUGIN-&lt;NAME&gt;-1…</c>.</summary>
    /// <param name="s">The identity string.</param>
    /// <param name="plugins">
    /// Lets the plugin talk to the user (a PIN, a touch); without it, its requests are answered
    /// as failures, as the plugin protocol specifies.
    /// </param>
    /// <exception cref="FormatException">The string is not a plugin identity, or names no valid plugin.</exception>
    public static PluginIdentity Parse(string s, IPluginCallbacks? plugins = null)
    {
        ArgumentNullException.ThrowIfNull(s);
        return new PluginIdentity(s, plugins);
    }

    /// <summary>
    /// An identity that names a plugin and carries no data for it, for a plugin that finds its
    /// keys itself, on a hardware token say. It is go-age's <c>NewIdentityWithoutData</c>, which
    /// <c>age -j NAME</c> uses.
    /// </summary>
    /// <param name="pluginName">The plugin's name: <c>yubikey</c> runs <c>age-plugin-yubikey</c>.</param>
    /// <param name="plugins">
    /// Lets the plugin talk to the user, as in <see cref="Parse"/>.
    /// </param>
    /// <exception cref="FormatException">The name is not a valid plugin name.</exception>
    public static PluginIdentity FromPluginName(string pluginName, IPluginCallbacks? plugins = null)
    {
        ArgumentNullException.ThrowIfNull(pluginName);
        return new PluginIdentity(PluginKeys.EncodeIdentity(PluginNameValidator.Validate(pluginName), []), plugins);
    }

    internal string PluginName { get; }

    /// <summary>
    /// The recipient that encrypts to this identity: wrapping hands the plugin the identity
    /// (recipient-v1 with <c>add-identity</c>), as go-age's <c>Identity.Recipient</c> does. The
    /// plugin talks to the user through the callbacks this identity was parsed with.
    /// </summary>
    /// <remarks>
    /// Whether the plugin can encrypt to its identities is the plugin's to say: one that cannot
    /// fails the wrap.
    /// </remarks>
    public PluginRecipient Recipient =>
        PluginRecipient.ForIdentity(_identity, PluginName, _plugins);

    IRecipient IIdentityWithRecipient.Recipient =>
        Recipient;

    /// <summary>
    /// Tries to unwrap any of the stanzas in a single plugin session — one
    /// process launch for the whole header, as the plugin protocol intends.
    /// </summary>
    /// <exception cref="AgePluginException">The plugin failed, misbehaved, or reported an internal error.</exception>
    public bool TryUnwrap(IReadOnlyList<Stanza> stanzas, Span<byte> fileKey)
    {
        ArgumentNullException.ThrowIfNull(stanzas);

        using var conn = new PluginConnection(PluginName, "identity-v1");
        return FileKey.Deliver(UnwrapWithConnection(conn, stanzas), fileKey);
    }

    internal byte[]? UnwrapWithConnection(PluginConnection conn, IReadOnlyList<Stanza> stanzas)
    {
        SendUnwrapRequest(conn, stanzas);
        return ReadUnwrapResponse(conn);
    }

    private void SendUnwrapRequest(PluginConnection conn, IReadOnlyList<Stanza> stanzas)
    {
        conn.WriteStanza("add-identity", [_identity], []);

        // FILE_INDEX identifies the file, not the stanza: "Duplicate file indices indicate stanzas
        // that are from the same file header, and wrap the same file key." One file, so all carry 0.
        foreach (var s in stanzas)
        {
            string[] args = ["0", s.Type, .. s.Args];
            conn.WriteStanza("recipient-stanza", args, s.Body.ToArray());
        }

        conn.WriteStanza("done", [], []);
    }

    // The file key is cleared if the session fails after the plugin sent it: whoever would have
    // owned it never gets it.
    private byte[]? ReadUnwrapResponse(PluginConnection conn)
    {
        byte[]? result = null;

        try
        {
            return ReadUnwrapResponse(conn, ref result);
        }
        catch
        {
            if (result is not null)
                CryptographicOperations.ZeroMemory(result);

            throw;
        }
    }

    private byte[]? ReadUnwrapResponse(PluginConnection conn, ref byte[]? result)
    {
        while (true)
        {
            var (type, args, body) = PluginPrompts.Read(conn, _plugins, PluginName);

            switch (type)
            {
                case "file-key":
                    // One file was sent, so 0 is the only valid index, and a second file-key is a protocol
                    // error rather than a replacement.
                    if (args.Length != 1 || args[0] != "0")
                        throw new AgePluginException(
                            $"file-key stanza has unexpected file index: {UntrustedText.Quote(string.Join(' ', args))}");

                    if (result is not null)
                    {
                        CryptographicOperations.ZeroMemory(body);
                        throw new AgePluginException("duplicate file-key stanza");
                    }

                    // The plugin's mistake, so said here: left to the caller's buffer it would
                    // come out as a malformed file.
                    if (body.Length != FileKey.Size)
                    {
                        CryptographicOperations.ZeroMemory(body);
                        throw new AgePluginException($"the plugin sent a file key of {body.Length} bytes; a file key is {FileKey.Size} bytes");
                    }

                    result = body;
                    conn.WriteStanza("ok", [], []);
                    break;

                case "error":
                    HandleError(conn, args, body);
                    break;

                case "done":
                    return result;

                default:
                    PluginPrompts.Answer(conn, _plugins, PluginName, type, args, body);
                    break;
            }
        }
    }

    /// <summary>
    /// Acknowledges the error as the spec requires, then fails with the plugin's message.
    /// </summary>
    /// <remarks>
    /// Every kind is fatal, as in go-age (plugin/client.go). An identity error is how a plugin
    /// says "wrong PIN" or "no token inserted", and a stanza error means the header is invalid;
    /// neither means "not for this identity", which a plugin says by finishing without a file key.
    /// </remarks>
    private static void HandleError(PluginConnection conn, string[] args, byte[] body)
    {
        conn.WriteStanza("ok", [], []);

        var kind = args.Length > 0 ? $"{UntrustedText.Escape(args[0])} " : "";
        throw conn.Failure($"plugin {kind}error: {UntrustedText.EscapeKeepingLines(Encoding.UTF8.GetString(body), PluginConnection.LongestErrorShown)}");
    }

    // "AGE-PLUGIN-YUBIKEY-1…" names the plugin "yubikey".
    internal static string ExtractPluginName(string identity)
    {
        var (name, data) = PluginKeys.ParseIdentity(identity);

        // Only the name was wanted, and what the identity carries may be a key.
        CryptographicOperations.ZeroMemory(data);
        return name;
    }

    /// <summary>
    /// Returns the raw <c>AGE-PLUGIN-…</c> identity string, e.g. for writing to an
    /// identity file. Treat it as a secret: depending on the plugin it may encode
    /// key material rather than just a hardware handle.
    /// </summary>
    public string ToSecretString() =>
        _identity;

    /// <summary>
    /// Returns a redacted representation naming only the plugin, so accidental
    /// logging cannot leak the identity string. Use <see cref="ToSecretString"/>
    /// to export it.
    /// </summary>
    public override string ToString() =>
        $"PluginIdentity({PluginName})";
}