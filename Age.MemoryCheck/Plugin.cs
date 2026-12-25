using System.Security.Cryptography;
using System.Text;
using AgeSharp;

namespace Age.MemoryCheck;

/// <summary>
/// The plugin that this program also is: its keys carry X25519 keys, and it asks for a PIN before it
/// opens a file. A case is its client, others are the plugin.
/// </summary>
internal static class Plugin
{
    public const string Name = "memorycheck";

    public static int Run(string stateMachine)
    {
        var plugin = new AgePlugin(Name);
        plugin.HandleRecipient(data => X25519Recipient.Parse(Encoding.ASCII.GetString(data)));
        plugin.HandleIdentity(data =>
        {
            var identity = X25519Identity.Parse(Encoding.ASCII.GetString(data));
            CryptographicOperations.ZeroMemory(data); // as HandleIdentity asks for
            return new BehindPin(plugin, identity);
        });
        return plugin.Run([$"--age-plugin={stateMachine}"]);
    }

    private sealed class BehindPin(AgePlugin plugin, X25519Identity identity) : IIdentity
    {
        public bool TryUnwrap(IReadOnlyList<Stanza> stanzas, Span<byte> fileKey)
        {
            Array.Clear(plugin.RequestSecret("PIN?"));
            return identity.TryUnwrap(stanzas, fileKey);
        }

        public void Dispose() => identity.Dispose();
    }
}
