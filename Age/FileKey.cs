using System.Security.Cryptography;
using AgeSharp.Internal;

namespace AgeSharp;

/// <summary>
/// The 16-byte symmetric key that protects one age file's payload, owning its own lifetime:
/// <see cref="Dispose"/> zeroes it, so <c>using</c> makes the guarantee syntactic.
/// </summary>
/// <example>
/// Decrypting a file's header in one place and its payload in another, as go-age's
/// <c>DecryptHeader</c> and <c>NewInjectedFileKeyIdentity</c> allow:
/// <code>
/// using var fileKey = identities.UnwrapFileKey(AgeHeader.Read(headerStream));
/// // ... fileKey.Bytes travels to where the payload is ...
/// using var carried = FileKey.From(bytes);
/// using var known = new FileKeyIdentity(carried);
/// new Identities(known).Decrypt(file, plaintext);
/// </code>
/// </example>
/// <remarks>
/// A bare <c>byte[]</c> cannot carry that guarantee — every site had to remember a
/// <c>try/finally</c>, and the ones that forgot leaked keys. Recipients and identities
/// see the key only as a span: <see cref="IRecipient.Wrap"/> reads it, and
/// <see cref="IIdentity.TryUnwrap"/> writes it into the buffer this owns.
/// <para>
/// Handing a file key out is a low-level operation most users do not need. Whoever holds one
/// can read the one file it belongs to, and nothing else; keeping track of which file that is,
/// and using the key for nothing else, is the holder's responsibility.
/// </para>
/// </remarks>
public sealed class FileKey : IDisposable
{
    /// <summary>The size of a file key: 16 bytes.</summary>
    public const int Size = 16;

    private readonly byte[] _bytes;
    private bool _disposed;

    private FileKey(byte[] bytes) => _bytes = bytes;

    /// <summary>The key material. Valid until <see cref="Dispose"/>.</summary>
    /// <exception cref="ObjectDisposedException">The key has been disposed.</exception>
    public ReadOnlySpan<byte> Bytes
    {
        get
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            return _bytes;
        }
    }

    /// <summary>A file key from its 16 bytes, which are copied: clear yours once this returns.</summary>
    /// <exception cref="ArgumentException"><paramref name="bytes"/> is not 16 bytes.</exception>
    public static FileKey From(ReadOnlySpan<byte> bytes) =>
        bytes.Length == Size
            ? new FileKey(bytes.ToArray())
            : throw new ArgumentException($"a file key is {Size} bytes, got {bytes.Length}", nameof(bytes));

    /// <summary>Copies the key into a buffer of <see cref="Size"/> bytes, which has all of it or, if this throws, is not to be used.</summary>
    /// <exception cref="ObjectDisposedException">The key has been disposed, perhaps while it was copied.</exception>
    internal void CopyTo(Span<byte> into)
    {
        Bytes.CopyTo(into);
        KeyDisposal.ThrowIfDisposedMeanwhile(in _disposed, this);
    }

    /// <summary>Generates a new file key from CSPRNG output.</summary>
    internal static FileKey Fresh()
    {
        var bytes = new byte[Size];
        RandomNumberGenerator.Fill(bytes);
        return new FileKey(bytes);
    }

    /// <summary>
    /// Asks each identity, in order, for the file key the stanzas wrap, and returns it from the
    /// first that has it, or null if none does.
    /// </summary>
    internal static FileKey? UnwrapFrom(IReadOnlyList<Stanza> stanzas, IEnumerable<IIdentity> identities)
    {
        var key = new FileKey(new byte[Size]);

        try
        {
            foreach (var identity in identities)
            {
                if (identity.TryUnwrap(stanzas, key._bytes))
                    return key;
            }
        }
        catch
        {
            key.Dispose();
            throw;
        }

        key.Dispose();
        return null;
    }

    /// <summary>
    /// Tries the stanzas in turn, until one gives the file key: for a key type that opens each
    /// stanza by itself, as all but a plugin's do. go-age's <c>multiUnwrap</c>.
    /// </summary>
    internal static bool TryEach(IReadOnlyList<Stanza> stanzas, Func<Stanza, Span<byte>, bool> unwrap, Span<byte> into)
    {
        RequireArguments(stanzas, into);

        foreach (var stanza in stanzas)
        {
            if (unwrap(stanza, into))
                return true;
        }

        return false;
    }

    /// <summary>
    /// What an identity asks of the arguments of <see cref="IIdentity.TryUnwrap"/>, before a plugin is
    /// started or anyone is asked for a passphrase.
    /// </summary>
    /// <exception cref="ArgumentNullException">The list, or a stanza in it, is null.</exception>
    /// <exception cref="ArgumentException">The buffer is not <see cref="Size"/> bytes.</exception>
    internal static void RequireArguments(IReadOnlyList<Stanza> stanzas, Span<byte> into)
    {
        ArgumentNullException.ThrowIfNull(stanzas);

        foreach (var stanza in stanzas)
            ArgumentNullException.ThrowIfNull(stanza);

        if (into.Length != Size)
            throw new ArgumentException($"the file key buffer must be {Size} bytes, got {into.Length}", nameof(into));
    }

    /// <summary>
    /// Hands a key an identity recovered into its own array over to the caller's buffer, and
    /// zeroes the array. Returns false, writing nothing, when there is no key.
    /// </summary>
    /// <exception cref="AgeFormatException">The recovered key is not <see cref="Size"/> bytes.</exception>
    internal static bool Deliver(byte[]? recovered, Span<byte> into)
    {
        try
        {
            if (recovered is null)
                return false;

            if (recovered.Length != Size)
                throw new AgeFormatException($"file key must be {Size} bytes, got {recovered.Length}");

            recovered.CopyTo(into);
            return true;
        }
        finally
        {
            if (recovered is not null)
                CryptographicOperations.ZeroMemory(recovered);
        }
    }

    /// <summary>Zeroes the key material. Safe to call more than once.</summary>
    public void Dispose() => KeyDisposal.Dispose(ref _disposed, _bytes);
}
