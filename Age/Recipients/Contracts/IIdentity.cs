namespace AgeSharp;

/// <summary>
/// Recovers a file key from an age header's stanzas. Implement this to add a custom identity
/// type.
/// </summary>
/// <remarks>
/// <see cref="IDisposable"/> is a base so that an identity held through this interface, as
/// parsing returns it, can be <c>using</c>-scoped without knowing its type. The default
/// <c>Dispose</c> does nothing, so an identity holding no secret need not write one.
/// <para>
/// One that holds a secret it can clear should declare its own <c>Dispose</c>, to clear it. A
/// default interface method is not visible on the implementing type: without your own,
/// <c>myIdentity.Dispose()</c> does not compile, though <c>using</c> and a call through the
/// interface both work. (<see cref="PluginIdentity"/> holds its identity as a string, which
/// cannot be cleared, so it has none.)
/// </para>
/// </remarks>
public interface IIdentity : IDisposable
{
    /// <summary>Releases any key material. Does nothing unless the implementation declares its own.</summary>
    void IDisposable.Dispose()
    {
    }

    /// <summary>
    /// Writes the file key into <paramref name="fileKey"/> and returns true, or returns false if
    /// no stanza is addressed to this identity.
    /// </summary>
    /// <param name="stanzas">
    /// Every stanza in the file's header, in order. Several may be of your type but for other
    /// keys, so try each.
    /// </param>
    /// <param name="fileKey">
    /// Exactly 16 bytes, supplied and owned by the caller. Fill it only when returning true.
    /// </param>
    /// <remarks>
    /// Called once per file, as in go-age, so an identity that asks the user for something need
    /// ask only once, and one that needs several stanzas together has them. An identity that
    /// wraps another passes the whole list on.
    /// <para>
    /// The caller supplies the buffer, so no ownership crosses this boundary and neither side
    /// has a copy of the key to forget to clear.
    /// </para>
    /// <para>
    /// Return false only when no stanza is for this identity. That is the common case, as decryption
    /// tries one identity after another, so it should be cheap.
    /// </para>
    /// <para>
    /// Throw when you cannot tell, or cannot finish: the service that holds the key does not answer,
    /// the user cancels, or a stanza of yours is malformed. False would be reported as "no identity
    /// matched", which blames the file. The exception, of whatever type, reaches the caller of
    /// <c>Decrypt</c> unchanged, and the identities after this one are not tried.
    /// </para>
    /// <para>
    /// Called on the thread that decrypts, also by the asynchronous methods. When several threads
    /// share this identity, it is called by them at the same time.
    /// </para>
    /// </remarks>
    /// <exception cref="AgeFormatException">A stanza is addressed to this identity but is malformed.</exception>
    bool TryUnwrap(IReadOnlyList<Stanza> stanzas, Span<byte> fileKey);
}
