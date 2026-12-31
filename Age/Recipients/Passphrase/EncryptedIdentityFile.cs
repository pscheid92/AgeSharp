using System.Security.Cryptography;
using System.Text;
using AgeSharp.Internal;

namespace AgeSharp;

/// <summary>
/// A passphrase-protected identity file, as an identity in its own right: an identity file
/// encrypted to a <see cref="Passphrase"/>, as <c>age -p</c> writes one. It is decrypted, and its
/// passphrase asked for, only when a file is first tried against it. The passphrase protects the
/// recipients in it too, so there is no telling before that whether the file is for one of its keys:
/// given several, each asks in turn until one opens the file.
/// </summary>
/// <remarks>
/// <para>
/// Not an <see cref="IIdentityWithRecipient"/>: one file can hold several identities, and that
/// interface's single recipient could name only one. <see cref="GetRecipients"/> names them all.
/// </para>
/// <para>
/// AgeSharp's own identities are tried before this one (see <see cref="Identities"/>), so a file
/// one of them opens never asks for this passphrase. Disposing clears the identities decrypted
/// from the file.
/// </para>
/// </remarks>
public sealed class EncryptedIdentityFile : IIdentity
{
    private readonly byte[] _contents;
    private readonly Func<char[]?> _passphrase;
    private readonly IPluginCallbacks? _plugins;
    // Decrypting happens once, under this lock: two threads that need the keys at once would
    // otherwise each ask for the passphrase, and one set of keys would never be cleared.
    private readonly Lock _lock = new();
    private Identities? _identities;
    private bool _unlocking;
    private bool _disposed;

    /// <summary>An encrypted identity file, read no further than copying it until it is needed.</summary>
    /// <param name="contents">The encrypted file, binary or armored. Ciphertext, so copied but not treated as secret.</param>
    /// <param name="passphrase">
    /// Asked once, when the file is first needed, and again only if that attempt failed. The
    /// characters it returns are cleared once used, so return a fresh array; null cancels. An
    /// exception it throws is the inner exception of an <see cref="AgeException"/>, but an
    /// <see cref="OperationCanceledException"/> comes out as it is.
    /// </param>
    /// <param name="plugins">Lets plugin identities in the file talk to the user.</param>
    /// <exception cref="ArgumentNullException"><paramref name="passphrase"/> is null.</exception>
    public EncryptedIdentityFile(ReadOnlySpan<byte> contents, Func<char[]?> passphrase, IPluginCallbacks? plugins = null)
    {
        _contents = contents.ToArray();
        _passphrase = passphrase ?? throw new ArgumentNullException(nameof(passphrase));
        _plugins = plugins;
    }

    /// <summary>
    /// The recipients of the identities in the file, for encrypting to keys you hold. Decrypts
    /// the file if it has not been, asking for the passphrase. To encrypt without asking, keep the
    /// recipients somewhere outside the file. Calling this is also the way to ask early, before several
    /// threads start decrypting, say.
    /// </summary>
    /// <exception cref="AgeIncorrectPassphraseException">The passphrase is wrong.</exception>
    /// <exception cref="AgeAuthenticationException">The file is not encrypted to a passphrase, or it is damaged.</exception>
    /// <exception cref="AgeFormatException">The file is not an age file, or not an identity file once decrypted.</exception>
    /// <exception cref="AgeException">The passphrase was not given (the source returned null) or could not be obtained, or the passphrase source decrypted with this file itself.</exception>
    /// <exception cref="OperationCanceledException">The passphrase source threw it, to cancel.</exception>
    /// <exception cref="ObjectDisposedException">The file has been disposed.</exception>
    public IReadOnlyList<IRecipient> GetRecipients()
    {
        lock (_lock)
            return [.. Unlocked().OfType<IIdentityWithRecipient>().Select(i => i.Recipient)];
    }

    /// <summary>
    /// Unwraps the file key with the identities in the file, decrypting it first if it has not
    /// been: false if none of them opens a stanza. They are tried in the file's order, each
    /// given all the stanzas at once, as a plugin needs.
    /// </summary>
    /// <exception cref="AgeIncorrectPassphraseException">The passphrase is wrong.</exception>
    /// <exception cref="AgeAuthenticationException">The file is not encrypted to a passphrase, or it is damaged.</exception>
    /// <exception cref="AgeFormatException">The file is not an age file, or not an identity file once decrypted.</exception>
    /// <exception cref="AgeException">The passphrase was not given (the source returned null) or could not be obtained, or the passphrase source decrypted with this file itself.</exception>
    /// <exception cref="OperationCanceledException">The passphrase source threw it, to cancel.</exception>
    /// <exception cref="ObjectDisposedException">The file has been disposed.</exception>
    public bool TryUnwrap(IReadOnlyList<Stanza> stanzas, Span<byte> fileKey)
    {
        FileKey.RequireArguments(stanzas, fileKey);

        lock (_lock)
        {
            foreach (var identity in Unlocked())
            {
                if (identity.TryUnwrap(stanzas, fileKey))
                    return true;
            }

            return false;
        }
    }

    // Called under the lock, which is reentrant: a passphrase source that decrypts with this file
    // would get here again, ask itself again, and so on.
    private Identities Unlocked()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);

        if (_identities is not null)
            return _identities;

        if (_unlocking)
            throw new AgeException("the passphrase source must not decrypt with the identity file it is answering for");

        Identities identities;
        _unlocking = true;

        try
        {
            identities = Decrypt();
        }
        finally
        {
            _unlocking = false;
        }

        // The passphrase source ran in between, and nothing stops it from disposing the file it
        // is answering for.
        if (_disposed)
        {
            identities.Dispose();
            ObjectDisposedException.ThrowIf(_disposed, this);
        }

        return _identities = identities;
    }

    private Identities Decrypt()
    {
        // Looked at first, as in go-age: a passphrase typed for a file that none opens is of no use.
        var header = AgeHeader.Read(new MemoryStream(_contents)).Parsed;
        Identities.RequirePassphraseAlone(header.Stanzas);

        if (header.Stanzas is not [{ Type: "scrypt" }])
            throw new AgeAuthenticationException("the identity file is not encrypted to a passphrase");

        var characters = PassphraseSource.Ask(_passphrase, "the identity file");
        byte[] plaintext;

        try
        {
            using var passphrase = new Passphrase(characters.AsSpan());
            plaintext = new Identities(passphrase).Decrypt(_contents);
        }
        catch (NoIdentityMatchException ex)
        {
            // Not a match for the file being decrypted, which would be the reader's conclusion
            // if this went through: this file could not be opened at all.
            throw new AgeIncorrectPassphraseException("the identity file's passphrase is wrong", ex);
        }
        finally
        {
            Array.Clear(characters);
        }

        try
        {
            // The decoded string holds the keys too, and cannot be cleared; the bytes can.
            return Identities.Parse(Encoding.UTF8.GetString(plaintext), _plugins);
        }
        catch (FormatException ex)
        {
            // Opened, but it is not an identity file: malformed, as the decrypt entry points
            // that reach this through TryUnwrap document.
            throw new AgeFormatException($"the decrypted identity file is malformed: {ex.Message}", ex);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintext);
        }
    }

    /// <summary>Disposes the identities decrypted from the file, if it was.</summary>
    public void Dispose()
    {
        lock (_lock)
        {
            if (_disposed)
                return;

            _disposed = true;
            _identities?.Dispose();
        }
    }
}
