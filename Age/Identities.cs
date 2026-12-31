using System.Collections;
using System.ComponentModel;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using AgeSharp.Format.Armor;
using AgeSharp.Format.Headers;
using AgeSharp.Internal;
using AgeSharp.Streaming;

namespace AgeSharp;

/// <summary>
/// The identities a file may be decrypted with: the first that opens one of its stanzas wins.
/// A set is fixed once built.
/// </summary>
/// <example>
/// <code>
/// using var with = Identities.Parse(File.ReadAllText("key.txt"));
/// with.Decrypt(ciphertext, plaintext);
///
/// using var reader = new Identities(identity).DecryptReader(ciphertext);
/// </code>
/// </example>
/// <remarks>
/// <para>
/// Identities are tried in a fixed order: AgeSharp's own (X25519, ML-KEM-768-X25519, a
/// passphrase) first, then the rest, each group in the order given. As in go-age, an SSH key or
/// a plugin may ask the user for a passphrase or a touch, which it should not when one of these
/// already opens the file.
/// </para>
/// <para>
/// Disposing the set disposes the identities it parsed, clearing their keys. Identities passed
/// in stay the caller's, as the streams do: decrypting disposes neither.
/// </para>
/// <para>
/// Several threads can decrypt with one set at the same time, each with its own streams, as long as
/// any identity type and plugin callbacks of your own allow it. An identity that asks for its
/// passphrase asks once, and the other threads wait.
/// </para>
/// <para>
/// An exception that a stream or an identity of your own throws reaches the caller unchanged. One
/// from an identity also ends the search: those after it are not tried.
/// </para>
/// </remarks>
public sealed class Identities : IReadOnlyList<IIdentity>, IDisposable
{
    private readonly IIdentity[] _members;
    private readonly IIdentity[] _tryOrder;
    private readonly bool _ownsMembers;
    private bool _disposed;

    /// <summary>A set of the given identities, which stay the caller's to dispose.</summary>
    /// <exception cref="ArgumentException">No identity was given, or one is null.</exception>
    public Identities(params ReadOnlySpan<IIdentity> identities)
        : this(identities, ownsMembers: false)
    {
    }

    /// <inheritdoc cref="Identities(ReadOnlySpan{IIdentity})"/>
    public Identities(IEnumerable<IIdentity> identities)
        : this([.. identities ?? throw new ArgumentNullException(nameof(identities))], ownsMembers: false)
    {
    }

    private Identities(ReadOnlySpan<IIdentity> identities, bool ownsMembers)
    {
        ArgumentException.ThrowIfEmpty(identities, "identity");

        foreach (var identity in identities)
        {
            if (identity is null)
                throw new ArgumentException("an identity is null", nameof(identities));
        }

        _members = identities.ToArray();
        _tryOrder = [.. _members.Where(IsNative), .. _members.Where(i => !IsNative(i))];
        _ownsMembers = ownsMembers;
    }

    private static bool IsNative(IIdentity identity) =>
        identity is X25519Identity or MlKem768X25519Identity or Passphrase;

    /// <summary>The number of identities.</summary>
    public int Count => _members.Length;

    /// <summary>The identity at <paramref name="index"/>, in the order the set was built.</summary>
    public IIdentity this[int index] => _members[index];

    /// <inheritdoc/>
    public IEnumerator<IIdentity> GetEnumerator() => ((IEnumerable<IIdentity>)_members).GetEnumerator();

    IEnumerator IEnumerable.GetEnumerator() => GetEnumerator();

    /// <summary>
    /// Parses an identity file: one identity per line, X25519 (<c>AGE-SECRET-KEY-1…</c>),
    /// ML-KEM-768-X25519 (<c>AGE-SECRET-KEY-PQ-1…</c>) or a plugin's (<c>AGE-PLUGIN-…</c>). Empty
    /// lines and lines starting with <c>#</c> are skipped; LF and CRLF are both accepted. The set
    /// owns what it parsed, and disposing it clears the keys.
    /// </summary>
    /// <remarks>
    /// Errors name the line by number, never by content, as go-age does: a line that fails to
    /// parse is often a secret key with a stray space, and messages end up in logs.
    /// </remarks>
    /// <param name="text">The file's contents.</param>
    /// <param name="plugins">Lets plugin identities talk to the user; without it they cannot prompt.</param>
    /// <exception cref="FormatException">A line is not an identity, or the file has none.</exception>
    public static Identities Parse(string text, IPluginCallbacks? plugins = null)
    {
        ArgumentNullException.ThrowIfNull(text);

        var parsed = new List<IIdentity>();

        try
        {
            var lineNumber = 0;

            foreach (var raw in text.Split('\n'))
            {
                lineNumber++;

                // One CR belongs to the line's end, as in go-age (Go's bufio.ScanLines), and no more.
                var line = raw.EndsWith('\r') ? raw[..^1] : raw;

                if (line.Length == 0 || line.StartsWith('#'))
                    continue;

                parsed.Add(ParseLine(line, $"line {lineNumber} of the identity file", plugins));
            }

            if (parsed.Count == 0)
                throw new FormatException("identity file has no identities");

            return new Identities([.. parsed], ownsMembers: true);
        }
        catch
        {
            // The keys parsed before the bad line would otherwise be left uncleared.
            foreach (var identity in parsed)
                identity.Dispose();

            throw;
        }
    }

    /// <summary>
    /// Parses one identity: an identity-file line (<c>AGE-SECRET-KEY-1…</c>,
    /// <c>AGE-SECRET-KEY-PQ-1…</c>, <c>AGE-PLUGIN-…</c>) or an SSH private key in PEM that is
    /// not passphrase-protected. The caller owns, and disposes, what is returned.
    /// </summary>
    /// <param name="s">The identity's text form.</param>
    /// <param name="plugins">Lets a plugin identity talk to the user; without it, it cannot prompt.</param>
    /// <exception cref="FormatException">
    /// The text is not an identity of a known type, or it is a passphrase-protected SSH key:
    /// <see cref="SshIdentity.Parse(string, Func{char[]})"/> reads those.
    /// </exception>
    public static IIdentity ParseOne(string s, IPluginCallbacks? plugins = null)
    {
        ArgumentNullException.ThrowIfNull(s);

        return s.TrimStart().StartsWith("-----BEGIN", StringComparison.Ordinal)
            ? SshIdentity.Parse(s)
            : ParseLine(s, null, plugins);
    }

    private static IIdentity ParseLine(string line, string? where, IPluginCallbacks? plugins)
    {
        try
        {
            if (line.StartsWith("AGE-SECRET-KEY-PQ-", StringComparison.Ordinal))
                return MlKem768X25519Identity.Parse(line);

            if (line.StartsWith("AGE-SECRET-KEY-", StringComparison.Ordinal))
                return X25519Identity.Parse(line);

            if (line.StartsWith("AGE-PLUGIN-", StringComparison.Ordinal))
                return new PluginIdentity(line, plugins);
        }
        catch (FormatException ex)
        {
            throw new FormatException($"invalid identity{Where(where)}: {ex.Message}", ex);
        }

        var notAnIdentity = KeyText.NotAnIdentity(line);
        if (notAnIdentity.Length > 0)
            throw new FormatException($"unrecognized identity{Where(where)}: {notAnIdentity}");

        // An identity file holds age identities only, as go-age's ParseIdentities reads it.
        if (line.StartsWith("-----BEGIN", StringComparison.Ordinal))
            throw new FormatException(
                $"unrecognized identity{Where(where)}: an identity file cannot hold an SSH private key; " +
                "read the key file whole with Identities.ParseOne or SshIdentity.Parse");

        throw new FormatException(
            $"unrecognized identity{Where(where)}: expected AGE-SECRET-KEY-1..., " +
            "AGE-SECRET-KEY-PQ-1... or AGE-PLUGIN-... with no surrounding whitespace");

        static string Where(string? where) => where is null ? "" : $" ({where})";
    }

    /// <summary>
    /// Decrypts <paramref name="ciphertext"/>, binary or armored, writing the plaintext to
    /// <paramref name="plaintext"/>.
    /// </summary>
    /// <remarks>
    /// Plaintext is written as it is authenticated, a chunk at a time, so a file that fails
    /// partway leaves what came before in <paramref name="plaintext"/>. To accept all or nothing,
    /// decrypt into a buffer or a temporary file.
    /// </remarks>
    /// <exception cref="NoIdentityMatchException">No identity opened any stanza. <see cref="NoIdentityMatchException.IsIncorrectPassphrase"/> says whether it is the file's passphrase that is wrong.</exception>
    /// <exception cref="AgeIncorrectPassphraseException">A protected key among the identities was given a wrong passphrase.</exception>
    /// <exception cref="AgeFormatException">The header is malformed, or breaks a limit in <paramref name="options"/>; the armor is malformed, or armor is required and absent.</exception>
    /// <exception cref="AgeAuthenticationException">The header failed authentication; the payload is malformed, truncated, or failed authentication.</exception>
    public void Decrypt(Stream ciphertext, Stream plaintext, AgeDecryptOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(plaintext);

        // Front to back, whatever the stream: a whole decryption has no use for seeking.
        using var stream = OpenReader(ciphertext, options, seekable: false);
        stream.CopyTo(plaintext);
        plaintext.EnsureMaterialized();
    }

    /// <summary>
    /// Decrypts <paramref name="ciphertext"/>, binary or armored, into a new array: the
    /// convenience for small values.
    /// </summary>
    /// <remarks>Only the returned array holds the plaintext; the working copies are cleared.</remarks>
    /// <exception cref="NoIdentityMatchException">No identity opened any stanza. <see cref="NoIdentityMatchException.IsIncorrectPassphrase"/> says whether it is the file's passphrase that is wrong.</exception>
    /// <exception cref="AgeIncorrectPassphraseException">A protected key among the identities was given a wrong passphrase.</exception>
    /// <exception cref="AgeException">The file is malformed or failed authentication.</exception>
    public byte[] Decrypt(ReadOnlySpan<byte> ciphertext, AgeDecryptOptions? options = null)
    {
        // Sized up front: the plaintext is shorter than the file, so the buffer never grows. A
        // growing MemoryStream abandons each outgrown buffer with plaintext in it.
        using var output = new MemoryStream(ciphertext.Length);

        try
        {
            Decrypt(new MemoryStream(ciphertext.ToArray()), output, options);
            return output.ToArray();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(output.GetBuffer());
        }
    }

    /// <summary>
    /// Decrypts asynchronously: every read of <paramref name="ciphertext"/> and write to
    /// <paramref name="plaintext"/> is asynchronous.
    /// </summary>
    /// <remarks>
    /// Unwrapping the file key happens between reading the header and the payload, synchronously,
    /// and <paramref name="cancellationToken"/> does not interrupt it: a passphrase takes as long
    /// as the file asks for (see <see cref="Passphrase.MaxWorkFactor"/>), a plugin as long as it
    /// needs, and a protected key waits for its own passphrase.
    /// </remarks>
    /// <exception cref="NoIdentityMatchException">No identity opened any stanza. <see cref="NoIdentityMatchException.IsIncorrectPassphrase"/> says whether it is the file's passphrase that is wrong.</exception>
    /// <exception cref="AgeIncorrectPassphraseException">A protected key among the identities was given a wrong passphrase.</exception>
    /// <exception cref="AgeException">The file is malformed or failed authentication.</exception>
    public async Task DecryptAsync(Stream ciphertext, Stream plaintext, AgeDecryptOptions? options = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(plaintext);

        var stream = await OpenReaderAsync(ciphertext, options, seekable: false, cancellationToken).ConfigureAwait(false);

        await using (stream.ConfigureAwait(false))
        {
            await stream.CopyToAsync(plaintext, cancellationToken).ConfigureAwait(false);
            await plaintext.EnsureMaterializedAsync(cancellationToken).ConfigureAwait(false);
        }
    }

    /// <summary>
    /// A stream that produces the plaintext as it is read. The header is read and authenticated,
    /// and the file key unwrapped, before this returns; the payload is decrypted a chunk at a
    /// time as it is read. Armor is detected on any readable stream. Dispose it when done; that
    /// leaves <paramref name="ciphertext"/> open.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Only what has been read is verified. A file that is damaged or cut short further on is found
    /// out when that part is read, so read to the end (until a read returns 0) before relying on the
    /// file as a whole. A reader on top may stop before that: a <c>TarReader</c> stops at the archive's
    /// end mark, and passes over the entries you skip without reading them when it can seek.
    /// </para>
    /// <para>
    /// When <paramref name="ciphertext"/> can seek and is binary, so can the returned stream:
    /// its <see cref="Stream.Length"/> is the plaintext's, and it reads from any position,
    /// decrypting only the chunks a read touches. The age file must run to the end of
    /// <paramref name="ciphertext"/>, starting at its position. Opening decrypts the final chunk,
    /// so the length is authenticated and a truncated file is refused at once. A read that fails
    /// leaves the position where it was. Reading moves <paramref name="ciphertext"/>'s position,
    /// so use one reader per thread.
    /// </para>
    /// <para>
    /// Armored input, and input that cannot seek, is read front to back. After a failed read
    /// such a stream fails every later read, since where the next chunk starts is then unknown.
    /// </para>
    /// <para>
    /// One read at a time: while one runs, beginning another or moving the position is an
    /// <see cref="InvalidOperationException"/>. A read that you no longer wait for still runs. To end
    /// it, cancel it.
    /// </para>
    /// </remarks>
    /// <exception cref="NoIdentityMatchException">No identity opened any stanza. <see cref="NoIdentityMatchException.IsIncorrectPassphrase"/> says whether it is the file's passphrase that is wrong.</exception>
    /// <exception cref="AgeIncorrectPassphraseException">A protected key among the identities was given a wrong passphrase.</exception>
    /// <exception cref="AgeException">The header or armor is malformed, the header failed authentication, or (seekable) the final chunk did.</exception>
    public Stream DecryptReader(Stream ciphertext, AgeDecryptOptions? options = null) =>
        OpenReader(ciphertext, options, seekable: true);

    private Stream OpenReader(Stream ciphertext, AgeDecryptOptions? options, bool seekable)
    {
        ArgumentNullException.ThrowIfNull(ciphertext);
        ObjectDisposedException.ThrowIf(_disposed, this);
        options ??= AgeDecryptOptions.Default;

        if (seekable && ciphertext.CanSeek && !AsciiArmor.IsArmored(ciphertext, options))
            return OpenSeekable(ciphertext, options);

        // The binary input is ours (a look-ahead or a dearmoring wrapper, neither of which
        // disposes the caller's stream). The returned DecryptStream takes it over; until then a
        // failure disposes it here.
        var (binary, _) = AsciiArmor.Open(ciphertext, options);

        try
        {
            var reader = new HeaderReader(binary, options);

            using var fileKey = Unlock(ParseHeader(reader));

            var nonce = new byte[StreamEncryption.PayloadNonceSize];
            return new DecryptStream(DerivePayloadKey(fileKey, nonce, reader.ReadPayloadBytes(nonce)), binary, ownsStream: true);
        }
        catch
        {
            binary.Dispose();
            throw;
        }
    }

    // A binary file on a seekable stream is read where it lies, with no look-ahead wrapper.
    private SeekableDecryptStream OpenSeekable(Stream ciphertext, AgeDecryptOptions options)
    {
        if (options.RequireArmor)
            throw AsciiArmor.NotArmored();

        var reader = new HeaderReader(ciphertext, options);

        PayloadKey payloadKey;
        using (var fileKey = Unlock(ParseHeader(reader)))
        {
            var nonce = new byte[StreamEncryption.PayloadNonceSize];
            payloadKey = DerivePayloadKey(fileKey, nonce, reader.ReadPayloadBytes(nonce));
        }

        return SeekableDecryptStream.Open(payloadKey, ciphertext);
    }

    /// <summary>The asynchronous <see cref="DecryptReader"/>: the header, and when seekable the final chunk, are read asynchronously too.</summary>
    /// <exception cref="NoIdentityMatchException">No identity opened any stanza. <see cref="NoIdentityMatchException.IsIncorrectPassphrase"/> says whether it is the file's passphrase that is wrong.</exception>
    /// <exception cref="AgeIncorrectPassphraseException">A protected key among the identities was given a wrong passphrase.</exception>
    /// <exception cref="AgeException">The header or armor is malformed, the header failed authentication, or (seekable) the final chunk did.</exception>
    public ValueTask<Stream> DecryptReaderAsync(Stream ciphertext, AgeDecryptOptions? options = null, CancellationToken cancellationToken = default) =>
        OpenReaderAsync(ciphertext, options, seekable: true, cancellationToken);

    private async ValueTask<Stream> OpenReaderAsync(Stream ciphertext, AgeDecryptOptions? options, bool seekable, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(ciphertext);
        ObjectDisposedException.ThrowIf(_disposed, this);
        options ??= AgeDecryptOptions.Default;

        if (seekable && ciphertext.CanSeek && !await AsciiArmor.IsArmoredAsync(ciphertext, options, cancellationToken).ConfigureAwait(false))
            return await OpenSeekableAsync(ciphertext, options, cancellationToken).ConfigureAwait(false);

        var (binary, _) = await AsciiArmor.OpenAsync(ciphertext, options, cancellationToken).ConfigureAwait(false);

        try
        {
            var reader = new HeaderReader(binary, options);
            await reader.PrefillAsync(cancellationToken).ConfigureAwait(false);

            var nonce = new byte[StreamEncryption.PayloadNonceSize];
            PayloadKey payloadKey;

            // The file key is cleared before the nonce is awaited, so no continuation holds it;
            // the payload key it derives is needed only once the nonce is in.
            var header = ParseHeader(reader);
            var nonceRead = await reader.ReadPayloadBytesAsync(nonce, cancellationToken).ConfigureAwait(false);

            using (var fileKey = Unlock(header))
                payloadKey = DerivePayloadKey(fileKey, nonce, nonceRead);

            return new DecryptStream(payloadKey, binary, ownsStream: true);
        }
        catch
        {
            await binary.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    private async ValueTask<Stream> OpenSeekableAsync(Stream ciphertext, AgeDecryptOptions options, CancellationToken cancellationToken)
    {
        if (options.RequireArmor)
            throw AsciiArmor.NotArmored();

        var reader = new HeaderReader(ciphertext, options);
        await reader.PrefillAsync(cancellationToken).ConfigureAwait(false);

        var header = ParseHeader(reader);
        var nonce = new byte[StreamEncryption.PayloadNonceSize];
        var nonceRead = await reader.ReadPayloadBytesAsync(nonce, cancellationToken).ConfigureAwait(false);

        PayloadKey payloadKey;
        using (var fileKey = Unlock(header))
            payloadKey = DerivePayloadKey(fileKey, nonce, nonceRead);

        return await SeekableDecryptStream.OpenAsync(payloadKey, ciphertext, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// The file key of the file whose <paramref name="header"/> this is, unwrapped by the first
    /// identity that can, with the header's MAC verified under it. go-age calls this
    /// <c>DecryptHeader</c>. Decrypt the payload with it elsewhere through a
    /// <see cref="FileKeyIdentity"/>.
    /// </summary>
    /// <remarks>
    /// A low-level operation most users do not need: see the remarks on <see cref="FileKey"/>.
    /// Dispose the key once it has been used.
    /// </remarks>
    /// <exception cref="NoIdentityMatchException">No identity opened any stanza. <see cref="NoIdentityMatchException.IsIncorrectPassphrase"/> says whether it is the file's passphrase that is wrong.</exception>
    /// <exception cref="AgeIncorrectPassphraseException">A protected key among the identities was given a wrong passphrase.</exception>
    /// <exception cref="AgeAuthenticationException">The header failed authentication.</exception>
    /// <exception cref="AgeFormatException">A stanza an identity opens is malformed.</exception>
    public FileKey UnwrapFileKey(AgeHeader header)
    {
        ArgumentNullException.ThrowIfNull(header);
        ObjectDisposedException.ThrowIf(_disposed, this);

        return Unlock(header.Parsed);
    }

    /// <summary>
    /// Decrypts the age file, binary or armored, that <paramref name="writeCiphertext"/> writes to
    /// the stream it is given, writing the plaintext to <paramref name="plaintext"/> a chunk at a
    /// time as each authenticates: for a download or anything else that writes its output to a
    /// stream.
    /// </summary>
    /// <remarks>
    /// The plaintext is complete when this returns. Until then what has been written is
    /// unconfirmed, since a file cut short is found out only at its end. If
    /// <paramref name="writeCiphertext"/> throws, this throws the same exception. Disposing the
    /// stream does nothing.
    /// </remarks>
    /// <param name="writeCiphertext">Writes the age file, all of it, before it returns.</param>
    /// <param name="plaintext">Where the plaintext is written.</param>
    /// <param name="options">Whether to require armor, and limits on the header and the armor.</param>
    /// <exception cref="NoIdentityMatchException">No identity opened any stanza. <see cref="NoIdentityMatchException.IsIncorrectPassphrase"/> says whether it is the file's passphrase that is wrong.</exception>
    /// <exception cref="AgeIncorrectPassphraseException">A protected key among the identities was given a wrong passphrase.</exception>
    /// <exception cref="AgeException">The file is malformed, cut short, or failed authentication.</exception>
    /// <exception cref="InvalidOperationException"><paramref name="writeCiphertext"/> did not wait for one of its writes.</exception>
    public void Decrypt(Action<Stream> writeCiphertext, Stream plaintext, AgeDecryptOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(writeCiphertext);

        NewWriter(plaintext, options).Receive(writeCiphertext);
    }

    /// <summary>
    /// The asynchronous <see cref="Decrypt(Action{Stream}, Stream, AgeDecryptOptions?)"/>:
    /// <paramref name="writeCiphertext"/> is given <paramref name="cancellationToken"/> too, and
    /// the plaintext is complete when the returned task is.
    /// </summary>
    /// <remarks>
    /// Unwrapping the file key happens in the write that completes the header, synchronously, and
    /// <paramref name="cancellationToken"/> does not interrupt it, as in
    /// <see cref="DecryptAsync(Stream, Stream, AgeDecryptOptions?, CancellationToken)"/>.
    /// </remarks>
    /// <exception cref="NoIdentityMatchException">No identity opened any stanza. <see cref="NoIdentityMatchException.IsIncorrectPassphrase"/> says whether it is the file's passphrase that is wrong.</exception>
    /// <exception cref="AgeIncorrectPassphraseException">A protected key among the identities was given a wrong passphrase.</exception>
    /// <exception cref="AgeException">The file is malformed, cut short, or failed authentication.</exception>
    /// <exception cref="InvalidOperationException"><paramref name="writeCiphertext"/> did not wait for one of its writes.</exception>
    public async Task DecryptAsync(Func<Stream, CancellationToken, Task> writeCiphertext, Stream plaintext, AgeDecryptOptions? options = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(writeCiphertext);

        await NewWriter(plaintext, options).ReceiveAsync(writeCiphertext, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Not for calling: it makes passing an async function to <c>Decrypt</c>, which would not wait for it, an error.</summary>
    [EditorBrowsable(EditorBrowsableState.Never)]
    [Obsolete("Pass an async function to DecryptAsync and await it.", error: true)]
    [OverloadResolutionPriority(1)] // An async lambda fits the next one too, and would be called ambiguous.
    public void Decrypt(Func<Stream, Task> writeCiphertext, Stream plaintext, AgeDecryptOptions? options = null) =>
        throw new NotSupportedException();

    /// <inheritdoc cref="Decrypt(Func{Stream, Task}, Stream, AgeDecryptOptions?)"/>
    [EditorBrowsable(EditorBrowsableState.Never)]
    [Obsolete("Pass an async function to DecryptAsync and await it.", error: true)]
    public void Decrypt(Func<Stream, ValueTask> writeCiphertext, Stream plaintext, AgeDecryptOptions? options = null) =>
        throw new NotSupportedException();

    private DecryptWriterStream NewWriter(Stream plaintext, AgeDecryptOptions? options)
    {
        ArgumentNullException.ThrowIfNull(plaintext);
        ObjectDisposedException.ThrowIf(_disposed, this);

        return new DecryptWriterStream(plaintext, this, options ?? AgeDecryptOptions.Default);
    }

    /// <summary>
    /// Decrypts a file whose header and payload are kept apart, the inverse of
    /// <see cref="Recipients.EncryptDetached"/>.
    /// </summary>
    /// <exception cref="ArgumentException"><paramref name="options"/> requires armor, which a detached header never has.</exception>
    /// <exception cref="NoIdentityMatchException">No identity opened any stanza. <see cref="NoIdentityMatchException.IsIncorrectPassphrase"/> says whether it is the file's passphrase that is wrong.</exception>
    /// <exception cref="AgeIncorrectPassphraseException">A protected key among the identities was given a wrong passphrase.</exception>
    /// <exception cref="AgeException">The header or payload is malformed, or failed authentication.</exception>
    public void DecryptDetached(Stream header, Stream payload, Stream plaintext, AgeDecryptOptions? options = null)
    {
        options = DetachedOptions(header, payload, plaintext, options);

        var reader = new HeaderReader(header, options);
        using var fileKey = Unlock(ParseHeader(reader));

        var nonce = new byte[StreamEncryption.PayloadNonceSize];
        var nonceRead = payload.ReadAtLeast(nonce, nonce.Length, throwOnEndOfStream: false);

        using var stream = new DecryptStream(DerivePayloadKey(fileKey, nonce, nonceRead), payload, ownsStream: false);
        stream.CopyTo(plaintext);
        plaintext.EnsureMaterialized();
    }

    /// <summary>The asynchronous <see cref="DecryptDetached"/>.</summary>
    /// <exception cref="ArgumentException"><paramref name="options"/> requires armor, which a detached header never has.</exception>
    /// <exception cref="NoIdentityMatchException">No identity opened any stanza. <see cref="NoIdentityMatchException.IsIncorrectPassphrase"/> says whether it is the file's passphrase that is wrong.</exception>
    /// <exception cref="AgeIncorrectPassphraseException">A protected key among the identities was given a wrong passphrase.</exception>
    /// <exception cref="AgeException">The header or payload is malformed, or failed authentication.</exception>
    public async Task DecryptDetachedAsync(Stream header, Stream payload, Stream plaintext, AgeDecryptOptions? options = null, CancellationToken cancellationToken = default)
    {
        options = DetachedOptions(header, payload, plaintext, options);

        var reader = new HeaderReader(header, options);
        await reader.PrefillAsync(cancellationToken).ConfigureAwait(false);
        var parsed = ParseHeader(reader);

        var nonce = new byte[StreamEncryption.PayloadNonceSize];
        var nonceRead = await payload.ReadAtLeastAsync(nonce, nonce.Length, throwOnEndOfStream: false, cancellationToken).ConfigureAwait(false);

        PayloadKey payloadKey;
        using (var fileKey = Unlock(parsed))
            payloadKey = DerivePayloadKey(fileKey, nonce, nonceRead);

        var stream = new DecryptStream(payloadKey, payload, ownsStream: false);

        await using (stream.ConfigureAwait(false))
        {
            await stream.CopyToAsync(plaintext, cancellationToken).ConfigureAwait(false);
            await plaintext.EnsureMaterializedAsync(cancellationToken).ConfigureAwait(false);
        }
    }

    private AgeDecryptOptions DetachedOptions(Stream header, Stream payload, Stream plaintext, AgeDecryptOptions? options)
    {
        ArgumentNullException.ThrowIfNull(header);
        ArgumentNullException.ThrowIfNull(payload);
        ArgumentNullException.ThrowIfNull(plaintext);
        ObjectDisposedException.ThrowIf(_disposed, this);

        options ??= AgeDecryptOptions.Default;

        return options.RequireArmor
            ? throw new ArgumentException("a detached header is never armored, so armor cannot be required", nameof(options))
            : options;
    }

    /// <summary>Disposes the identities the set parsed; identities passed in are left alone.</summary>
    public void Dispose()
    {
        if (_disposed)
            return;

        _disposed = true;

        if (_ownsMembers)
        {
            foreach (var identity in _members)
                identity.Dispose();
        }
    }

    /// <summary>
    /// The file key, from the first identity in the trying order that opens a stanza, with the
    /// header's MAC verified under it.
    /// </summary>
    /// <exception cref="NoIdentityMatchException">No identity opened any stanza. <see cref="NoIdentityMatchException.IsIncorrectPassphrase"/> says whether it is the file's passphrase that is wrong.</exception>
    /// <exception cref="AgeIncorrectPassphraseException">A protected key among the identities was given a wrong passphrase.</exception>
    /// <exception cref="AgeAuthenticationException">The header failed authentication.</exception>
    internal FileKey Unlock(Header header) => Unlock(header, _tryOrder);

    /// <inheritdoc cref="Unlock(Header)"/>
    internal static FileKey Unlock(Header header, IIdentity[] tryOrder)
    {
        RequirePassphraseAlone(header.Stanzas);

        var owned = FileKey.UnwrapFrom(header.Stanzas, tryOrder) ?? throw IdentityMismatches.For(header.Stanzas, tryOrder);

        // From here a throw disposes the key rather than abandons it. VerifyMac failing is
        // routine: a tampered or corrupted header.
        try
        {
            header.VerifyMac(owned.Bytes);
            return owned;
        }
        catch
        {
            owned.Dispose();
            throw;
        }
    }

    /// <summary>A file that is encrypted to a passphrase is encrypted to nothing else (age.md).</summary>
    /// <exception cref="AgeFormatException">It is encrypted to something else too.</exception>
    internal static void RequirePassphraseAlone(IReadOnlyList<Stanza> stanzas)
    {
        if (stanzas.Count > 1 && stanzas.Any(s => s.Type == "scrypt"))
            throw new AgeFormatException("scrypt stanza must be the only stanza in the header");
    }

    /// <summary>The identities in the order they are tried; see the remarks on <see cref="Identities"/>.</summary>
    internal static IIdentity[] TryOrder(ReadOnlySpan<IIdentity> identities) =>
        new Identities(identities)._tryOrder;

    /// <summary>The payload key, from the file key and the payload nonce, once all of it was read.</summary>
    internal static PayloadKey DerivePayloadKey(FileKey fileKey, byte[] nonce, int nonceRead) =>
        nonceRead == nonce.Length
            ? PayloadKey.Derive(fileKey, nonce)
            // A payload cut off in its nonce is a truncated payload, as one cut off in a chunk is.
            : throw new AgeAuthenticationException($"expected {nonce.Length}-byte payload nonce, got {nonceRead} bytes");

    internal static Header ParseHeader(HeaderReader reader)
    {
        try
        {
            return Header.Parse(reader);
        }
        catch (FormatException ex)
        {
            throw new AgeFormatException($"header parse error: {ex.Message}", ex);
        }
    }
}
