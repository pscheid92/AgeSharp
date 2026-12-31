using System.Collections;
using System.ComponentModel;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using AgeSharp.Format.Armor;
using AgeSharp.Format.Headers;
using AgeSharp.Internal;
using AgeSharp.Ssh.Keys;
using AgeSharp.Streaming;
using Org.BouncyCastle.Crypto.Parameters;

namespace AgeSharp;

/// <summary>
/// The recipients a file is encrypted to: every one of them can decrypt it. A set is fixed once
/// built, and encrypting to it wraps one fresh file key for each member.
/// </summary>
/// <example>
/// <code>
/// var to = new Recipients(alice, bob);
/// to.Encrypt(plaintext, ciphertext, new AgeEncryptOptions { Armor = true });
///
/// var team = Recipients.Parse(File.ReadAllText("recipients.txt"));
/// byte[] sealedBytes = team.Encrypt(secret);
/// </code>
/// </example>
/// <remarks>
/// Building a set checks what can be checked without a file key: it is not empty, holds no
/// null, and a passphrase is not mixed with anything else. The security labels a recipient
/// declares (post-quantum, a plugin's own) come with its stanzas, so they are compared when
/// encrypting, and a mix is refused before anything is written. So is a set that writes more
/// stanzas than a header holds (1024, as in go-age): by default no implementation would read
/// the file.
/// <para>
/// The two kinds of refusal are told apart by type. Misusing the .NET API (no recipients, a
/// null one) is an <see cref="ArgumentException"/>; breaking one of age's own rules (a
/// passphrase not alone or empty, recipients whose labels differ, too many stanzas) is an
/// <see cref="AgeException"/>, as go-age returns an error for it.
/// </para>
/// <para>
/// Encrypting does not dispose the streams it is given, nor the recipients. It reads the plaintext
/// from its stream's position to the end.
/// </para>
/// <para>
/// Several threads can encrypt to one set at the same time, each with its own streams, as long as
/// any recipient type and plugin callbacks of your own allow it.
/// </para>
/// <para>
/// When encrypting fails or is cancelled, what has been written stays, an unfinished file that fails
/// to decrypt. An exception that a stream or a recipient of your own throws reaches the caller
/// unchanged.
/// </para>
/// </remarks>
public sealed class Recipients : IReadOnlyList<IRecipient>
{
    private readonly IRecipient[] _members;

    /// <summary>A set of the given recipients, in the order given.</summary>
    /// <exception cref="ArgumentException">No recipient was given, or one is null.</exception>
    /// <exception cref="AgeException">A passphrase recipient was combined with others.</exception>
    public Recipients(params ReadOnlySpan<IRecipient> recipients)
    {
        ArgumentException.ThrowIfEmpty(recipients, "recipient");

        foreach (var recipient in recipients)
        {
            if (recipient is null)
                throw new ArgumentException("a recipient is null", nameof(recipients));

            // A scrypt stanza must be the only stanza in the header, as decryption requires.
            if (recipient is Passphrase && recipients.Length > 1)
                throw new AgeException(PassphraseNotAlone);
        }

        _members = recipients.ToArray();
    }

    /// <inheritdoc cref="Recipients(ReadOnlySpan{IRecipient})"/>
    public Recipients(IEnumerable<IRecipient> recipients)
        : this([.. recipients ?? throw new ArgumentNullException(nameof(recipients))])
    {
    }

    private const string PassphraseNotAlone = "a passphrase (scrypt) recipient must be the only recipient";

    /// <summary>The number of recipients.</summary>
    public int Count => _members.Length;

    /// <summary>The recipient at <paramref name="index"/>, in the order the set was built.</summary>
    public IRecipient this[int index] => _members[index];

    /// <inheritdoc/>
    public IEnumerator<IRecipient> GetEnumerator() => ((IEnumerable<IRecipient>)_members).GetEnumerator();

    IEnumerator IEnumerable.GetEnumerator() => GetEnumerator();

    /// <summary>
    /// Parses a recipients file: one recipient per line, of any type <see cref="ParseOne"/>
    /// accepts. Empty lines and lines starting with <c>#</c> are skipped; LF and CRLF line
    /// endings are both accepted.
    /// </summary>
    /// <remarks>
    /// <para>
    /// A plugin's recipient (<c>age1name1…</c>) is refused unless <paramref name="plugins"/> is
    /// given: encrypting to it runs the program <c>age-plugin-name</c>, and who wrote the file
    /// chose the name. go-age's library reads none here either.
    /// </para>
    /// <para>
    /// A line that is no recipient is named by its number, never by its content, as an identity
    /// file's is and as go-age does: such a line is often a secret key pasted into the wrong
    /// file, and messages end up in logs. The error does say that it is a secret key.
    /// </para>
    /// <para>
    /// An SSH public key must start its line, as go-age's command requires: a line of an
    /// <c>authorized_keys</c> file with options in front of the key is refused.
    /// </para>
    /// </remarks>
    /// <param name="text">The file's contents.</param>
    /// <param name="plugins">Allows plugin recipients, and lets the plugins talk to the user.</param>
    /// <exception cref="FormatException">
    /// A line is not a recipient, or a plugin's without <paramref name="plugins"/>, naming the
    /// line; or the file has none.
    /// </exception>
    public static Recipients Parse(string text, IPluginCallbacks? plugins = null) =>
        ParseFile(text, line => ParseAllowed(line, plugins));

    /// <summary>
    /// Parses a recipients file whose recipients must all be post-quantum <c>age1pq1…</c> keys
    /// (<see cref="MlKem768X25519Recipient"/>). The file's syntax is <see cref="Parse"/>'s.
    /// </summary>
    /// <remarks>
    /// As go-age's <c>ParsePostQuantumRecipients</c> (since v1.4.0), for a file that a quantum
    /// computer must not be able to open: a classical recipient in it is refused when the file is
    /// read, not when encrypting. Like go-age's, it reads no other type: a tagged post-quantum
    /// <c>age1tagpq1…</c> recipient, or a plugin recipient, is refused too. Build a set with those
    /// with the constructor, or with <see cref="Parse"/> (which must be told to allow plugins);
    /// labels are then checked when encrypting.
    /// </remarks>
    /// <param name="text">The file's contents.</param>
    /// <exception cref="FormatException">
    /// A line is not a recipient, or not a post-quantum one, naming the line; or the file has none.
    /// </exception>
    public static Recipients ParsePostQuantum(string text) =>
        ParseFile(text, ParsePostQuantumOne);

    // A line of a post-quantum recipients file: null when it is a secret key, which ParseFile says.
    private static IRecipient? ParsePostQuantumOne(string line) =>
        ParseKnown(line, plugins: null) switch
        {
            null when KeyText.HoldsASecretKey(line) => null,
            null => throw new FormatException("unrecognized recipient: a post-quantum recipient starts with age1pq1"),
            MlKem768X25519Recipient recipient => recipient,
            MlKem768P256TagRecipient => throw new FormatException(
                "only age1pq1 recipients are read here, as go-age's ParsePostQuantumRecipients reads them; " +
                "read a file with age1tagpq1 recipients with Recipients.Parse"),
            _ => throw new FormatException("recipient is not post-quantum"),
        };

    private static Recipients ParseFile(string text, Func<string, IRecipient?> parseLine)
    {
        ArgumentNullException.ThrowIfNull(text);

        var parsed = new List<IRecipient>();
        var lineNumber = 0;

        foreach (var raw in text.Split('\n'))
        {
            lineNumber++;

            // One CR belongs to the line's end, as in go-age (Go's bufio.ScanLines), and no more.
            var line = raw.EndsWith('\r') ? raw[..^1] : raw;

            if (line.Length == 0 || line.StartsWith('#'))
                continue;

            IRecipient? recipient;

            try
            {
                recipient = parseLine(line);
            }
            catch (FormatException ex)
            {
                throw new FormatException($"recipients file, line {lineNumber}: {ex.Message}", ex);
            }

            parsed.Add(recipient ?? throw new FormatException(
                $"recipients file, line {lineNumber}: unrecognized recipient: {KeyText.NotARecipientLine(line)}"));
        }

        if (parsed.Count == 0)
            throw new FormatException("recipients file has no recipients");

        // A file holds no passphrase, so nothing here can mix one with others.
        return new Recipients(parsed);
    }

    /// <summary>
    /// Parses one recipient of any type: X25519 (<c>age1…</c>), ML-KEM-768-X25519
    /// (<c>age1pq1…</c>), the two tagged types (<c>age1tag1…</c>, <c>age1tagpq1…</c>), an SSH
    /// public key (<c>ssh-ed25519 AAAA…</c> or <c>ssh-rsa AAAA…</c>, with or without a comment), or, where
    /// <paramref name="plugins"/> is given, a plugin's (<c>age1name1…</c>).
    /// </summary>
    /// <remarks>
    /// Encrypting to a plugin's recipient runs the program <c>age-plugin-name</c>, and whoever gave
    /// you the recipient chose the name, so a caller that wants plugins has to say so.
    /// <para>
    /// An SSH key with <c>authorized_keys</c> options in front of it is refused, as go-age's command
    /// refuses it; <see cref="SshEd25519Recipient.Parse"/> and <see cref="SshRsaRecipient.Parse"/>
    /// read such a line.
    /// </para>
    /// <para>
    /// The error for text that is no recipient does not repeat it, as it can be part of a secret key.
    /// </para>
    /// </remarks>
    /// <param name="s">The recipient's text form.</param>
    /// <param name="plugins">Allows a plugin's recipient, and lets the plugin talk to the user.</param>
    /// <exception cref="FormatException">The text is not a recipient of a known type, or it is a plugin's and <paramref name="plugins"/> is null.</exception>
    public static IRecipient ParseOne(string s, IPluginCallbacks? plugins = null)
    {
        ArgumentNullException.ThrowIfNull(s);

        if (ParseAllowed(s, plugins) is { } recipient)
            return recipient;

        var why = KeyText.NotARecipient(s);
        throw new FormatException($"unrecognized recipient: {(why.Length > 0 ? why : KeyText.NotARecipientLine(s))}");
    }

    // As ParseKnown, but a plugin's recipient only for a caller that allows plugins. Parsed all the
    // same, so that one with a typing error is refused for that.
    private static IRecipient? ParseAllowed(string s, IPluginCallbacks? plugins)
    {
        var recipient = ParseKnown(s, plugins);

        return recipient is PluginRecipient plugin && plugins is null
            ? throw new FormatException(
                $"this is a plugin recipient, and encrypting to it runs a program (age-plugin-{UntrustedText.Escape(plugin.PluginName)}): " +
                "pass an IPluginCallbacks to allow that, or read it with PluginRecipient.Parse")
            : recipient;
    }

    // The recipient, or null when the text is of no known type. Null rather than an exception,
    // so that each caller words its own: one that names the text, or one that must not.
    private static IRecipient? ParseKnown(string s, IPluginCallbacks? plugins)
    {
        // Dispatch on the true bech32 HRP — everything before the LAST '1' (BIP-173), since
        // data never contains '1'. String prefixes are ambiguous here: 'p' and 'q' are data
        // characters, so an X25519 recipient's data can itself start with "pq" ("age1pq...").
        var sep = s.LastIndexOf('1');
        var hrp = sep > 0 ? s[..sep] : "";

        return hrp switch
        {
            "age" => X25519Recipient.Parse(s),
            "age1pq" => MlKem768X25519Recipient.Parse(s),
            "age1tag" => P256TagRecipient.Parse(s),
            "age1tagpq" => MlKem768P256TagRecipient.Parse(s),
            _ when hrp.StartsWith("age1", StringComparison.Ordinal) => new PluginRecipient(s, plugins),
            _ when s.StartsWith("ssh-", StringComparison.Ordinal) => ParseSsh(s),
            _ => null,
        };
    }

    /// <summary>An SSH recipient from an <c>authorized_keys</c> line, Ed25519 or RSA.</summary>
    internal static IRecipient ParseSsh(string authorizedKeys)
    {
        // ParsePublicKey refuses every type but these two.
        var (_, wireBytes, publicKey) = SshKeyParser.ParsePublicKey(authorizedKeys);

        return publicKey is Ed25519PublicKeyParameters ed25519
            ? SshEd25519Recipient.From(wireBytes, ed25519)
            : SshRsaRecipient.From(wireBytes, (RsaKeyParameters)publicKey);
    }

    /// <summary>Encrypts <paramref name="plaintext"/>, writing the age file to <paramref name="ciphertext"/>.</summary>
    /// <param name="plaintext">Read once, start to end.</param>
    /// <param name="ciphertext">Where the file is written.</param>
    /// <param name="options">Whether to armor; binary by default.</param>
    /// <exception cref="AgeException">The passphrase is empty, the recipients declare different security labels, or they write more stanzas than a header holds (1024).</exception>
    public void Encrypt(Stream plaintext, Stream ciphertext, AgeEncryptOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(ciphertext);

        using var stream = EncryptReader(plaintext, options);
        stream.CopyTo(ciphertext);
    }

    /// <summary>
    /// Encrypts <paramref name="plaintext"/> into a new array: the convenience for small values
    /// such as secrets or database fields.
    /// </summary>
    /// <remarks>The copy of the plaintext this makes on the way in is cleared before returning.</remarks>
    /// <exception cref="AgeException">The passphrase is empty, the recipients declare different security labels, or they write more stanzas than a header holds (1024).</exception>
    public byte[] Encrypt(ReadOnlySpan<byte> plaintext, AgeEncryptOptions? options = null)
    {
        var copy = plaintext.ToArray();

        try
        {
            using var output = new MemoryStream();
            Encrypt(new MemoryStream(copy), output, options);
            return output.ToArray();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(copy);
        }
    }

    /// <summary>
    /// Encrypts <paramref name="plaintext"/> asynchronously, writing the age file to
    /// <paramref name="ciphertext"/>. Every read and write on the two streams is asynchronous.
    /// </summary>
    /// <remarks>
    /// Wrapping the file key happens before the first read, synchronously, and
    /// <paramref name="cancellationToken"/> does not interrupt it: a passphrase takes most of a
    /// second, and a plugin as long as it needs.
    /// </remarks>
    /// <exception cref="AgeException">The passphrase is empty, the recipients declare different security labels, or they write more stanzas than a header holds (1024).</exception>
    public async Task EncryptAsync(Stream plaintext, Stream ciphertext, AgeEncryptOptions? options = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(ciphertext);

        var stream = EncryptReader(plaintext, options);

        await using (stream.ConfigureAwait(false))
            await stream.CopyToAsync(ciphertext, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// A stream that produces the age file as it is read. The file key is wrapped and the header
    /// written before this returns; the payload is encrypted a chunk at a time as it is read,
    /// synchronously or asynchronously. Dispose it when done; that leaves
    /// <paramref name="plaintext"/> open.
    /// </summary>
    /// <remarks>
    /// One read at a time: another one begun meanwhile is an <see cref="InvalidOperationException"/>.
    /// A read that you no longer wait for still runs. To end it, cancel it.
    /// </remarks>
    /// <exception cref="AgeException">The passphrase is empty, the recipients declare different security labels, or they write more stanzas than a header holds (1024).</exception>
    public Stream EncryptReader(Stream plaintext, AgeEncryptOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(plaintext);
        options ??= AgeEncryptOptions.Default;

        using var fileKey = FileKey.Fresh();

        using var headerBytes = new MemoryStream();
        BuildHeader(fileKey.Bytes).WriteTo(headerBytes, fileKey.Bytes);

        var (nonce, payloadKey) = NewPayloadKey(fileKey);
        var binary = new EncryptStream(headerBytes.ToArray(), nonce, payloadKey, plaintext);
        return options.Armor ? new ArmorStream(binary) : binary;
    }

    /// <summary>
    /// Encrypts what <paramref name="writePlaintext"/> writes to the stream it is given, writing
    /// the age file to <paramref name="ciphertext"/> as it goes: for a serializer, an archive or
    /// anything else that writes its output to a stream.
    /// </summary>
    /// <remarks>
    /// The file is complete when this returns. If <paramref name="writePlaintext"/> throws, this
    /// throws the same exception and leaves the file unfinished, so that decrypting it fails.
    /// Disposing the stream does nothing, so a <c>StreamWriter</c> or <c>GZipStream</c> on top
    /// needs no <c>leaveOpen</c>.
    /// </remarks>
    /// <param name="writePlaintext">Writes the plaintext, all of it, before it returns.</param>
    /// <param name="ciphertext">Where the file is written.</param>
    /// <param name="options">Whether to armor; binary by default.</param>
    /// <exception cref="AgeException">The passphrase is empty, the recipients declare different security labels, or they write more stanzas than a header holds (1024).</exception>
    /// <exception cref="InvalidOperationException"><paramref name="writePlaintext"/> did not wait for one of its writes.</exception>
    public void Encrypt(Action<Stream> writePlaintext, Stream ciphertext, AgeEncryptOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(writePlaintext);

        NewWriter(ciphertext, options).Receive(writePlaintext);
    }

    /// <summary>
    /// The asynchronous <see cref="Encrypt(Action{Stream}, Stream, AgeEncryptOptions?)"/>:
    /// <paramref name="writePlaintext"/> is given <paramref name="cancellationToken"/> too, and
    /// the file is complete when the returned task is.
    /// </summary>
    /// <remarks>
    /// Wrapping the file key happens before <paramref name="writePlaintext"/> is called,
    /// synchronously, and <paramref name="cancellationToken"/> does not interrupt it: a passphrase
    /// takes most of a second, and a plugin as long as it needs.
    /// </remarks>
    /// <exception cref="AgeException">The passphrase is empty, the recipients declare different security labels, or they write more stanzas than a header holds (1024).</exception>
    /// <exception cref="InvalidOperationException"><paramref name="writePlaintext"/> did not wait for one of its writes.</exception>
    public async Task EncryptAsync(Func<Stream, CancellationToken, Task> writePlaintext, Stream ciphertext, AgeEncryptOptions? options = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(writePlaintext);

        await NewWriter(ciphertext, options).ReceiveAsync(writePlaintext, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Not for calling: it makes passing an async function to <c>Encrypt</c>, which would not wait for it, an error.</summary>
    [EditorBrowsable(EditorBrowsableState.Never)]
    [Obsolete("Pass an async function to EncryptAsync and await it.", error: true)]
    [OverloadResolutionPriority(1)] // An async lambda fits the next one too, and would be called ambiguous.
    public void Encrypt(Func<Stream, Task> writePlaintext, Stream ciphertext, AgeEncryptOptions? options = null) =>
        throw new NotSupportedException();

    /// <inheritdoc cref="Encrypt(Func{Stream, Task}, Stream, AgeEncryptOptions?)"/>
    [EditorBrowsable(EditorBrowsableState.Never)]
    [Obsolete("Pass an async function to EncryptAsync and await it.", error: true)]
    public void Encrypt(Func<Stream, ValueTask> writePlaintext, Stream ciphertext, AgeEncryptOptions? options = null) =>
        throw new NotSupportedException();

    private EncryptWriterStream NewWriter(Stream ciphertext, AgeEncryptOptions? options)
    {
        ArgumentNullException.ThrowIfNull(ciphertext);
        options ??= AgeEncryptOptions.Default;

        using var fileKey = FileKey.Fresh();

        using var headerBytes = new MemoryStream();
        BuildHeader(fileKey.Bytes).WriteTo(headerBytes, fileKey.Bytes);

        var (nonce, payloadKey) = NewPayloadKey(fileKey);
        return new EncryptWriterStream(headerBytes.ToArray(), nonce, payloadKey, ciphertext,
            options.Armor ? new ArmorWriterStream(ciphertext) : null);
    }

    /// <summary>
    /// Encrypts <paramref name="plaintext"/>, writing the header to <paramref name="header"/> and
    /// the payload to <paramref name="payload"/>, for when the two are kept apart (a metadata
    /// store and a blob store, say).
    /// </summary>
    /// <remarks>
    /// Takes no options: armor wraps a whole age file, which a detached header and payload are
    /// not.
    /// </remarks>
    /// <exception cref="AgeException">The passphrase is empty, the recipients declare different security labels, or they write more stanzas than a header holds (1024).</exception>
    public void EncryptDetached(Stream plaintext, Stream header, Stream payload)
    {
        ArgumentNullException.ThrowIfNull(plaintext);
        ArgumentNullException.ThrowIfNull(header);
        ArgumentNullException.ThrowIfNull(payload);

        using var fileKey = FileKey.Fresh();
        BuildHeader(fileKey.Bytes).WriteTo(header, fileKey.Bytes);

        var (nonce, payloadKey) = NewPayloadKey(fileKey);
        using var stream = new EncryptStream([], nonce, payloadKey, plaintext);
        stream.CopyTo(payload);
    }

    /// <summary>The asynchronous form of <see cref="EncryptDetached"/>.</summary>
    /// <exception cref="AgeException">The passphrase is empty, the recipients declare different security labels, or they write more stanzas than a header holds (1024).</exception>
    public async Task EncryptDetachedAsync(Stream plaintext, Stream header, Stream payload, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(plaintext);
        ArgumentNullException.ThrowIfNull(header);
        ArgumentNullException.ThrowIfNull(payload);

        byte[] headerBytes;
        EncryptStream stream;

        // The key is cleared before the first await, so no continuation holds it.
        using (var fileKey = FileKey.Fresh())
        {
            using var buffer = new MemoryStream();
            BuildHeader(fileKey.Bytes).WriteTo(buffer, fileKey.Bytes);
            headerBytes = buffer.ToArray();
            var (nonce, payloadKey) = NewPayloadKey(fileKey);
            stream = new EncryptStream([], nonce, payloadKey, plaintext);
        }

        await using (stream.ConfigureAwait(false))
        {
            await header.WriteAsync(headerBytes, cancellationToken).ConfigureAwait(false);
            await stream.CopyToAsync(payload, cancellationToken).ConfigureAwait(false);
        }
    }

    // A fresh nonce, and the payload key derived from it. The stream that is handed the key owns
    // it, and disposes it when disposed.
    private static (byte[] Nonce, PayloadKey Key) NewPayloadKey(FileKey fileKey)
    {
        var nonce = new byte[StreamEncryption.PayloadNonceSize];
        RandomNumberGenerator.Fill(nonce);
        return (nonce, PayloadKey.Derive(fileKey, nonce));
    }

    /// <summary>
    /// Wraps <paramref name="fileKey"/> for every member and returns the resulting header.
    /// </summary>
    /// <remarks>
    /// Takes the file key rather than creating one, so that whoever created it also holds the
    /// only <c>using</c> that clears it. When this returned the key as well, a caller reading
    /// its own method could not tell whether a throw in here leaked — the guarantee lived in
    /// another method's <c>catch</c>. That non-locality is how S9 happened. Nothing here owns
    /// the key, so nothing here has to remember to clear it.
    /// </remarks>
    private Header BuildHeader(ReadOnlySpan<byte> fileKey)
    {
        // A header holds so many stanzas and no more: go-age reads no more and, since v1.4.0,
        // writes no more. Each recipient writes at least one, so their number alone can settle
        // it, before any of them is asked to wrap: a plugin is not started for a file that
        // will not be written.
        if (_members.Length > AgeLimits.MaxRecipientStanzas)
            throw new AgeException($"too many recipients: {_members.Length}, and a header holds at most {AgeLimits.MaxRecipientStanzas} recipient stanzas");

        var header = new Header();
        string[]? firstLabels = null;

        foreach (var recipient in _members)
        {
            var (stanzas, labels) = recipient is IRecipientWithLabels labelled
                ? labelled.WrapWithLabels(fileKey)
                : new LabelledStanzas(recipient.Wrap(fileKey), []);

            // A header without this recipient's stanza would leave out a recipient the caller
            // named, which is not something to do silently. Null (a default LabelledStanzas, or
            // a custom Wrap returning null) is the same mistake.
            if (stanzas is null || stanzas.Count == 0)
                throw new AgeException($"recipient {recipient.GetType().Name} produced no stanzas");

            if (stanzas.Any(stanza => stanza is null))
                throw new AgeException($"recipient {recipient.GetType().Name} produced a null stanza");

            // age-plugin.md:227: every stanza wrapping one file key must carry exactly the same
            // label set. Agreeing with the first recipient's set implies agreeing pairwise. Compared
            // in order, as go-age compares them, so a label given twice is not the same as given once.
            string[] sortedLabels = [.. (labels ?? []).Order(StringComparer.Ordinal)];

            if (firstLabels is null)
                firstLabels = sortedLabels;
            else if (!firstLabels.SequenceEqual(sortedLabels, StringComparer.Ordinal))
                throw new AgeException(IncompatibleLabels(_members[0], firstLabels, recipient, sortedLabels));

            header.Stanzas.AddRange(stanzas);

            // A recipient may write several stanzas, as a plugin may, so this is known only now.
            if (header.Stanzas.Count > AgeLimits.MaxRecipientStanzas)
                throw new AgeException($"too many recipient stanzas: a header holds at most {AgeLimits.MaxRecipientStanzas}");
        }

        // Checked again after wrapping, for a custom recipient that writes a scrypt stanza, or
        // a plugin that answers with one alongside others.
        if (header.Stanzas.Count > 1 && header.Stanzas.Any(s => s.Type == "scrypt"))
            throw new AgeException(PassphraseNotAlone);

        return header;
    }

    /// <summary>
    /// Explains a label mismatch between two recipients, naming the consequence when post-quantum
    /// security is what was lost. "Different security labels" is accurate but leaves the user to
    /// work out the cost.
    /// </summary>
    private static string IncompatibleLabels(IRecipient a, string[] labelsOfA, IRecipient b, string[] labelsOfB)
    {
        const string postQuantum = "postquantum";

        if (labelsOfA.Contains(postQuantum) != labelsOfB.Contains(postQuantum))
        {
            var (safe, classical) = labelsOfA.Contains(postQuantum) ? (a, b) : (b, a);

            return $"cannot mix post-quantum and classical recipients ({KeyText.Describe(safe)} and {KeyText.Describe(classical)}): "
                 + "the file would be readable by a quantum computer, so the post-quantum recipient buys nothing";
        }

        return "cannot mix recipients with different security labels: "
             + $"{KeyText.Describe(a)} ({Listed(labelsOfA)}) and {KeyText.Describe(b)} ({Listed(labelsOfB)})";

        static string Listed(string[] labels) =>
            labels.Length == 0 ? "none" : string.Join(", ", labels.Select(l => $"\"{l}\""));
    }
}
