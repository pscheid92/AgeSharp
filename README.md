# AgeSharp

[![NuGet](https://img.shields.io/nuget/v/AgeSharp)](https://www.nuget.org/packages/AgeSharp)
[![codecov](https://codecov.io/gh/pscheid92/AgeSharp/graph/badge.svg?token=QNXDXPJU8Q)](https://codecov.io/gh/pscheid92/AgeSharp)

[`AgeSharp`](https://github.com/pscheid92/AgeSharp) is a C# implementation of the
[age](https://age-encryption.org) file encryption format, fully interoperable
with the reference [Go implementation](https://github.com/FiloSottile/age) and
other age-compatible tools.

It depends on [BouncyCastle.Cryptography](https://www.nuget.org/packages/BouncyCastle.Cryptography)
(2.7.0 or later) and [SSH.NET](https://www.nuget.org/packages/SSH.NET), which it uses
to decrypt passphrase-protected SSH keys; both come with the package. It targets .NET 10. A project
that pins an older BouncyCastle gets a NU1605 (package downgrade) error on restore
and needs to raise its pin to 2.7.0.

AgeSharp has not been audited. [SECURITY.md](https://github.com/pscheid92/AgeSharp/blob/main/SECURITY.md)
says what its cryptography is built from and how to report a vulnerability.

## Features

- Every standard recipient type: post-quantum ML-KEM-768-X25519 hybrid keys (`age1pq1…`), X25519,
  passphrases, SSH keys, and hardware keys' tagged recipients (encryption only)
- Files from AgeSharp decrypt with `age` and `rage`, and theirs with AgeSharp
- Streaming, synchronous and asynchronous: a 1 GiB file takes no more memory than a 1 MB one
- Random access to large encrypted files, ASCII armor, detached headers and file keys
- `age-plugin-*` binaries as recipients and identities, and a base for writing your own
- Errors that say what is wrong, and why no key opened a file
- Runs in [Blazor WebAssembly](#blazor-webassembly), with a few exceptions

## Installation

```sh
dotnet add package AgeSharp --prerelease
```

Only previews have been published so far, hence `--prerelease`. On GitHub, this README describes
`main`, whose API can be ahead of the latest package. For the package itself, follow the README on
[its nuget.org page](https://www.nuget.org/packages/AgeSharp).

## Usage

### Encrypt and decrypt

```csharp
using AgeSharp;

using var identity = MlKem768X25519Identity.Generate();   // AGE-SECRET-KEY-PQ-1…
var recipient = identity.Recipient;                          // age1pq1…

using var input = new MemoryStream("Hello, age!"u8.ToArray());
using var encrypted = new MemoryStream();
new Recipients(recipient).Encrypt(input, encrypted);

encrypted.Position = 0;
using var decrypted = new MemoryStream();
new Identities(identity).Decrypt(encrypted, decrypted);
```

### Save and load keys

An identity's `ToSecretString()` gives the secret key as text. A recipient's text is its `ToString()`:

```csharp
using var identity = MlKem768X25519Identity.Generate();

File.WriteAllText("key.txt", identity.ToSecretString() + "\n");      // the secret key: keep it private
File.WriteAllText("recipient.txt", identity.Recipient + "\n");      // the public key: give it to anyone

using var with = Identities.Parse(File.ReadAllText("key.txt"));
var to = Recipients.Parse(File.ReadAllText("recipient.txt"));
```

Never save `identity.ToString()`: so that no log ever holds a secret key, it is only a short
description, and the key could not be recovered from it. The two files are what `age-keygen` writes
and `age -i` and `age -R` read. On Linux and macOS, `File.WriteAllText` lets other users of the computer
read a new file; `FileStreamOptions.UnixCreateMode` creates one that only you can read. To protect the key with a passphrase, see
[Passphrase-protected identity files](#passphrase-protected-identity-files); for a single key or
other kinds of keys, [Parse existing keys](#parse-existing-keys).

To encrypt to the keys of an identity file, such as one `age-keygen` wrote, take their recipients:

```csharp
using System.Linq;

using var identities = Identities.Parse(File.ReadAllText("key.txt"));
var recipients = new Recipients(identities.OfType<IIdentityWithRecipient>().Select(i => i.Recipient));
```

### Encrypt and decrypt files

Plaintext is written as it is verified, a chunk at a time. When a later chunk turns out to be damaged,
`Decrypt` throws, but the output already holds what came before. So decrypt to a temporary file, and
move it into place once `Decrypt` has returned:

```csharp
static void DecryptFile(Identities with, string source, string target)
{
    var partial = target + ".partial";

    try
    {
        using (var input = File.OpenRead(source))
        using (var output = File.Create(partial))
            with.Decrypt(input, output);

        File.Move(partial, target, overwrite: true);
    }
    catch
    {
        File.Delete(partial);
        throw;
    }
}
```

Do the same when you encrypt, with `to.Encrypt(input, output)`. AgeSharp doesn't delete what a failed or
cancelled call has written: here an unfinished file, which fails to decrypt.

### Passphrase encryption

```csharp
using var passphrase = new Passphrase("correct-horse-battery-staple");

using var input = new MemoryStream("Hello, age!"u8.ToArray());
using var encrypted = new MemoryStream();
new Recipients(passphrase).Encrypt(input, encrypted);

encrypted.Position = 0;
using var decrypted = new MemoryStream();
new Identities(passphrase).Decrypt(encrypted, decrypted);
```

The same `Passphrase` encrypts and decrypts, and must be a file's only recipient. It keeps only
a UTF-8 copy, which `Dispose` clears; pass a `ReadOnlySpan<char>`, or UTF-8 bytes to
`Passphrase.FromUtf8`, that you clear yourself where the passphrase is held for long, since a
`string` can't be cleared. Decrypting refuses files that
ask for a work factor above 22, as go-age does; raise it with `MaxWorkFactor`, or lower it for
[files from strangers](#files-from-strangers):

```csharp
using var passphrase = new Passphrase(characters) { MaxWorkFactor = 24 };
```

### ASCII armor

```csharp
new Recipients(recipient).Encrypt(input, encrypted, new AgeEncryptOptions { Armor = true });

// -----BEGIN AGE ENCRYPTED FILE-----
// YWdlLWVuY3J5cHRpb24ub3JnL3YxCi0+IFgyNTUxOSA...
// -----END AGE ENCRYPTED FILE-----
```

Decrypting needs no flag: armor is recognised by reading ahead, so it works on a stream that
cannot seek, such as a pipe or a network stream.

### Multiple recipients

```csharp
using var alice = MlKem768X25519Identity.Generate();
using var bob = MlKem768X25519Identity.Generate();

new Recipients(alice.Recipient, bob.Recipient).Encrypt(input, encrypted);

// Either identity can decrypt
encrypted.Position = 0;
new Identities(bob).Decrypt(encrypted, decrypted);
```

A `Recipients` set is checked once, when it is built: it must not be empty, and a
passphrase can't be combined with other recipients. Recipients that declare different
security labels (post-quantum and classical, say) are refused when encrypting, before
anything is written. The same set can encrypt any number of files.

### Bytes and async

```csharp
var to = new Recipients(recipient);

byte[] sealedValue = to.Encrypt("a secret"u8);                 // small values
await to.EncryptAsync(input, encrypted, cancellationToken: ct); // every read and write is async

using var with = new Identities(identity);
byte[] opened = with.Decrypt(sealedValue);

encrypted.Position = 0;
await with.DecryptAsync(encrypted, decrypted, cancellationToken: ct);

encrypted.Position = 0;                                         // or as a stream to read from
await using var reader = await with.DecryptReaderAsync(encrypted, cancellationToken: ct);
```

### SSH keys

```csharp
var recipient = SshEd25519Recipient.Parse("ssh-ed25519 AAAA...");
var identity = SshEd25519Identity.Parse(File.ReadAllText("/path/to/id_ed25519"));

new Recipients(recipient).Encrypt(input, encrypted);

encrypted.Position = 0;
new Identities(identity).Decrypt(encrypted, decrypted);
```

A passphrase-protected key (OpenSSH format) needs somewhere to get its passphrase
from. It is asked for only when a file addressed to the key is decrypted, and
never for encrypting to the key. Like every passphrase source in AgeSharp, the callback
returns a `char[]`, cleared once used, or null to cancel:

```csharp
using var identity = SshIdentity.Parse(
    File.ReadAllText("/path/to/id_ed25519"),
    passphrase: () => PromptForPassphrase());

IRecipient mine = identity.Recipient;   // known without the passphrase
```

An ssh-rsa key protected in the older PEM format (`BEGIN RSA PRIVATE KEY` with
`Proc-Type: 4,ENCRYPTED`, as `ssh-keygen` wrote before OpenSSH 7.8 and still writes with
`-m PEM`) does not store its public key, so, as with `age`, it needs its `.pub` file
too. The decrypted key must match it:

```csharp
var identity = SshIdentity.Parse(
    File.ReadAllText("/path/to/id_rsa"),
    File.ReadAllText("/path/to/id_rsa.pub"),
    passphrase: () => PromptForPassphrase());
```

Keys encrypted as PKCS#8 (`BEGIN ENCRYPTED PRIVATE KEY`) are not read, as in `age`;
convert them with `ssh-keygen -p`.

### Post-quantum and X25519 keys

The examples above use post-quantum keys (ML-KEM-768 hybridised with X25519, which go-age
calls `HybridIdentity` and `HybridRecipient`), as go-age's `age-keygen` generates by default
from v1.4.0 on: a file encrypted to one stays secret
against a future quantum computer. `age` reads them from v1.3.0 on, and `rage` from 0.13.0 on.
X25519 keys (`age1…`, `AGE-SECRET-KEY-1…`) are smaller and work with every version:

```csharp
using var identity = X25519Identity.Generate();   // AGE-SECRET-KEY-1…
new Recipients(identity.Recipient).Encrypt(input, encrypted);
```

Unless somebody has to read your files with an older version, take post-quantum keys: `age` warns about
files encrypted to the others.

A file is encrypted either to post-quantum recipients only or to classical ones only, SSH keys
included: mixing them would leave the file as weak as its classical recipients, so it is refused. For
people with keys of both kinds, write two files.

### Hardware keys (tagged recipients)

age's tagged recipient types are for keys held on hardware, by plugins that use
this format: `age1tag1…` (P-256) and `age1tagpq1…` (P-256 hybridised with
ML-KEM-768, post-quantum). AgeSharp encrypts to them natively; decrypting is done
by the plugin, through `PluginIdentity`.

- Each stanza carries a tag that lets the hardware recognise it, so anyone who knows
  the public key can tell which files were encrypted to it.
- The stanzas are `p256tagv2` and `mlkem768p256tagv2`, as go-age writes them from
  v1.4.0 on. A plugin has to know them to decrypt: age-plugin-yubikey from v0.6.0
  and age-plugin-se from v0.3.0 do. The legacy `p256tag` and `mlkem768p256tag`
  stanzas are no longer written.
- The change to the age specification that defines these two stanzas is
  [still open](https://github.com/C2SP/C2SP/pull/402), so they could change before it is final.
- Like `age1pq1…`, an `age1tagpq1…` recipient can't be mixed with classical
  recipients in one file: that would void its post-quantum protection.

```csharp
var recipient = P256TagRecipient.Parse("age1tag1...");
new Recipients(recipient).Encrypt(input, encrypted);

// Recipients files read them too
var recipients = Recipients.Parse(File.ReadAllText("recipients.txt"));
```

### Pull-based streaming

Returns a readable `Stream` — header and key setup is eager, payload encryption/decryption is lazy (chunk-by-chunk on `Read()`).

```csharp
// Encrypt: returns a Stream you read ciphertext from
using var encryptedStream = new Recipients(recipient).EncryptReader(plaintext);
encryptedStream.CopyTo(networkStream);

// Decrypt: returns a Stream you read plaintext from
using var decryptedStream = new Identities(identity).DecryptReader(ciphertext);
decryptedStream.CopyTo(outputStream);
```

**Read a decrypted stream to its end before you rely on it.** Only what has been read is verified, so
damage further on, or a file cut short, goes unnoticed until then. Code that reads for you may stop
early: .NET's `TarReader` stops at the archive's end mark, and when the stream can seek, it jumps over
entries you skip. Read the rest yourself:

```csharp
using var plaintext = new Identities(identity).DecryptReader(archive);

TarFile.ExtractToDirectory(plaintext, temporaryFolder, overwriteFiles: false);
plaintext.CopyTo(Stream.Null);                    // throws if the rest is damaged or missing
Directory.Move(temporaryFolder, targetFolder);    // if anything throws, delete temporaryFolder instead
```

To have all of a file verified when you skip parts of it, decrypt it to a file first.

### Push-based streaming

For code that writes to a stream, such as a serializer, an archive or a download. Pass a
function that writes: it is given a `Stream`, and what it writes there is encrypted (or
decrypted) as it goes.

```csharp
// Encrypt: write plaintext, the age file goes to fileStream
await new Recipients(recipient).EncryptAsync(
    (plaintext, ct) => JsonSerializer.SerializeAsync(plaintext, report, cancellationToken: ct),
    fileStream);

// Decrypt: write the age file, the plaintext goes to outputStream
await new Identities(identity).DecryptAsync(response.Content.CopyToAsync, outputStream);
```

When the call returns, the result is complete. If the function throws, the call throws the
same exception and leaves the result unfinished: an age file that ends there fails to decrypt.
Plaintext written before the call returns is unconfirmed, since a truncated file is found out
only at its end.

`Encrypt` and `Decrypt` take a function that is not async.

In all four, dispose a `GZipStream` or `StreamWriter` you put on top before the function returns.
Otherwise the end of its data is missing, and nothing reports it. It needs no `leaveOpen`, since
disposing the stream you were given does nothing.

### Detached headers

Splits the age header and payload into separate streams — useful for storing
the header and payload in different locations.

```csharp
// Encrypt with separate header and payload
new Recipients(recipient).EncryptDetached(input, headerOutput, payloadOutput);

// Decrypt from separate streams
new Identities(identity).DecryptDetached(headerInput, payloadInput, output);
```

### Random-access decryption

When the file is binary and its stream can seek, `DecryptReader` returns a stream that can seek
too: read from any position, and only the chunks a read touches are decrypted. Useful for
encrypted archives, databases and large files.

```csharp
using var file = File.OpenRead("archive.age");
using var plaintext = new Identities(identity).DecryptReader(file);

Console.WriteLine($"Plaintext length: {plaintext.Length}");

plaintext.Seek(50_000, SeekOrigin.Begin);
plaintext.ReadExactly(buffer);
```

- Opening it decrypts the final chunk, so the length is authenticated and a truncated file is
  refused at once.
- A read that fails leaves the position where it was.
- Only the chunks you read, and the final one, are verified.
- The reader moves the file stream's position, so each thread needs its own reader and its own file
  stream.
- Armored files are read front to back, as is any stream that cannot seek: making armor
  seekable would mean decoding the whole file into memory.

### Header inspection

Read the header of an encrypted file without decrypting it. Nothing in it is authenticated: that
takes the file key, so an identity. To decrypt from the same stream afterwards, rewind it first.

```csharp
var header = AgeHeader.Read(stream);    // or await AgeHeader.ReadAsync(stream)

Console.WriteLine($"Stanzas: {header.Stanzas.Count}");
Console.WriteLine($"Armored: {header.IsArmored}");
Console.WriteLine($"Payload offset: {header.PayloadOffset}");   // null for an armored file

foreach (var stanza in header.Stanzas)
    Console.WriteLine($"  {stanza.Type}: {string.Join(' ', stanza.Args)}");
```

### Armor on its own

Convert an encrypted file to ASCII armor and back, with no key: armor only re-encodes the
ciphertext.

```csharp
Armor.Encode(binaryFile, armoredFile);
Armor.Decode(armoredFile, binaryFile);    // held to the rules decryption applies
```

### Parse existing keys

```csharp
var recipient = Recipients.ParseOne(line);                     // any type
var tagged = P256TagRecipient.Parse("age1tag1...");            // a specific type

using var identity = Identities.ParseOne(secret);              // any type
using var keys = Identities.Parse(File.ReadAllText("keys.txt")); // an identity file
```

`Recipients.ParseOne` reads a recipient of any type: `age1…`, `age1pq1…`, `age1tag1…`,
`age1tagpq1…`, an SSH public key, or, if you [allow plugins](#plugins), a plugin's
`age1name1…`. `Identities.ParseOne` reads
`AGE-SECRET-KEY-1…`, `AGE-SECRET-KEY-PQ-1…`, a plugin's `AGE-PLUGIN-…`, or an SSH private
key that has no passphrase; `SshIdentity.Parse` reads one that has.

A single key read from a file needs its line ending trimmed (`File.ReadAllText(path).Trim()`):
as in go-age, an age key with whitespace in it is refused. An SSH public key line is read
with or without one. `Recipients.Parse` and
`Identities.Parse` read whole files, comments and blank lines included. Both ways of parsing
recipients refuse an `authorized_keys` line with options in front of the key, as `age` does: give them
the line from `ssh-` on.

### Passphrase-protected identity files

An identity file encrypted to a passphrase, as `age -p` writes one, is an identity in its own
right. It asks for its passphrase only when a file is tried against it, and AgeSharp's own
identities are tried first. Once unlocked it stays so, so use one instance for many files; after a wrong
passphrase, the next use asks again. Of several such files, each asks in turn until one opens the file:

```csharp
using var keys = new EncryptedIdentityFile(File.ReadAllBytes("keys.age"), () => PromptForPassphrase());
new Identities(keys).Decrypt(input, output);

IReadOnlyList<IRecipient> mine = keys.GetRecipients();   // for encrypting to your own keys
```

The characters the callback returns are cleared once used. `GetRecipients` asks for the passphrase if
nothing has yet, so it is also the way to ask early, before you start several threads, say. To encrypt
without asking, keep the recipient beside the file, as below.

An encrypted identity file starts with `age-encryption.org/` or, armored, with
`-----BEGIN AGE ENCRYPTED FILE-----`; an ordinary one is text that `Identities.Parse` reads.

To write such a file, encrypt the identity file to a `Passphrase`:

```csharp
using var identity = MlKem768X25519Identity.Generate();
using var passphrase = new Passphrase(characters);

var text = System.Text.Encoding.UTF8.GetBytes(identity.ToSecretString() + "\n");
File.WriteAllBytes("keys.age", new Recipients(passphrase).Encrypt(text));
CryptographicOperations.ZeroMemory(text);
File.WriteAllText("recipient.txt", identity.Recipient + "\n");
```

The recipient is no secret, but whoever can change that file can read what you encrypt from then on.

To change its passphrase, decrypt it as an ordinary file and encrypt it again. A wrong old passphrase is
a `NoIdentityMatchException` here:

```csharp
using var oldPassphrase = new Passphrase(oldCharacters);
using var newPassphrase = new Passphrase(newCharacters);

byte[] text = new Identities(oldPassphrase).Decrypt(File.ReadAllBytes("keys.age"));
File.WriteAllBytes("keys.age.partial", new Recipients(newPassphrase).Encrypt(text));
File.Move("keys.age.partial", "keys.age", overwrite: true);
CryptographicOperations.ZeroMemory(text);
```

### File keys

Each file's payload is sealed under a file key the header wraps for every recipient. The header
can be unwrapped in one place and the payload decrypted in another, without the ciphertext
or the identity changing hands, as go-age's `ExtractHeader`, `DecryptHeader` and
`NewInjectedFileKeyIdentity` allow:

```csharp
// Where the identity is: from the header alone, the file key
var header = AgeHeader.Read(file);             // header.ToBytes() is the detached header
using var fileKey = new Identities(identity).UnwrapFileKey(header);
byte[] carried = fileKey.Bytes.ToArray();

// Where the ciphertext is: decrypt with the key
using var received = FileKey.From(carried);
using var known = new FileKeyIdentity(received);
new Identities(known).Decrypt(ciphertext, plaintext);
```

This is low-level: whoever holds a file key can read that one file, so keeping track of which
file a key belongs to, and using it for nothing else, is yours to do. The header's MAC is still
checked, so a key that isn't the file's fails as an `AgeAuthenticationException`. `FileKey` and
`FileKeyIdentity` clear their copy of the key when disposed.

### Plugins

Recipients and identities of a plugin's type (`age1yubikey1…`, `AGE-PLUGIN-YUBIKEY-1…`) run the
matching `age-plugin-*` binary from `PATH`. A plugin talks to the user through
`IPluginCallbacks`, which is told which plugin asks:

```csharp
class Prompts : IPluginCallbacks
{
    public void DisplayMessage(string plugin, string message) => Console.WriteLine($"{plugin}: {message}");
    public string? RequestValue(string plugin, string prompt) => Console.ReadLine();   // null declines
    public char[]? RequestSecret(string plugin, string prompt) => ReadPin(prompt);   // cleared once sent
    public bool Confirm(string plugin, string message, string yes, string? no) => Ask(message, yes, no);
    public void Waiting(string plugin) => Console.WriteLine($"{plugin}: touch your key");
}

using var keys = Identities.Parse(File.ReadAllText("keys.txt"), new Prompts());
```

A plugin that finds its keys itself, on a hardware token say, needs only its name, as with
`age -j yubikey`:

```csharp
new Identities(PluginIdentity.FromPluginName("yubikey", new Prompts())).Decrypt(input, output);
```

Without callbacks, every request is answered as a failure, as the plugin protocol says for a
client with no user interface; so is a callback that throws. `Waiting` is called once a plugin
has kept the operation waiting five seconds, usually for a touch. A plugin's security labels
(`postquantum`, say) are passed on, so its stanzas mix only with recipients that declare the same.

`Recipients.Parse` and `Recipients.ParseOne` refuse a plugin's recipient, with a `FormatException`,
unless you pass callbacks:

```csharp
var team = Recipients.Parse(File.ReadAllText("recipients.txt"), new Prompts());
```

A recipient often comes from somebody else, and encrypting to a plugin's runs the program it names.
That program is given the file key, and AgeSharp waits for it, however long it takes. go-age's
library leaves plugins out of its recipients files too. `PluginRecipient.Parse` reads one without
callbacks.

### Writing a plugin

`AgePlugin` is the other side of the protocol, for an `age-plugin-<name>` binary written in
.NET, as go-age's `plugin` package is for Go. A plugin exposes ordinary `IRecipient`s and
`IIdentity`s: it says how to make them from the data in its keys, and `Run` speaks the protocol
around them for any client (age, rage, AgeSharp):

```csharp
var plugin = new AgePlugin("frood");   // age-plugin-frood, age1frood1…, AGE-PLUGIN-FROOD-1…

plugin.HandleRecipient(data => new FroodRecipient(plugin, data));
plugin.HandleIdentity(data => new FroodIdentity(plugin, data));
plugin.HandleIdentityAsRecipient(data => new FroodIdentity(plugin, data).Recipient);   // optional

if (args is ["keygen"])
{
    var key = NewFroodKey();
    Console.WriteLine($"# public key: {plugin.EncodeRecipient(key.Public)}");   // a comment, so the output is an identity file
    Console.WriteLine(plugin.EncodeIdentity(key.Secret));
    return 0;
}

return plugin.Run(args);   // --age-plugin=recipient-v1 or identity-v1, from the client
```

From inside `Wrap` or `TryUnwrap`, a recipient or identity talks to the user through the client
with `plugin.DisplayMessage`, `RequestValue`, `RequestSecret` and `Confirm`. An exception thrown
there, or by a handler, is reported to the client as that key's error; an identity that returns
false is not the one for the file. As in go-age, an identity that throws ends the search for that file,
so the user's other identities of your plugin are not asked. A recipient's labels (`IRecipientWithLabels`) are passed on, and a
client that does not take labels gets an error for that recipient rather than a stanza without them.
The exit codes are go-age's.

### Custom recipients and identities

Implement `IRecipient` and `IIdentity` to integrate custom key types,
remote secrets managers, or age plugins.

```csharp
public class MyRecipient : IRecipient
{
    public IReadOnlyList<Stanza> Wrap(ReadOnlySpan<byte> fileKey)
    {
        // Wrap the file key using your custom scheme. One recipient may
        // produce several stanzas; most produce one.
        return [new Stanza("MyType", ["arg1"], wrappedKey)];
    }
}

public class MyIdentity : IIdentity
{
    public bool TryUnwrap(IReadOnlyList<Stanza> stanzas, Span<byte> fileKey)
    {
        // Called once per file, with every stanza in its header. Several
        // may be of your type, for other keys, so try each.
        foreach (var stanza in stanzas)
        {
            // Unwrap the stanza using your custom scheme. If it is for this
            // key, write the 16-byte file key into fileKey and return true.
            // stanza.Args and stanza.Body.Span hold what Wrap put there.
            if (stanza.Type == "MyType" && TryOpen(stanza, fileKey))
                return true;
        }

        return false;
    }
}
```

Return false only when the file is not for this key. When you can't tell, because the service that
holds the key doesn't answer, say, **throw**: false would be reported as "no identity matched", which
blames the file. The exception, of whatever type, comes out of `Decrypt` as it is, and the identities
after this one are not tried. One thrown by `Wrap` comes out of `Encrypt`, before anything is
written.

A recipient whose files must not be mixed with others (as post-quantum ones must
not be mixed with classical ones) implements `IRecipientWithLabels` and returns
its labels with its stanzas; every recipient of a file must carry the same set.
A recipient that delegates to another one, to log its use, say, must pass on the
other's labels, so it implements `IRecipientWithLabels` too. With `IRecipient`
alone they are lost without an error, and a post-quantum recipient could share a
file with a classical one.

An identity that knows its recipient implements `IIdentityWithRecipient`. One that holds a secret
declares its own `Dispose`, to clear it; `IIdentity` has one that does nothing, so others need none.

When decrypting, AgeSharp's own identities (X25519, ML-KEM-768-X25519, scrypt) are
tried before any other, whatever order they are passed in, as in the Go
implementation. A custom, SSH or plugin identity, which may ask the user for a
passphrase or a touch, is asked only if none of those opens the file.

### Streams, threads and cancellation

- **Dispose** the keys and passphrases you create: that [clears them](#secrets-in-memory). A set from
  `Identities.Parse` owns its keys, so dispose the set. A set you build from keys doesn't, and needn't be
  disposed. A `Recipients` set holds nothing to dispose.
- **Streams** you pass in stay open: AgeSharp never disposes them. `Encrypt` and `Decrypt` read their
  input from where the stream stands to its end, so rewind a stream you have just written. After an
  exception it can stand anywhere. Exceptions your streams throw come out unchanged.
- **Threads** can share keys, `Recipients` and `Identities`, each with its own streams. An identity
  that asks for its passphrase asks once, and the others wait. A plugin runs once for each file, so its
  callbacks can be called by several threads at the same time. Those, and key types of your own, have to
  allow it themselves.
- **Cancelling** an `…Async` method ends it with an `OperationCanceledException` and leaves the output
  unfinished. It does not interrupt the work on the keys: scrypt, a plugin or a prompt runs to its end
  first.

### Blazor WebAssembly

AgeSharp uses a managed ChaCha20-Poly1305 in the browser, where the platform has none. You need to do
nothing for it. What differs there:

- Of SSH keys protected with a passphrase, only ssh-ed25519 ones protected with
  `aes256-gcm@openssh.com` or `chacha20-poly1305@openssh.com` can be decrypted. `ssh-keygen` protects
  keys with AES-CTR by default, which can't. SSH keys without a passphrase work.
- Plugins don't work, since a browser starts no programs.
- A file the user picked is slow to read in small pieces, and `DecryptAsync` reads the header a byte at a
  time. Put a buffer in between: `new BufferedStream(file.OpenReadStream(maxAllowedSize), 64 * 1024)`.
- The browser has one thread, so the page stands still while AgeSharp works on a key. For a passphrase
  that takes seconds. Show that the page is busy, and let it be drawn (`await Task.Delay(1)` after
  `StateHasChanged()`), before you call AgeSharp. If the files come from strangers, lower
  `Passphrase.MaxWorkFactor`: each step takes twice the time and memory.
- The tagged recipients' P-256 exchange is constant-time elsewhere, but not in the browser, where it
  runs on BouncyCastle's managed P-256.

### Secrets in memory

AgeSharp clears the arrays it owns that hold a secret: keys, file keys, passphrases, shared
secrets and plaintext buffers, once used or when their owner is disposed. That is less than
every copy. These remain:

- **Copies inside the libraries AgeSharp uses.** BouncyCastle, SSH.NET and the platform's own
  cryptography copy what they work on, and nobody outside can clear those copies. Any of the
  secrets above can be among them. The numbers of an RSA key are immutable `BigInteger`s, so
  `SshRsaIdentity.Dispose` has nothing to clear.
- **Strings.** A `string` can't be cleared, so passphrases and PINs can be given as spans or
  `char[]`. Keys, though, are parsed from strings, a plugin's identity (`AGE-PLUGIN-…`) stays one,
  and the passphrase of an SSH key is made into one for SSH.NET. What comes through a plugin's
  pipe, a file key or a PIN among it, passes through a `StreamReader` and is read line by line as
  strings.
- **The runtime.** The garbage collector may move an array before it is cleared and leave the
  old copy behind, and memory may be paged to disk.

If an attacker who can read your process's memory is in your threat model, clearing does not
protect you. Keep keys in a plugin or a hardware token, which the private key never leaves.

### Errors

Whatever is wrong with a file, a protected key or a plugin is an `AgeException`:

| Type | Means |
| --- | --- |
| `AgeFormatException` | The file does not parse: a malformed header, stanza or armor, or a parsing limit exceeded |
| `AgeAuthenticationException` | A cryptographic check failed: the header MAC, a payload chunk, or a truncated or extended file, tampered with or damaged |
| `AgeIncorrectPassphraseException` | A protected key's passphrase is wrong. An `AgeAuthenticationException`, since a damaged key looks the same |
| `NoIdentityMatchException` | None of the identities opened any of the file's stanzas |
| `AgePluginException` | A plugin failed to start, misbehaved, or reported an error |
| `AgeException` itself | A caller's mistake found only mid-way, such as an empty passphrase, recipients with different security labels, or more recipient stanzas than a header holds |

Parsing a key, recipient or identity from text throws `FormatException`, as .NET's own
`Parse` methods do.

`AgeFormatException` covers files that aren't age files as well as damaged ones. Its message says what
was found, but no property tells the two apart.

A wrong passphrase shows up in one of two ways, depending on what it protects:

- **A file encrypted with a passphrase:** `NoIdentityMatchException`, as in go-age, since a
  passphrase is one more identity to try. Its `IsIncorrectPassphrase` is true.
- **A protected key** (an SSH key, or an identity file encrypted with a passphrase):
  `AgeIncorrectPassphraseException`. A prompt that returns null cancels with an `AgeException`.

```csharp
try
{
    plaintext = identities.Decrypt(ciphertext);
}
catch (NoIdentityMatchException ex) when (ex.IsIncorrectPassphrase)
{
    // the file's passphrase is wrong: ask again
}
catch (AgeIncorrectPassphraseException)
{
    // a key's passphrase is wrong: ask again
}
```

A failed `Decrypt` may have written part of the plaintext:
[Encrypt and decrypt files](#encrypt-and-decrypt-files) shows how never to use such a part.

When no identity opens a file, `NoIdentityMatchException` says what the file holds
(`StanzaTypes`) and why each identity, in the order tried, did not open it (`Mismatches`).
AgeSharp's own identities tell "the file has no stanza of my type" from "it has some, none for
me"; a custom or plugin identity just did not match. It holds only text, never the identities:

```
no identity matched any recipient stanza; the file has X25519; X25519Identity
(age1q7f3k2m9x0vwlc…p4ft2hzq): the file's X25519 stanzas are not for it;
MlKem768X25519Identity (age1pq1zq5n8tlcd…8w6sk9ve): the file has no mlkem768x25519 stanza
```

### Parsing limits

An age header must be buffered in full before its MAC can be verified, so
AgeSharp caps how much it will read before authentication — otherwise a hostile
or truncated stream with an unterminated (or endlessly repeated) line could
exhaust memory. The limits are options of `AgeDecryptOptions`:

| Option | Default | Bounds |
| --- | --- | --- |
| `MaxHeaderBytes` | 2 MiB | The whole header (all stanzas) |
| `MaxRecipientStanzas` | 1024 | Recipient stanzas in a header |
| `MaxStanzaArguments` | 128 | Arguments on one stanza line |
| `MaxArmorLineBytes` | 1 KiB | A single ASCII-armor line |

```csharp
with.Decrypt(input, output, new AgeDecryptOptions { MaxRecipientStanzas = 4096 });
```

Exceeding a limit throws `AgeFormatException`. Encrypting never writes a header past
the stanza limit: more than 1024 recipient stanzas is an `AgeException`, as in go-age
from v1.4.0 on, whatever limit a reader might be given. The age
[specification](https://github.com/C2SP/C2SP/blob/main/age.md) sets no such
bounds. The three header limits are the ones the Go implementation applies from
v1.3.2 on, so both accept and reject the same files; the armor line limit is
AgeSharp's own. They sit far above any real file (the largest built-in stanza
line is ~1.5 KiB, so 2 MiB holds well over a thousand post-quantum recipients),
so legitimate input never trips them; raise one only for legitimate input that does. A
header line is bounded only by `MaxHeaderBytes`, as in go-age. `RequireArmor` refuses
input that is not armored.

### Files from strangers

The limits above bound memory, not time. What a header asks for is up to whoever wrote the file, and
that work is done before anything in the file is authenticated. So where strangers send the files, to
a server for example, lower one of these two limits if you decrypt with a passphrase or an SSH key. X25519
and post-quantum keys are fast enough without. The times are from an Apple M2:

- **`MaxWorkFactor`, for a passphrase.** Each step doubles the time and the memory scrypt takes: at
  18, the default for encrypting, under a second and 256 MiB; at 20, about 3 seconds and 1 GiB; at
  22, the highest accepted by default, 4 GiB. Below 18 you refuse what `age -p` writes. .NET frees that memory only some time later, so files
  decrypted in a row add up: at 18, a process took 330 MB for one file and 870 MB for twelve. Where
  memory is short, decrypt one file at a time and set .NET's `GCHeapHardLimit`, or decrypt in a
  process of its own.
- **`MaxRecipientStanzas`, for an SSH key.** All 1024 stanzas of a file can claim to be for your key,
  and each one takes an operation with it. Such a file, of 712 KiB, kept a 4096-bit RSA key busy for
  47 seconds. A key type of your own that is slow to try needs it too. The limit is also the number of
  recipients that an honest file can have.

```csharp
using var passphrase = new Passphrase(characters) { MaxWorkFactor = 18 };
new Identities(passphrase).Decrypt(input, output);

with.Decrypt(input, output, new AgeDecryptOptions { MaxRecipientStanzas = 16 });
```

No limit covers the size of the plaintext, so limit what you write, or the upload itself. And a file that
decrypts is whole, but that does not say who made it: anyone who has your recipient can encrypt to it.

## Command line

AgeSharp is a library. For a command-line tool, use the reference
[age](https://github.com/FiloSottile/age) or [rage](https://github.com/str4d/rage);
AgeSharp reads and writes the same files.

## Development

```sh
make build      # Build
make test       # Run all tests (interop tests need the tools below)
make wasm       # Check AgeSharp on .NET's browser runtime (needs Node)
make bench      # Run BenchmarkDotNet benchmarks
make fuzz       # Fuzz the parsers and the plugin protocol for a minute (FUZZ_SECONDS=900 for longer)
make compare    # Compare AgeSharp with go-age on generated files (needs Go; COMPARE_CASES=200000 for more)
make memory     # Search memory for secrets that AgeSharp should have cleared (only on macOS)
make mutation   # Check that the tests notice changes to the security-critical code (takes hours; F=path for one file)
```

[Age.Fuzz/README.md](https://github.com/pscheid92/AgeSharp/blob/main/Age.Fuzz/README.md) says what the fuzzer and the comparison check and how to reproduce a finding.
[Age.MemoryCheck/README.md](https://github.com/pscheid92/AgeSharp/blob/main/Age.MemoryCheck/README.md) says what the memory check searches for and how to read its results.
[docs/MUTATION_TESTING.md](https://github.com/pscheid92/AgeSharp/blob/main/docs/MUTATION_TESTING.md) says what the mutation run covers and how to read its report.

### Interop tests

The interop tests run AgeSharp against the other implementations and skip, without failing,
when a tool is missing. CI installs them all. To run them locally,
put these on `PATH`:

- `age`, `age-keygen` and `age-plugin-batchpass` 1.4.0 (Homebrew's `age` has all three)
- `rage` 0.13.0; earlier versions fail the post-quantum tests
- go-age's test plugin for tagged recipients:
  `go install filippo.io/age/tag/internal/age-plugin-tagtest@v1.4.0`
- the go-age parsing oracle, which `GoAgeParsingTests` compares AgeSharp's key parsers with:
  `go install -C tools/go-age-oracle .`

On macOS or Linux, a full run skips only the three Windows-only tests.

### Project layout

| Project | What it is |
|---|---|
| `Age` | The library (`AgeSharp.dll`) |
| `Age.Tests` | Unit, interop and error tests |
| `Age.TestKit` | The C2SP conformance vectors, each read every way AgeSharp reads a file |
| `Age.TestPlugin` | A plugin built on `AgePlugin`, which the plugin tests run as a process |
| `Age.WasmCheck` | Checks AgeSharp on the .NET runtime that Blazor WebAssembly apps use; not in the solution |
| `Age.Fuzz` | A mutation fuzzer over the parsers and the plugin protocol, and the comparison with go-age on generated files |
| `Age.MemoryCheck` | Searches the memory of processes that have used AgeSharp for secrets left behind; only on macOS |
| `Age.Benchmarks` | BenchmarkDotNet benchmarks |
| `tools/go-age-oracle` | A small Go program that asks go-age's library what it accepts, for `GoAgeParsingTests`, `MalformedOpenSshKeyTests` and `make compare` |

Inside `Age`, the public types sit at the top or in a folder named after the domain concept
they serve. All of them are in the `AgeSharp` namespace. Internal code takes its folder's
namespace:

| Folder | Holds |
|---|---|
| (top) | `Recipients`, `Identities`, `AgeHeader`, `Armor`, `FileKey`, the options and the exceptions |
| `Recipients/Contracts` | `IRecipient`, `IIdentity` and the interfaces derived from them |
| `Recipients/X25519`, `PostQuantum`, `Passphrase`, `Tagged` | Each key type: its recipient, and its identity where AgeSharp decrypts it (tagged recipients encrypt only) |
| `Ssh` | The SSH recipients and identities; `Ssh/Keys` reads SSH key files |
| `Plugins` | The plugin client and `AgePlugin`; `Plugins/Protocol` is the wire protocol and the process |
| `Streaming` | The STREAM payload encryption and the streams built on it |
| `Format` | `Headers` (header and stanza parsing) and `Armor` |
| `Crypto` | `Aead` (ChaCha20-Poly1305 backends), `Kem` (X-Wing, MLKEM768-P256, HPKE), `Encodings` (Bech32, Base64) |
| `Internal` | Limits, protocol constants, small helpers, and the wording of errors |

`Age.Tests` follows the same concepts: `Api`, `Keys`, `Ssh`, `Plugins`, `Streaming`, `Format`,
`Crypto`, plus `Errors` and `Interop`.

### Public API files

`Age/PublicAPI.Shipped.txt` and `Age/PublicAPI.Unshipped.txt` list every public type and
member. The `Microsoft.CodeAnalysis.PublicApiAnalyzers` analyzer compares them with the code,
and the build fails when they disagree. So a member made public by accident, or removed, stops
the build, and every change to the public API shows up in a pull request as a change to these
files. Add new API to `Unshipped`. A release moves those lines into `Shipped`.

## Benchmarks

See [docs/BENCHMARKS.md](https://github.com/pscheid92/AgeSharp/blob/main/docs/BENCHMARKS.md) for BenchmarkDotNet results.

## Feature comparison

See [docs/FEATURE_COMPARISON.md](https://github.com/pscheid92/AgeSharp/blob/main/docs/FEATURE_COMPARISON.md) for a detailed comparison
with the Go reference implementation and Rust's `rage`.

## See also

- [age-encryption.org/v1](https://age-encryption.org/v1) — the age format specification
- [age](https://github.com/FiloSottile/age) — the reference Go implementation and CLI
- [rage](https://github.com/str4d/rage) — a Rust implementation of age
- [awesome-age](https://github.com/FiloSottile/awesome-age) — age plugins, tools, and integrations

AgeSharp targets .NET 10. If you need an older runtime, there is a community port
to .NET Standard 2.0 / .NET Framework 4.8:

- [AgeSharpNetStandard](https://github.com/davidmatson/AgeSharpNetStandard) — third-party,
  **not maintained or audited by this project**. It is a point-in-time port that may lag
  behind AgeSharp (including security fixes), so review it yourself before relying on it.
