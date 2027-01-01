# Changelog

Each version's section here becomes its release notes; versions before 1.0.0-rc.1 have theirs in the
[GitHub releases](https://github.com/pscheid92/AgeSharp/releases) only. What has changed on `main`
since the last release is collected under "Unreleased".

## 1.0.0 — 2027-01-01

The first stable release. Within 1.x, the public API changes only by additions.

Only the change below is new since 1.0.0-rc.3, and the public API is the same. What changed since the
0.2.0 previews, and how to upgrade from them, is in the notes of
[1.0.0-rc.1](https://github.com/pscheid92/AgeSharp/releases/tag/v1.0.0-rc.1); those of
[rc.2](https://github.com/pscheid92/AgeSharp/releases/tag/v1.0.0-rc.2) and
[rc.3](https://github.com/pscheid92/AgeSharp/releases/tag/v1.0.0-rc.3) have what came after it.

### Changed

- **A plugin's error names the plugin,** as in go-age: `yubikey plugin: wrong PIN`, no longer
  `plugin stanza error: wrong PIN`, which read as if the file were damaged.

## 1.0.0-rc.3 — 2026-12-31

Changes since 1.0.0-rc.2. The public API gains the two methods under "Added", and is otherwise the same.

### Added

- **A passphrase from UTF-8 bytes:** `Passphrase.FromUtf8`, for a host that holds
  its secrets as bytes it can clear.
- **A plugin identity from the plugin's name:** `PluginIdentity.FromPluginName`, for a plugin
  that needs no identity data, as go-age's `NewIdentityWithoutData` (`age -j NAME`).

### Fixed

- **A secret key could be repeated in an error:** `SshEd25519Recipient.Parse` and `SshRsaRecipient.Parse`,
  given an age identity with a word after it, kept it in the inner exception, which a log shows. They, and
  `Recipients.Parse` and `ParseOne`, also quoted what stood where an SSH key's type belongs, which could be
  a misspelt identity or a line of a private key file. `PluginRecipient.Parse` repeated text it did not
  recognise, such as another program's secret key. None of them does any more.
- **Custom recipients:** the error of a file that no identity opens showed the text of a custom identity's
  recipient. It names the type only.
- **Plugins:** fewer copies of a file key stay in memory, in the buffers its line was collected in and where
  a malformed answer is refused. A malformed `confirm` is refused with no callbacks too. A pipe to a plugin
  that breaks is an `AgePluginException`, with what the plugin wrote to stderr.
- **`Passphrase.TryUnwrap` refuses a passphrase stanza beside others,** as the specification asks. Decrypting
  a file always did; an identity or plugin of your own that calls it directly now does too.
- **A work factor above 27** ended in an `ArgumentException` if `MaxWorkFactor` allowed it. It is an
  `AgeFormatException` that says so: the scrypt implementation can't do more.
- **SSH keys, as go-age reads them:** an OpenSSH certificate or security key (`sk-…`) in front of another key
  is refused, and the other key no longer read in its place. A key file whose headers don't say that it is
  encrypted is read as it is, given its `.pub` file too. A stanza for an RSA key of 512 bits or fewer is no
  match, not an `IndexOutOfRangeException`. An `ssh-ed25519` stanza with a share of low order is malformed
  whatever its body.
- **Security labels:** a label declared twice no longer counts as the same as one declared once, as in go-age.
- **`DecryptReader`, for a stream that can't seek, and `EncryptReader`** return what they have instead of
  waiting for more input to fill the buffer, as in go-age, and `DecryptReader` no longer waits for the byte
  after a chunk. A read returns at most one chunk, so check how much it returned, as with any stream.
- **Readers:** `ReadAsync` with a token that is already cancelled throws, and the stream can be read on. A null
  buffer is always refused, and `CanRead` is false once the reader is disposed. `WriteAsync`, in the functions
  that write, refuses a cancelled token too, and ends the file as any failed write does.
- **`MaxArmorLineBytes` near `int.MaxValue`** no longer breaks decryption, and memory is taken for an armor
  line as it grows, not for the longest one allowed.
- **Arguments of `TryUnwrap`** are checked before a plugin is started or a passphrase asked for, and a disposed
  identity says so even if there is no stanza to try. A recipient that returns a null stanza ends in an
  `AgeException` that names it.
- **`FileKey` and `FileKeyIdentity`** disposed while another thread uses them end that use in an
  `ObjectDisposedException`, as keys already did.

### Documentation

- The README shows how to encrypt to the keys of an identity file, and what to do in Blazor WebAssembly to
  read a picked file quickly and to keep the page responsive.
- It says that the stanzas of tagged recipients follow a change to the age specification that is still open.

## 1.0.0-rc.2 — 2026-12-28

Changes since 1.0.0-rc.1. The public API is the same.

### Fixed

- **`Recipients.ParseOne` could repeat part of a secret key:** its error quoted text that it did not
  recognise. Given a line from the middle of an SSH private key, as when a pasted file is parsed line by
  line, it put that line in the message. It no longer repeats the text, but says what a recipient looks
  like. `Recipients.Parse` never repeated a line.

### Changed

- **Clearer errors for recipients:** `Recipients.Parse` says when a line holds a secret key, still without
  repeating it. `Parse` and `ParseOne` say so when they refuse an SSH key for what stands in front of it,
  such as `authorized_keys` options. `ParsePostQuantum` says that a recipient starts with `age1pq1`.
- **Mixing post-quantum and classical recipients:** the error names one of each, shortened, so that the one
  in the way can be found in a long list. Recipients with other differing labels are named too.
- **Empty input:** the error speaks of rewinding a stream only when the stream has data before its position,
  no longer for an empty file.

### Documentation

- The README shows how to save a generated key (`ToSecretString`, never `ToString`), how to encrypt and
  decrypt files, how to write a passphrase-protected key file and how to change its passphrase.
- It says what was missing: a stream from `DecryptReader` is verified only as far as it is read, scrypt's
  memory adds up over several files, and what holds for streams, threads and cancellation.
- `IIdentity.TryUnwrap`: throw, rather than return false, when a key service does not answer.

## 1.0.0-rc.1 — 2026-12-28

Changes since `v0.2.0-preview.7`, from #108 on.

The public API was rebuilt around domain types and is now frozen: `PublicAPI.Shipped.txt`
lists it, and it changes only by additions from here on. Code written against preview.7
needs the changes under **Upgrading**.

### Upgrading

**Namespace and assembly.** Everything is in the one namespace `AgeSharp` (was `Age`,
`Age.Recipients`, `Age.Format` and `Age.Plugin`), and the assembly is `AgeSharp.dll` (was
`Age.dll`). The NuGet package is still `AgeSharp`.

**Encrypting and decrypting.** The static `AgeEncrypt` and `AgeKeygen` are gone. A
`Recipients` set encrypts and an `Identities` set decrypts, and each key type parses
itself:

| preview.7 | now |
|---|---|
| `AgeEncrypt.Encrypt`, `EncryptDetached`, `EncryptReader` | `new Recipients(…).Encrypt`, `EncryptDetached`, `EncryptReader`, plus the `…Async` forms; armor is `AgeEncryptOptions.Armor` |
| `AgeEncrypt.Decrypt`, `DecryptDetached`, `DecryptReader` | `new Identities(…).Decrypt`, `DecryptDetached`, `DecryptReader`, plus the `…Async` forms |
| `AgeRandomAccess` | `Identities.DecryptReader` on a seekable, binary (not armored) stream returns a seekable reader |
| `AgeHeader.Parse`; `Recipients`, `RecipientCount` | `AgeHeader.Read`; `Stanzas`, `Stanzas.Count`. `PayloadOffset` is a `long?`, null for an armored file |
| `AgeLimits` | `AgeDecryptOptions` (`MaxHeaderBytes`, `MaxRecipientStanzas`, `MaxStanzaArguments`, `MaxArmorLineBytes`, `RequireArmor`); `MaxHeaderLineBytes` is gone, and `MaxArmorLineBytes` defaults to 1 KiB (was 64 KiB) |
| `AgeKeygen.Generate`, `GeneratePq` | `X25519Identity.Generate`, `MlKem768X25519Identity.Generate` |
| `AgeKeygen.ParseIdentity`, `ParsePqIdentity`, `ParseRecipient`, `ParsePqRecipient` | each type's `Parse`, or `Identities.ParseOne` and `Recipients.ParseOne` for a key of any type |
| `AgeKeygen.ParseIdentityFile`, `ParseRecipientsFile` | `Identities.Parse`, `Recipients.Parse` |
| `AgeKeygen.ParseSshIdentity`, `ParseSshRecipient` | `SshIdentity.Parse`, which returns an `IIdentityWithRecipient`, so `.Recipient` needs no cast (a protected key is an `EncryptedSshIdentity`, decrypted only when needed); `SshEd25519Recipient.Parse`, `SshRsaRecipient.Parse` |
| `new PluginRecipient(…)`, `new PluginIdentity(…)` | `PluginRecipient.Parse`, `PluginIdentity.Parse` |
| `AgeKeygen.DecryptIdentityFile` | `EncryptedIdentityFile`, decrypted the first time it is needed |
| `AgeKeygen.EncryptIdentityFile` | encrypt the file's text to a `Passphrase` with `Recipients` |
| `ScryptRecipient` | `Passphrase`, for encrypting and decrypting; its UTF-8 bytes are cleared by `Dispose`. The maximum work factor accepted is `Passphrase.MaxWorkFactor` (22) |

**Exceptions.** `AgeHeaderException`, `AgeArmorException`, `AgeHmacException` and
`AgePayloadException` are replaced by two:
- `AgeFormatException` for input that is malformed.
- `AgeAuthenticationException` for input that fails authentication: the header MAC, the
  payload, or a protected key's wrong passphrase, which is the derived
  `AgeIncorrectPassphraseException`.

Both derive from `AgeException`, as does `AgePluginException`. `NoIdentityMatchException`
now says why nothing matched: `StanzaTypes` lists the stanza types in the file, and
`Mismatches` lists why each identity didn't match.

**Custom recipients and identities.**
- `IRecipient.Wrap` returns a list of stanzas, and a recipient with labels implements
  `IRecipientWithLabels`, which replaces the `Label` property.
- `IIdentity.Unwrap`, which took one stanza and returned the file key as an array, is now
  `TryUnwrap(IReadOnlyList<Stanza> stanzas, Span<byte> fileKey)`. It is called once per file with
  every stanza in the header, as in go-age, and writes the key into the caller's buffer. Several
  stanzas may be of your type, for other keys, so try each.
- `IIdentity` is now an `IDisposable`. Its `Dispose` does nothing unless you write one.
- An identity that knows its recipient implements `IIdentityWithRecipient`.

**Plugins.** Every `IPluginCallbacks` method is now passed the plugin's name.
`RequestValue(prompt, secret)` is now two methods: `RequestValue`, for a value that is no secret,
and `RequestSecret`, which returns a `char[]`. `null` cancels either. Every passphrase prompt in
the library takes a `Func<char[]?>`, whose characters are cleared once used; `null` cancels, which
is an `AgeException` ("no passphrase was given for …").

`Recipients.Parse` and `Recipients.ParseOne` refuse a plugin's recipient unless they are given
callbacks. Encrypting to it runs the program it names, and it may come from somebody else.
`PluginRecipient.Parse` reads one without callbacks.

### New

- **Writing age plugins in .NET:** `AgePlugin`, after go-age's `plugin` package (#136).
  It reads the protocol with the same parser as the client, exits as go-age's plugins do
  (a recipient that wraps to nothing, or a handler that returns null, is that key's error
  and exit code 3), checks the labels it sends, and, as rage does, refuses a labelled
  recipient for a client without label support and takes `unsupported` as a refusal.
- **Plugin identities have a recipient:** `PluginIdentity.Recipient`, so a file can be
  encrypted to the identities in a key file, plugins included;
  `EncryptedIdentityFile.GetRecipients` now returns those too (#133).
- **Reading armored input from a pipe or a network stream:** armor is detected by reading
  ahead (#116).
- **Encrypting and decrypting what code writes to a stream**, such as a serializer or a
  download: `Encrypt`, `Decrypt` and their `…Async` forms take a function that writes. The
  result is complete when they return; if the function throws, its exception comes out and
  the age file is left unfinished, so that it fails to decrypt.
- **Headers, armor and file keys:**
  - `AgeHeader.ReadAsync` reads a header asynchronously, and `ToBytes` gives a detached header.
  - `Armor.Encode` and `Armor.Decode` read and write armor.
  - `Identities.UnwrapFileKey` and `FileKeyIdentity` extract a file key and decrypt with a
    known one, as go-age's `ExtractHeader` and `DecryptHeader` do (#121, #126).
- **Recipients files of post-quantum keys only:** `Recipients.ParsePostQuantum` reads
  `age1pq1…` lines only, as go-age's `ParsePostQuantumRecipients` does (#158).
- **Labels for a passphrase:** `Passphrase.WrapWithLabels` declares a random label and
  `postquantum`, as go-age's scrypt recipient does (#158).
- **Telling a wrong passphrase from damage:** a protected key's wrong passphrase is
  `AgeIncorrectPassphraseException`, and a file's is a `NoIdentityMatchException` whose
  `IsIncorrectPassphrase` is true, so an app can ask again instead of reporting a damaged
  file.
- **More SSH keys:** unprotected OpenSSH keys that BouncyCastle's reader refuses but
  OpenSSH and go-age read are now read (#108).

### Behaviour changes

Compared with preview.7, for the parts of the API that carried over.

**Errors**
- A payload cut off in its nonce is `AgeAuthenticationException`, as `Decrypt` documented
  (was `AgeFormatException`).
- A wrong passphrase for an `EncryptedIdentityFile` or a protected SSH key is
  `AgeIncorrectPassphraseException`, an `AgeAuthenticationException`. It was the base
  `AgeException`, so `catch (AgeException)` still catches it. An `EncryptedIdentityFile` not
  encrypted to a passphrase is still `AgeAuthenticationException`, and now says only that. It
  doesn't ask for a passphrase first.
- Encrypting to an empty passphrase is an `AgeException` (was `ArgumentException`), like the other
  mistakes that are found only when encrypting.
- Disposing a key while another thread uses it ends that use in an `ObjectDisposedException`. The use
  could go on with the cleared key, and a post-quantum key's `Recipient` be that of an all-zero key.
- Disposing the stream from `EncryptReader` or `DecryptReader` while a read of it still runs, as after
  a timeout, ends that read in an `ObjectDisposedException`. Its buffers went back to .NET's shared
  pool at once. Late data could then overwrite what something else in the process kept in them, and a
  slow destination of `CopyTo` or `CopyToAsync` be sent it.
- While a read of such a stream runs, beginning another or moving the position is an
  `InvalidOperationException`. An asynchronous read waited for the running one, and a new position
  was off by what that one read.
- An `EncryptedIdentityFile` whose decrypted contents are not an identity file is
  `AgeFormatException` (was a raw `FormatException`).
- A null argument to a `Parse` method or to `TryUnwrap` is an `ArgumentNullException`
  everywhere. Ten parsers and every identity threw `NullReferenceException`.
- A file key of the wrong size from a plugin is `AgePluginException` (was
  `AgeFormatException`).
- A PEM public key of an unknown type given to `SshIdentity.Parse` is a `FormatException`, as
  documented (was BouncyCastle's `SecurityUtilityException`).
- The SSH identities' `Recipient` throws `ObjectDisposedException` after `Dispose`, as the
  interface says.
- An RSA identity whose primes are not prime, as in a damaged key file, matches no file, as any
  identity that isn't the file's. Decrypting with it was an `InvalidOperationException` or an
  `ArithmeticException` of BouncyCastle's.

**Error messages**
- Text that an error repeats from a file, a key or a plugin is quoted and cut to a length,
  as in `unexpected line in header: "…"`.
- A plugin's error message and stderr have their control characters written out, except
  line breaks and tabs, which are kept as go-age keeps them.
- A byte in an armor body that is not base64 is named by its value (`0xE9`, was `'?'`).
- `NoIdentityMatchException.Message` shows at most eight stanza types of 32 characters
  each; `StanzaTypes` holds them all, in full.
- `Recipients.Parse` and `Identities.Parse` name a line they refuse by its number, and no
  longer repeat the line. `Recipients.ParseOne` still names its argument, quoted and cut to a
  length, unless it is an identity (`AGE-SECRET-KEY-…`, `AGE-PLUGIN-…`, or a PEM private key):
  then it says so, without the key.
- Mistakes a first-time user makes are named: a wrong passphrase for a file is
  `incorrect passphrase` in its `NoIdentityMatchException`, as go-age words it; a recipient
  given to an identity's `Parse` is called a recipient (it said "must be uppercase"); a key
  with its line ending says to trim it; `Identities.Parse` given an SSH key points to
  `SshIdentity.Parse`; empty input says a stream may need rewinding (it said
  "empty header"); seeking a decrypted stream that cannot seek says why.
- Every key parser names a key of another kind: an identity given to a recipient parser
  (without repeating it), a recipient or SSH public key given to an identity parser, a key
  of another type (with the parser that reads it), and a whole recipients or identity file
  given where one key is expected (with `Recipients.Parse` or `Identities.Parse`).
- An SSH private key of a type age does not read, such as DSA or ECDSA, is called that in every
  file format. The error named a BouncyCastle class, or said that the key was broken.
- A file that does not start with an age version line is "not an age file", as go-age's
  "unexpected intro", whatever it is and however it is read. A picture was only "non-ASCII
  byte 0x89 in header", and text without a line end "no trailing newline". "unsupported
  version" is kept for `age-encryption.org/` lines. The error shows 22 characters of the file's
  first line at most, as go-age's does. It showed the whole line.
- An identity given in the wrong place is no longer repeated in the error: a key file where the
  encrypted file belongs, or one that was never encrypted given to `EncryptedIdentityFile`; a
  key on a line of the header that is no stanza; and a key where armor begins. The message
  showed that line, and so the key. go-age hides a key in the file's first line only.
- A payload chunk that fails says the file is damaged, tampered with or cut short (it said
  "(final=True)"), and a file that ends after its header says so.
- The SSH recipients' `ToString` gives the `authorized_keys` line without a comment, which
  `Parse` reads back (it gave the type name).
- A protected SSH key that decrypts to something unusable says only that, with no text
  and no inner exception from SSH.NET. A wrong passphrase for a legacy PEM key carries no
  inner exception either.

**Decided as go-age decides**
- A recipients file without recipients, and an identity file without identities, are
  refused.
- A stanza of a protected SSH key's type without arguments is malformed, not skipped.
- A protected SSH key refuses a file in which a stanza of its type ahead of its own is
  malformed, whichever key that stanza names, as the same key without a passphrase does. The
  stanza was skipped.
- An even RSA exponent, in a public key or a PKCS#1 key, is refused in Go's words
  ("incorrect public exponent").
- An RSA key is read without a test whether its modulus is prime, which go-age does not make
  either. BouncyCastle makes it since 2.7.0 (preview.5), each time it builds a key: a public key
  of 16384 bits took ten seconds to read, and a private key of 4096 bits 0.6. A public key whose
  modulus is prime was refused, and is now read.
- An `ssh-rsa` public key is also read if its modulus has a small prime factor, or if a number in
  it has more zeros before it than it needs. Both were refused.
- A line that says `ssh-rsa` or `ssh-ed25519` but holds another type of key is refused before its
  numbers are checked, which took seconds for a large DSA key.
- An SSH private key of a type age does not read is refused before its numbers are checked, which
  took ten seconds for a DSA key of 8 kB. An OpenSSH file with an `ssh-ed25519` or `ssh-rsa` key next
  to a DSA public key took as long, and is now read at once: only the private key counts.
- An indented armor begin line, and non-ASCII in a Bech32 key, are refused.
- Whitespace around armor is what Unicode calls whitespace, in UTF-8: a line of vertical tabs,
  form feeds or no-break spaces before it or after it no longer has the file refused.
- A line of a recipients or identity file may end in one CR before its LF. One that ends in
  more is refused, unless it is a comment or an SSH public key.
- An `ssh-ed25519` stanza's share is checked before its tag, and one whose body is not 32
  bytes is no match rather than an error.
- An SSH RSA identity under 2048 bits has a `Recipient` (the property threw
  `ArgumentException`); encrypting to it is an `AgeException`. A passphrase-protected one
  now parses and decrypts; it was refused when read, as go-age still refuses it.
- SSH private keys that go-age refuses are refused when parsed, with a `FormatException`:
  - PKCS#1 DER under the `OPENSSH PRIVATE KEY` label, which is what BouncyCastle writes
    for RSA.
  - An Ed25519 private key field of other than 64 bytes.
  - In an unprotected OpenSSH file, options for a KDF when it names none.
  - An RSA private exponent that is not below the modulus.
  - An RSA key whose primes are too close to each other, or whose private exponent is too small,
    for it to be safe.
  - In PKCS#1 or PKCS#8, an exponent above 2^31 − 1, or CRT values that do not belong to
    the key, as Go refuses them since 1.24; and any encoding but DER.
  - In PKCS#8, an RSA or Ed25519 key under another algorithm's name, such as RSA-PSS, and an
    Ed25519 key with parameters.

  A passphrase-protected OpenSSH key is decrypted by SSH.NET, which still reads an Ed25519
  field of the wrong length.
- An unprotected OpenSSH private key file that ssh-keygen would not write is judged as go-age
  judges it. One with padding that doesn't fill a block of eight bytes, or with a negative private
  number in an RSA key, was refused, and is now read. One that names a KDF but no cipher was read,
  and now counts as passphrase-protected, though no passphrase opens it.
- Encrypting to more than 1024 recipient stanzas is an `AgeException`, as go-age refuses
  it from v1.4.0 on. AgeSharp used to write such a file and then refuse to read it.
- An SSH public key is read from authorized_keys text as go-age reads it (x/crypto's
  `ssh.ParseAuthorizedKey`): blank and `#` comment lines before the key are passed over, a
  line may start with an options field, fields may be separated by tabs, and lines after the
  key are ignored. A key's comment can say anything.
- The key in an SSH private key file is its first whole PEM block, found as Go's `pem.Decode`
  finds it. Its `-----BEGIN` and `-----END` lines must each stand on a line of their own and name
  the same label, with only base64 between them. A key that has lost its line breaks, as one in an
  environment variable may, is refused until it has them again; ssh-keygen refuses it too.
  Whatever else the file holds is passed over. An indented key before that block was read instead
  of it, and the file was refused for a broken block before it, or for a second key after a legacy
  passphrase-protected one.

**Tagged recipients**
- `age1tag1…` and `age1tagpq1…` recipients write `p256tagv2` and `mlkem768p256tagv2`
  stanzas, no longer `p256tag` and `mlkem768p256tag`, as go-age does from v1.4.0 on
  (#154).
- A plugin that knows only the old stanzas ignores the new ones. So a file encrypted to
  such a recipient decrypts with age-plugin-yubikey v0.6.0 or later and age-plugin-se
  v0.3.0 or later, but not with age-plugin-tpm v1.0.1, the latest release when this
  changed.

**The plugin protocol**
- A plugin's stanzas are read with the header's parser and line rules, as go-age reads
  both with one. Refused now, where they were accepted or misread:
  - a CR anywhere, so CRLF line endings too
  - a byte outside ASCII
  - more than 130 arguments
  - output that ends partway through a line

  A malformed stanza is reported as `plugin sent a malformed stanza: …`, in the parser's
  words.
- `PluginRecipient.Parse` refuses an uppercase recipient, and `PluginIdentity.Parse` a
  lowercase identity, as go-age does.
- On Windows, only fully qualified `PATH` entries are searched for a plugin, as the spec
  requires, and quoted entries are read as Go reads them.
- A plugin's stderr is read in a fixed amount of memory: the last 20 lines, as far as an
  error shows them. One line without an end used to grow the client by as much as the
  plugin wrote. A last line the plugin did not end is shown, and a failure no longer
  waits while something else, such as a background agent, holds its stderr open.

### Also in this release

- Secrets AgeSharp holds itself are cleared once used, and the README's "Secrets in memory"
  section says which copies are not AgeSharp's to clear (#131, #132, #156).
- `X25519Identity.Generate` no longer leaves a copy of the new key in memory, which `Dispose`
  didn't clear. BouncyCastle's random generator kept it; the key now comes from .NET's.
- The tagged recipients' P-256 exchange runs in constant time on the platform's
  `ECDiffieHellman`. BouncyCastle's is kept for the browser (#135).
- The package has the licence notice of `filippo.io/hpke`, which the tagged recipients' key
  encapsulation is ported from (`THIRD-PARTY-NOTICES.txt`).
- The README's examples start from post-quantum keys (`MlKem768X25519Identity`).
- On nuget.org, the README no longer opens with raw HTML, and all its links work. Its header
  example no longer crashes on a stanza without arguments.
- The README's install command has the option `--prerelease`. Without it the command fails, since
  only previews have been published so far.
- CI runs the tests against go-age 1.4.0 and its tagged-recipient test plugin (#150, #152).
