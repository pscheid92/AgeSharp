# Mutation testing

This checks the tests, not the library.
[Stryker.NET](https://stryker-mutator.io/docs/stryker-net/introduction/) changes the
security-critical code in one place at a time: a `<` becomes a `<=`, a statement goes away, an
error text is emptied. Then it runs the tests that reach the place. When one of them fails, the
change is caught. When all of them pass, the change *survives*: either a test is missing, or the
change makes no difference.

```sh
make mutation                                   # every file: about 4 hours on an 8-core Mac
make mutation F=Streaming/StreamEncryption.cs   # one file, named from inside Age/: at least 5 minutes
make mutation F='Format/Armor/*.cs'             # some files
```

It is too slow for CI. When you change one of these files, run it for that file. A survivor that
isn't listed below needs a test, or a line below.

- **It needs all the tools of the [interop tests](../README.md#interop-tests)**, and stops when one
  is missing. A test that is skipped catches nothing.
- **Don't build or test in the same checkout while it runs.** It puts its changed library into the
  Debug output.
- **Run it when the computer has little else to do.** On a busy one, a test with a time limit can
  fail and so seem to have caught a change that really survives.
- **Its first warnings are normal**: that a simulated build of `Age.TestPlugin` failed, and that some
  changes don't compile.
- **The report** is `Age/StrykerOutput/<time>/reports/mutation-report.html`. Look for *Survived* and
  *No coverage*. A *Timeout* is caught: the change makes a loop endless or ends the test process. A
  *Compile error* couldn't be tried.
- **Each test process gets at most 3 GB of memory**, so a change that lets scrypt ask for more fails
  at once.
- **A theory's rows must be the same in every run**, because Stryker knows a test by them. A row
  that holds a newly generated key stops it with "Initial test run could not be completed". Give the
  row a name, and look the key up by it.

## What it covers

[`Age/stryker-config.yaml`](../Age/stryker-config.yaml) lists the files: the header and its MAC, the
decryption of the payload, the built-in keys with their encodings, what happens to a stream's buffers
and to a key that are disposed while in use, armor, and the SSH key parser. Splitting a header into
lines and stanzas, the streams that encrypt, the plugin protocol, tagged recipients, HPKE, encrypted
identity files, and the SSH recipients and identities are not in it.

## What survives

In a run on macOS, 170 changes survive, each because it makes no difference that a test could see.
In a report, compare a file's *Undetected* with the number after its name here.

The reasons:

- *secret*: a key or a plaintext isn't cleared, in memory that no test can look at afterwards. What
  `Dispose` promises to clear is tested, and `make memory` looks at the rest (see
  [Age.MemoryCheck/README.md](../Age.MemoryCheck/README.md)).
- *pool*: a buffer isn't given back to the array pool, which then makes a new one.
- *nothing held*: what isn't disposed holds nothing.
- *done already*: doing it again, or not at all, changes nothing.
- *empty*: at this limit nothing is left to copy, clear or read.
- *overwritten*: a starting value that is overwritten before it is read.
- *not used*: nothing asks for it.
- *cannot happen*: what comes before it already rules this out.
- *never negative*: `>>` and `>>>` differ only for negative numbers.
- *bech32*: a group of five bits has no sixth, and the alphabet holds each character once.
- *buffer size*: how large a buffer is, or where it is. It is large enough either way, and only what
  was written to it is used.
- *begin marker*: when opening the file doesn't read the marker, the first read does.
- *headers*: the blank line after a PEM block's headers ends them. So does the base64 after it, which
  has no colon either.
- *two checks*: either is enough. Without both, a test fails.
- *browser*: .NET's cipher refuses as well once it is disposed. The one the browser gets does not, and
  in CI the job `test-portable` fails without the check.
- *order*: another thread could then see two steps the wrong way round, for nanoseconds that no test
  hits.
- *no prefix*: an empty text stands for that, and so would any other that is no prefix of age's.
- *race*: it matters only when another thread disposes the key at the same moment. The tests try that
  many times and notice it in an ordinary run, but may miss it here, where several runs share the
  processor.
- *slower*: the same work is done again, with the same result.
- *which error*: the file is refused either way, in other words or after reading more of it.
- *context*: disposing one of the library's own streams ends at once, so nothing comes back to the
  caller's context.

By file, in the order of its code. `a ? …` → `true ? …` is a choice that always goes one way.

**`Format/Headers/Header.cs`** (6)

- *overwritten*: `Mac = []` → `Mac = [default]`
- *overwritten*: `HeaderBytesForMac = []` → `HeaderBytesForMac = [default]`
- *secret*: `ZeroMemory(hmacKeyBytes);` removed
- *not used*: `new StreamWriter(headerStream, leaveOpen: true) { NewLine = "\n" }` → `new StreamWriter(headerStream, leaveOpen: true) {}`
- *not used*: `leaveOpen: true` → `leaveOpen: false`
- *not used*: `NewLine = "\n"` → `NewLine = ""`

**`Identities.cs`** (11)

- *secret*: `identity.Dispose();` removed
- *secret*: `ZeroMemory(output.GetBuffer());` removed
- *context*: `stream.ConfigureAwait(false)` → `stream.ConfigureAwait(true)` (twice)
- *nothing held*: `ownsStream: true` → `ownsStream: false` (twice)
- *nothing held*: `binary.Dispose();` removed
- *nothing held*: `await binary.DisposeAsync().ConfigureAwait(false);` removed
- *context*: `binary.DisposeAsync().ConfigureAwait(false)` → `binary.DisposeAsync().ConfigureAwait(true)`
- *done already*: `return;` removed
- *secret*: `owned.Dispose();` removed

**`Recipients.cs`** (5)

- *empty*: `sep > 0` → `sep >= 0`
- *no prefix*: `sep > 0 ? s[..sep] : ""` → `sep > 0 ? s[..sep] : "Stryker was here!"`
- *secret*: `ZeroMemory(copy);` removed
- *context*: `stream.ConfigureAwait(false)` → `stream.ConfigureAwait(true)` (twice)

**`FileKey.cs`** (3)

- *secret*: `key.Dispose();` removed (twice)
- *race*: `KeyDisposal.ThrowIfDisposedMeanwhile(in _disposed, this);` removed, when copying

**`Streaming/PayloadKey.cs`** (1)

- *secret*: `ZeroMemory(key);` removed

**`Streaming/StreamEncryption.cs`** (1)

- *done already*: `nonce.Clear();` removed

**`Streaming/DecryptStream.cs`** (4)

- *browser*: `_buffers.ThrowIfDisposed(this);` removed, after the chunk was read
- *empty*: `previousLength > _plaintextLength` → `previousLength >= _plaintextLength`
- *nothing held*: `ciphertext.Dispose();` removed
- *nothing held*: `base.Dispose(disposing);` removed

**`Streaming/DecryptWriterStream.cs`** (11)

- *cannot happen*: `_probeLength - _probeStart` → `_probeLength + _probeStart`
- *cannot happen*: `_probeLength - probe.Length` → `_probeLength + probe.Length`
- *done already*: `continue;` removed
- *not used*: `writable: false` → `writable: true`
- *secret*: `_fileKey!.Dispose();` removed
- *empty*: `previous > _plaintextLength` → `previous >= _plaintextLength`
- *cannot happen*: `return true;` → `return false;`
- *secret*: `_fileKey?.Dispose();` removed
- *secret*: `_payloadKey?.Dispose();` removed
- *pool*: `Shared.Return(_plaintext);` removed
- *pool*: `Shared.Return(_hold);` removed

**`Streaming/SeekableDecryptStream.cs`** (5)

- *overwritten*: `_cachedChunk = -1` → `_cachedChunk = +1`
- *nothing held*: `stream.Dispose();` removed (twice)
- *browser*: `_buffers.ThrowIfDisposed(this);` removed, after the chunk was read
- *nothing held*: `base.Dispose(disposing);` removed

**`Streaming/ReaderBuffers.cs`** (2)

- *pool*: `Shared.Return(Plaintext);` removed
- *pool*: `Shared.Return(Ciphertext);` removed

**`Recipients/Passphrase/Passphrase.cs`** (6)

- *secret*: `ZeroMemory(utf8);` removed
- *two checks*: `ObjectDisposedException.ThrowIf(_disposed, this);` removed (twice)
- *secret*: `ZeroMemory(wrapKey);` removed (twice)
- *secret*: `ZeroMemory(candidate);` removed

**`Recipients/X25519/X25519Identity.cs`** (8)

- *slower*: `Interlocked.CompareExchange(ref _publicKey, key, null) ?? key` → `key`
- *two checks*: `ObjectDisposedException.ThrowIf(_disposed, this);` removed, when giving the secret key
- *secret*: `ZeroMemory(rawCopy);` removed
- *race*: `KeyDisposal.ThrowIfDisposedMeanwhile(in _disposed, this);` removed, when decrypting
- *secret*: `ZeroMemory(candidate);` removed
- *secret*: `wrapKey is not null` → `wrapKey is null`
- *secret*: `ZeroMemory(wrapKey);` removed
- *secret*: `ZeroMemory(sharedSecret);` removed

**`Recipients/X25519/X25519Recipient.cs`** (2)

- *secret*: `ZeroMemory(wrapKey);` removed
- *secret*: `ZeroMemory(sharedSecret);` removed

**`Recipients/PostQuantum/MlKem768X25519Identity.cs`** (5)

- *two checks*: `ObjectDisposedException.ThrowIf(_disposed, this);` removed, when giving the secret key
- *secret*: `ZeroMemory(seedCopy);` removed
- *race*: `KeyDisposal.ThrowIfDisposedMeanwhile(in _disposed, this);` removed, when decrypting
- *secret*: `ZeroMemory(candidate);` removed
- *secret*: `ZeroMemory(sharedSecret);` removed

**`Recipients/PostQuantum/MlKem768X25519Recipient.cs`** (2)

- *secret*: `ZeroMemory(sharedSecret);` removed
- *secret*: `ZeroMemory(fileKeyCopy);` removed

**`Crypto/CryptoHelper.cs`** (6)

- *secret*: `ZeroMemory(buffer);` removed (twice)
- *two checks*: `throw new AgeFormatException("X25519 shared secret is all-zero (low-order or identity point)", ex);` removed
- *two checks*: `throw new AgeFormatException("X25519 shared secret is all-zero (low-order or identity point)");` removed
- *two checks*: `"X25519 shared secret is all-zero (low-order or identity point)"` → `""`
- *secret*: `ZeroMemory(ikmCopy);` removed

**`Crypto/Kem/XWing.cs`** (8)

- *secret*: `ZeroMemory(seedPq);` removed (twice)
- *secret*: `ZeroMemory(x25519Private);` removed (twice)
- *secret*: `ZeroMemory(ssM);` removed (twice)
- *secret*: `ZeroMemory(ssX);` removed (twice)

**`Internal/KeyDisposal.cs`** (3)

- *done already*: `return;` removed
- *order*: `Interlocked.MemoryBarrier();` removed (twice)

**`Crypto/Encodings/Bech32.cs`** (20)

- *never negative*: `chk >> 25` → `chk >>> 25`
- *bech32*: `for (var i = 0; i < 5; i++)` → `for (var i = 0; i <= 5; i++)`
- *never negative*: `b >> i` → `b >>> i`
- *never negative*: `hrp[i] >> 5` → `hrp[i] >>> 5`
- *never negative*: `polymod >> (5 * (5 - i))` → `polymod >>> (5 * (5 - i))`
- *secret*: `ZeroMemory(data5);` removed (twice)
- *secret*: `Array.Clear(result);` removed
- *bech32*: `Charset.IndexOf` → `Charset.LastIndexOf`
- *buffer size*: `pad ? …` → `true ? …`
- *buffer size*: `(totalBits + toBits - 1) / toBits` → `(totalBits + toBits - 1) * toBits`
- *buffer size*: `totalBits + toBits - 1` → `totalBits + toBits + 1`
- *buffer size*: `totalBits / toBits` → `totalBits * toBits`
- *never negative*: `value >> fromBits` → `value >>> fromBits`
- *cannot happen*: `throw new FormatException($"invalid value for {fromBits}-bit encoding: {value}");` removed
- *cannot happen*: `$"invalid value for {fromBits}-bit encoding: {value}"` → `$""`
- *never negative*: `acc >> bits` → `acc >>> bits`
- *buffer size*: `written == result.Length` → `written != result.Length`
- *buffer size*: `written == result.Length ? …` → `false ? …`
- *buffer size*: `written == result.Length ? …` → `true ? …`

**`Crypto/Encodings/Base64Unpadded.cs`** (16)

- *cannot happen*: `"base64 encode failed"` → `""` (twice)
- *cannot happen*: `written > 0` → `written >= 0`
- *buffer size*: `(byteCount + 2) / 3` → `(byteCount + 2) * 3`
- *buffer size*: `(data.Length + 2) / 3` → `(data.Length + 2) * 3`
- *buffer size*: `maxLen <= StackAllocThreshold` → `maxLen < StackAllocThreshold` (twice)
- *buffer size*: `maxLen <= StackAllocThreshold ? …` → `false ? …` (twice)
- *buffer size*: `paddedLen <= StackAllocThreshold` → `paddedLen < StackAllocThreshold`
- *buffer size*: `paddedLen <= StackAllocThreshold ? …` → `false ? …`
- *secret*: `padded.Clear();` removed
- *buffer size*: `(decoded.Length + 2) / 3` → `(decoded.Length + 2) * 3`
- *cannot happen*: `throw new FormatException("canonicality check failed");` removed
- *cannot happen*: `"canonicality check failed"` → `""`
- *secret*: `reencoded.Clear();` removed

**`Format/Armor/ArmorLineFramer.cs`** (2)

- *buffer size*: `_pending = []` → `_pending = [default]`
- *buffer size*: `length > _pending.Length` → `length >= _pending.Length`

**`Format/Armor/ArmorStream.cs`** (2)

- *two checks*: `disposing && !_disposed` → `disposing || !_disposed`
- *nothing held*: `base.Dispose(disposing);` removed

**`Format/Armor/ArmorWriterStream.cs`** (1)

- *nothing held*: `base.Dispose(disposing);` removed

**`Format/Armor/AsciiArmor.cs`** (5)

- *which error*: `2L * AgeLimits.MaxArmorWhitespaceBytes` → `2L / AgeLimits.MaxArmorWhitespaceBytes`
- *which error*: `2L * options.MaxArmorLineBytes` → `2L / options.MaxArmorLineBytes`
- *which error*: `prefix.Length >= bound` → `prefix.Length > bound`
- *which error*: `whitespace >= bound` → `whitespace > bound`
- *begin marker*: `await dearmored.ReadBeginAsync(cancellationToken).ConfigureAwait(false);` removed

**`Format/Armor/DearmorStream.cs`** (4)

- *begin marker*: `Advance(untilBegun: true)` → `Advance(untilBegun: false)` (twice)
- *begin marker*: `!Advance(untilBegun: true)` → `Advance(untilBegun: true)`
- *not used*: `CanWrite => false` → `CanWrite => true`

**`Format/Armor/PeekableStream.cs`** (8)

- *buffer size*: `_peeked = []` → `_peeked = [default]`
- *empty*: `_end - _start < count` → `_end - _start <= count` (4 times)
- *buffer size*: `_start + count <= _peeked.Length` → `_start + count < _peeked.Length`
- *buffer size*: `return;` removed
- *buffer size*: `_peeked.Length * 2` → `_peeked.Length / 2`

**`Ssh/Keys/PemBlock.cs`** (6)

- *buffer size*: `text.Length / 4` → `text.Length * 4`
- *secret*: `ZeroMemory(buffer);` removed
- *headers*: `lineFeed < 0` → `lineFeed <= 0`
- *not used*: `lineFeed < 0 ? …` → `false ? …`
- *not used*: `lineFeed < 0` → `lineFeed <= 0`
- *empty*: `lineFeed >= 0` → `lineFeed > 0`

**`Ssh/Keys/OpenSshKeyFile.cs`** (1)

- *secret*: `ZeroMemory(bytes);` removed

**`Ssh/Keys/SshKeyParser.cs`** (16)

- *cannot happen*: `candidate.IndexOfAny(FieldSeparators) < 0` → `candidate.IndexOfAny(FieldSeparators) <= 0`
- *two checks*: `i == line.Length ? …` → `false ? …`
- *cannot happen*: `keyEnd < 0` → `keyEnd <= 0`
- *secret*: `ZeroMemory(bytes);` removed
- *which error*: `wireBytes.Length < 4` → `wireBytes.Length <= 4` (twice)
- *which error*: `BinaryPrimitives.ReadUInt32BigEndian(wireBytes) > (uint)wireBytes.Length - 4` → `BinaryPrimitives.ReadUInt32BigEndian(wireBytes) >= (uint)wireBytes.Length - 4`
- *cannot happen*: `"invalid SSH private key"` → `""`
- *cannot happen*: `"invalid ssh-rsa private key"` → `""`
- *two checks*: `d.SignValue <= 0` → `d.SignValue < 0`
- *two checks*: `qInv.SignValue > 0` → `qInv.SignValue >= 0`
- *two checks*: `qInv.CompareTo(p) < 0` → `qInv.CompareTo(p) <= 0`
- *two checks*: `value.SignValue > 0` → `value.SignValue >= 0`
- *two checks*: `value.CompareTo(modulus) < 0` → `value.CompareTo(modulus) <= 0`
- *two checks*: `rest.Length < bytes` → `rest.Length <= bytes`
- *two checks*: `return false;` → `return true;`, where a certificate ends too early
