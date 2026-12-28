# Feature comparison: AgeSharp vs Go (age) vs Rust (rage)

Compared on 2026-12-11: AgeSharp `main`, [age](https://github.com/FiloSottile/age) v1.4.0
and [rage](https://github.com/str4d/rage) 0.12.1, read from their source. The rage column was
brought up to 0.13.0 on 2026-12-27, from its changelog and source. The previous
comparison, on 2026-11-21, was against age v1.3.2; the rows that v1.4.0 changed say so. The published
AgeSharp package may lag `main`; check the release notes for what a given version carries.

## Recipient and identity types

| Feature | Go (age) | Rust (rage) | AgeSharp | Notes |
|---|:---:|:---:|:---:|---|
| X25519 | ✅ | ✅ | ✅ | |
| Scrypt/passphrase | ✅ | ✅ | ✅ | |
| SSH-Ed25519 | ✅ | ✅ | ✅ | |
| SSH-RSA | ✅ | ✅ | ✅ | |
| Passphrase-protected SSH keys | ✅ | ✅ | ✅ | Go reads OpenSSH keys protected with aes256-ctr or aes256-cbc, and legacy encrypted PEM (with the `.pub` file). rage reads more ciphers, refuses legacy PEM, and has no bcrypt round limit. AgeSharp reads OpenSSH keys with AES-CTR, AES-CBC, AES-GCM, ChaCha20-Poly1305 or 3DES, and like Go refuses more than 2048 bcrypt rounds. Like Go it reads legacy encrypted PEM ssh-rsa keys given the `.pub` file, with AES-CBC or 3DES but not single DES, which Go also reads |
| ML-KEM-768-X25519 (`age1pq1…`) | ✅ | ✅ | ✅ | In rage since 0.13.0 |
| Tagged P-256 (`age1tag1…`) | ✅ | ✅ | ✅ | Encryption only in all three; decryption is a plugin's job. All three write `p256tagv2` stanzas, go-age since v1.4.0 and rage since 0.13.0; earlier versions write `p256tag` |
| Tagged P-256 + ML-KEM-768 (`age1tagpq1…`) | ✅ | ✅ | ✅ | As above, with `mlkem768p256tagv2` and, in earlier versions, `mlkem768p256tag` |
| Plugin recipients and identities | ✅ | ✅ | ✅ | Client side of the `age-plugin-*` protocol |
| Writing plugins | ✅ | ✅ | ✅ | Go's `plugin` package, rage's `age-plugin` crate, AgeSharp's `AgePlugin` (modelled on Go's) |

AgeSharp's P-256 exchange for both runs on the platform's constant-time ECDH; in the browser,
which has none, it falls back to BouncyCastle's, which is not constant-time. The rest of the HPKE
is BouncyCastle's and AgeSharp's own, so both also work in the browser.

## Core format

| Feature | Go | Rust | AgeSharp | Notes |
|---|:---:|:---:|:---:|---|
| Multi-recipient encryption | ✅ | ✅ | ✅ | |
| ASCII armor | ✅ | ✅ | ✅ | |
| Streaming, bounded memory | ✅ | ✅ | ✅ | 64 KiB chunks |
| Security labels (prevent mixing) | ✅ | ✅ | ✅ | A set of labels per recipient, compared unordered. In all three a passphrase declares a random label, so it never mixes with another recipient, and `postquantum` (go-age since v1.4.0, rage since 0.13.0) |
| Encrypted identity files | — | ✅ | ✅ | Go's `EncryptedIdentity` is part of its `age` command, not its library. AgeSharp's `EncryptedIdentityFile` is decrypted only when first needed, as Go's is |
| Recipients files | ✅ | ✅ | ✅ | go-age's library refuses a plugin's recipient in one, and its `age` command reads it. AgeSharp reads it if the caller allows plugins, by passing an `IPluginCallbacks` |
| Recipients files of post-quantum keys only | ✅ | ❌ | ✅ | go-age `ParsePostQuantumRecipients` (new in v1.4.0), AgeSharp `Recipients.ParsePostQuantum`. rage has no such function, but its `age` crate refuses classic recipients in any file when built without the `legacy` feature |
| Header limits (2 MiB, 1024 stanzas, 128 arguments) | ✅ | ❌ | ✅ | Introduced by Go v1.3.2; not in the spec. Adjustable in AgeSharp through `AgeDecryptOptions`, with go-age's values as defaults. Since v1.4.0 go-age also refuses to encrypt to more than 1024 stanzas, as AgeSharp does |
| Armor line length bound | ✅ | ❌ | ✅ | How much of one armor line is read before it is refused. go-age 4 KiB since v1.4.0 (v1.3.2 read a whole line, then refused one over 64 columns); AgeSharp 1 KiB, adjustable (`MaxArmorLineBytes`); rage reads a line whole |
| C2SP conformance vectors | ✅ | ✅ | ✅ | AgeSharp passes all 147 of the 2026-08-29 set |

## Library APIs

| Feature | Go | Rust | AgeSharp | Notes |
|---|:---:|:---:|:---:|---|
| Pull-based streams (`EncryptReader`) | ✅ | ❌ | ✅ | rage encrypts by pushing only (`Encryptor::wrap_output`) |
| Push-based streams | ✅ | ✅ | ✅ | Go's `Encrypt` and rage's `wrap_output` push encryption only, and return a writer to close or finish; AgeSharp's `Encrypt` and `Decrypt` take a function that writes, and finish when it returns |
| Random-access decryption | ✅ | ✅ | ✅ | Go `DecryptReaderAt`, rage `Seek` on its stream reader, AgeSharp a seekable `DecryptReader` result; binary files only in Go and AgeSharp, while rage also seeks in armored files |
| Detached headers | ✅ | ❌ | ✅ | |
| File-key extraction and injection | ✅ | ❌ | ✅ | Go `ExtractHeader`, `DecryptHeader`, `NewInjectedFileKeyIdentity`; AgeSharp `AgeHeader.ToBytes`, `Identities.UnwrapFileKey`, `FileKeyIdentity` |
| Header inspection | — | ❌ | ✅ | go-age's inspection is internal to its `age-inspect` command; its library exposes the raw header through `ExtractHeader`. rage's library says only whether a header has a stanza of a given type (`has_recipient_stanza_tag`, since 0.13.0) |
| Standalone armor reader/writer | ✅ | ✅ | ✅ | `Armor.Encode` / `Armor.Decode`, sync and async |
| Adjustable scrypt maximum work factor | ✅ | ✅ | ✅ | `Passphrase.MaxWorkFactor`, default 22 as in Go |
| Per-identity errors on no match | ✅ | ❌ | ✅ | Go collects each identity's error; AgeSharp says, for its own identities, whether the file had no stanza of their type or none for them |
| Async encrypt/decrypt | ❌ | ✅ | ✅ | `EncryptAsync`, `DecryptAsync`, `DecryptReaderAsync` and the detached forms, async all the way through; wrapping and unwrapping themselves are synchronous (`IRecipient.Wrap`, `IIdentity.TryUnwrap`), so a plugin or a passphrase prompt blocks |
| Browser / WebAssembly | — | ✅ | ✅ | rage's `age` crate builds for `wasm32-unknown-unknown`; AgeSharp runs under Blazor WebAssembly with a managed ChaCha20-Poly1305 backend, but of protected SSH keys only ed25519 with AES-GCM or ChaCha20-Poly1305. Not a stated target for Go |

## Where the implementations decide differently

- **A scrypt stanza with others.** The spec says a scrypt stanza MUST be the only one in a
  header. AgeSharp refuses such a header before trying any identity. go-age checks the rule
  only inside its scrypt identity, so it opens such a file with any other identity that
  matches a stanza. No conforming encryptor writes one.
- **Plugin labels and a client without them.** A plugin built on AgePlugin refuses a labelled
  recipient for a client that does not take labels, as rage's plugins do; go-age's drop the
  labels. An `unsupported` answer to a plugin's request is a refusal the plugin can get past,
  as in rage; go-age ends the session.

## Command line

AgeSharp is a library only. go-age ships `age`, `age-keygen` and `age-inspect`, with the
plugins `age-plugin-batchpass`, `age-plugin-pq`, `age-plugin-tag` and `age-plugin-tagpq`;
rage ships `rage`, `rage-keygen` and `rage-mount`. Use those for the command line.

## Summary

AgeSharp covers the five standard recipient types and the two tagged ones (encryption only), both sides of the plugin protocol, and Go's
v1.3 library additions: detached headers, pull-based streams, random-access decryption and
file-key extraction and injection; it also inspects headers, which Go does only in its CLI. Like rage's library it runs in the browser.

Where it still falls short: wrapping and unwrapping are synchronous, so a plugin or a passphrase
prompt blocks even under the async API; and in the browser only some protected SSH keys decrypt,
and the P-256 exchange is not constant-time.
