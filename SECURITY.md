# Security Policy

## Supported Versions

| Version | Supported |
|---------|-----------|
| 1.x, from 1.0.0-rc.1 | Yes: the latest release |
| 0.2.0 previews | No |

Security fixes go into the latest 1.x release; upgrade to it to get them. The 0.2.0 previews
have a different API and get no fixes.

## Reporting a Vulnerability

If you discover a security vulnerability in AgeSharp, **please do not open a public issue.**

Instead, report it privately using one of the following methods:

1. **GitHub Private Vulnerability Reporting:**
   Go to [Security Advisories](https://github.com/pscheid92/AgeSharp/security/advisories) and click "Report a vulnerability."

2. **Email:**
   Send details to [p.scheid92@gmail.com](mailto:p.scheid92@gmail.com) with the subject line `[AgeSharp Security]`.

Please include:

- A description of the vulnerability
- Steps to reproduce or a proof of concept
- The affected version(s)
- Any potential impact assessment

## What to Expect

- **Acknowledgment** within 48 hours of your report.
- **Status update** within 7 days with an initial assessment.
- **Fix timeline** communicated once the issue is confirmed. Critical vulnerabilities will be prioritized for the next release.
- **Credit** in the release notes (unless you prefer to remain anonymous).

## Scope

This policy covers the AgeSharp library (`Age/`) and the published NuGet packages. It does not cover third-party dependencies like BouncyCastle, which have their own disclosure processes.

## Security Design

AgeSharp implements the [age-encryption.org/v1](https://age-encryption.org/v1) specification. Cryptographic primitives come from three sources:

- **.NET's built-in [`System.Security.Cryptography`](https://learn.microsoft.com/dotnet/api/system.security.cryptography)** — ChaCha20-Poly1305 (payload and recipient wrap AEAD), HMAC-SHA256, SHA-256, P-256 key agreement.
- **[BouncyCastle.Cryptography](https://www.bouncycastle.org/csharp/)** — scrypt (passphrase KDF), HKDF-SHA256, X25519 key agreement, Ed25519, ML-KEM-768 (post-quantum KEM), SHA3-256, SHAKE256, SHA-512, RSA-OAEP, parsing of SSH public keys, and the managed ChaCha20-Poly1305 and P-256 used in the browser.
- **[SSH.NET](https://github.com/sshnet/SSH.NET)** — decrypting passphrase-protected OpenSSH keys (bcrypt_pbkdf and the key-file ciphers).

AgeSharp implements no ciphers, hash functions or curve arithmetic of its own. It does compose the specified constructions on top of these primitives: age's stanza formats, the HPKE key schedule of RFC 9180, DHKEM(P-256), and the X-Wing and MLKEM768-P256 hybrid KEMs. These follow the reference implementations (go-age and filippo.io/hpke) and are checked against their test vectors and against go-age. They have not been audited.

### Hostile input

Everything in a header is read before anything in it is authenticated, so the header is read
under limits (`AgeDecryptOptions`): by default go-age's, 2 MiB for the whole header, 1024
stanzas and 128 arguments to a stanza, and 1 KiB for an armor line. Whatever is wrong with a
file, reading it fails with an `AgeException`: an `AgeFormatException` for what does not parse,
an `AgeAuthenticationException` for a check that fails. This is tested against the 147 C2SP
conformance vectors, read seven ways each, and against files damaged over a thousand ways and
read through every path; no other exception escapes.

The limits bound memory, not time. Before anything in a file is authenticated, it can cost seconds of
work: through a passphrase's work factor, or through many stanzas for one SSH key. Where strangers
send the files, lower `Passphrase.MaxWorkFactor` and `AgeDecryptOptions.MaxRecipientStanzas`. The
README has numbers under
[Files from strangers](https://github.com/pscheid92/AgeSharp/blob/main/README.md#files-from-strangers).

Encrypting to a plugin's recipient runs the program that the recipient names. So `Recipients.Parse` and
`Recipients.ParseOne` refuse one unless the caller allows plugins, by passing an `IPluginCallbacks`.

### Key material

Types that hold secrets clear them when disposed: identities, `Passphrase` (which keeps only a
UTF-8 copy of the passphrase), `FileKey`, `FileKeyIdentity`, `EncryptedIdentityFile` and the
`Identities` sets that parsed their keys. Callbacks that hand over a secret (`IPluginCallbacks.
RequestSecret`, `EncryptedIdentityFile`'s passphrase) return a `char[]`, which is cleared once
used. The library clears its plaintext buffers too. A `string` cannot be cleared by anyone, so
where a secret is held for long, pass characters you can clear yourself. Some copies are out of the
library's reach: the README lists them under
[Secrets in memory](https://github.com/pscheid92/AgeSharp/blob/main/README.md#secrets-in-memory).
Messages never quote a key: a line that fails to parse as one is named by its number, and a no-match
names identities by type and public recipient only.

