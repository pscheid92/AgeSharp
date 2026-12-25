# Age.MemoryCheck

AgeSharp clears its own arrays once the secret in them is no longer needed. The tests can't see
whether it does: when a method has returned, nothing refers to its arrays any more. This program can.
It uses AgeSharp, and then searches all the memory of its own process for the secrets involved.

```sh
make memory                                                              # every case, in about ten seconds
dotnet run -c Release --project Age.MemoryCheck -- plugin rsa_plain      # those with one of these words in their names
```

It runs only on macOS, whose functions it reads its memory with, and not in CI.

## How it works

Each case has a process of its own. Between them they decrypt with every kind of key and in every way,
encrypt to every kind of recipient and in every way, generate keys, refuse keys, and act as a plugin.

1. The program makes new keys and files, and works out every secret behind them: the keys and
   passphrases, also as text, the file keys, the shared secrets, and all that is derived from those.
   It does so by the spec, and without AgeSharp's cryptography.
2. The case's process gets its inputs under a mask, so that it holds no copies but those that AgeSharp
   makes. It does what the case is about, and disposes and clears what a careful caller would. Until it
   is done, no garbage is collected: that would move arrays, or use their memory again.
3. Then it gets the secrets, also under a mask, and searches all the memory that it can write to.

## Reading the results

Some copies always stay. BouncyCastle, SSH.NET and .NET make them for themselves, and AgeSharp cannot
clear them (see [Secrets in memory](../README.md#secrets-in-memory)). `KnownCopies.cs` lists them: the
secret, the array it is in, and how many there are. A result is how the memory differs from that list.

| Result | Meaning |
|---|---|
| `as known` | Only the listed copies are left |
| `MORE: key, 1 times in byte[32], of which 0 are known` | AgeSharp left a secret behind, or one of the three others makes another copy now. The array's type and length are the best hint at who made it |
| `FEWER: …` | A listed copy is gone, so the list is out of date |
| `NOT CHECKED: …` | The case itself failed, for the reason given |

It exits 0 if everything is as known, 1 if there is more or fewer, and 2 if a case could not be checked.

**An update of BouncyCastle, SSH.NET or .NET may change the numbers.** The cases named "… alone" use
BouncyCastle without AgeSharp. What changes there is not AgeSharp's doing, and belongs in the list.

One copy in the list is marked UNDECIDED: AgeSharp could avoid it, and does not yet.

## What it does not find

- **What something has been written over since.** That is mostly the stack, where the next call works
  in the same place as the one before.
- **Strings.** Nobody can clear them, so the search passes over them.
- **Secrets that never leave the case's process**, such as the private half of a stanza's ephemeral key.
- **Secrets in another form**, such as the numbers of an RSA key in a `BigInteger`.

Before this was checked in, each of the 102 places where AgeSharp clears a secret was switched off in
turn. The check noticed 81. Of the other 21:

- 7 are in code that no case reaches, such as a plugin session that fails;
- 7 are on the stack, where later calls write over the copy;
- 4 have no secret to clear, such as the output of a decryption that failed;
- 3 clear part of a buffer that `Dispose` clears anyway.
